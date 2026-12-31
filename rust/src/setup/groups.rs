
use super::rules::{is_on, set};
use super::{with, Draft, Kind, Refusal, Why};
use crate::json::Value;
use crate::saved::text::id;
use crate::tightening::{holds_more_than, Edit};
use std::sync::Arc;

pub(super) fn whole(why: Why) -> Refusal {
    (why, None)
}

impl Draft {
    pub(super) fn run_on_groups(&mut self, command: &Value) -> Result<bool, Refusal> {
        match command.text_at("do") {
            Some("change") => self.change_sorted(Kind::Groups, Edit::Group, command).map(|(_, loosens)| loosens).map_err(whole),
            Some("delete") => self.delete_group(command).map_err(whole),
            Some("put") => self.put(Kind::Groups, command).map(|()| false),
            _ => Err(whole(Why::Unreadable)),
        }
    }

    pub(super) fn run_on_profiles(&mut self, command: &Value) -> Result<bool, Refusal> {
        match command.text_at("do") {
            Some("change") => self.change_profile(command).map_err(whole),
            Some("delete") => self.delete_profile(command).map_err(whole),
            Some("put") => self.put(Kind::Profiles, command).map(|()| false),
            _ => Err(whole(Why::Unreadable)),
        }
    }

    fn change_sorted(&mut self, kind: Kind, edit: Edit, command: &Value) -> Result<(String, bool), Why> {
        let given = command.get("item").ok_or(Why::Unreadable)?;
        let (own_id, new) = self.read_named(kind, given)?;
        let place = *self.places(kind).get(&own_id).ok_or(Why::Missing)?;
        let former = self.lists.of(kind).items.get(place).ok_or(Why::Missing)?;
        let loosens = !holds_more_than(edit, former.shown.as_deref(), &new);
        let item = self.merged(kind, Some(former), given, own_id.clone(), new);
        if let Some(former) = self.lists.of_mut(kind).items.get_mut(place) {
            *former = item;
        }
        Ok((own_id, loosens))
    }

    fn delete_group(&mut self, command: &Value) -> Result<bool, Why> {
        let doomed = command.text_at("id").and_then(id).ok_or(Why::Unreadable)?;
        if self.lists.groups.find(&doomed).is_none() {
            return Err(Why::Missing);
        }
        Arc::make_mut(&mut self.history).note_groups_of(&self.lists);
        self.lists.groups.items.retain(|item| item.shown.is_none() || item.id != doomed);
        let is_other = |group: &Value| group.text() != Some(doomed.as_str());
        let without_it = |groups: Value| Value::List(groups.list().iter().filter(|group| is_other(group)).cloned().collect());
        self.change_each(Kind::Profiles, |_, profile| Some(with(profile, "enabledGroupIDs", without_it)))?;
        Ok(true)
    }

    pub(super) fn change_each(&mut self, kind: Kind, change: impl Fn(&str, Value) -> Option<Value>) -> Result<(), Why> {
        let mut changed = Vec::new();
        for (place, item) in self.lists.of(kind).items.iter().enumerate() {
            let Some(shown) = &item.shown else { continue };
            let Some(next) = change(&item.id, (**shown).clone()).filter(|next| next != &**shown) else { continue };
            changed.push((place, self.item(kind, Some(item), &next)?));
        }
        for (place, item) in changed {
            if let Some(former) = self.lists.of_mut(kind).items.get_mut(place) {
                *former = item;
            }
        }
        Ok(())
    }

    fn change_profile(&mut self, command: &Value) -> Result<bool, Why> {
        let is_fallback = |profile: &Value| is_on(profile, "isFallback");
        let own_id = command.get("item").and_then(|item| item.text_at("id")).and_then(id).ok_or(Why::Unreadable)?;
        let had = self.lists.profiles.find(&own_id).is_some_and(|(_, former)| is_fallback(former));
        let (own_id, loosens) = self.change_sorted(Kind::Profiles, Edit::Profile, command)?;
        if had || self.lists.profiles.find(&own_id).is_some_and(|(_, profile)| is_fallback(profile)) {
            self.change_each(Kind::Profiles, |other, profile| Some(set(profile, "isFallback", Some(Value::Bool(other == own_id)))))?;
        }
        Ok(loosens)
    }

    fn delete_profile(&mut self, command: &Value) -> Result<bool, Why> {
        let doomed = command.text_at("id").and_then(id).ok_or(Why::Unreadable)?;
        let (_, profile) = self.lists.profiles.find(&doomed).ok_or(Why::Missing)?;
        if is_on(profile, "isFallback") || self.lists.profiles.shown().count() < 2 {
            return Err(Why::InUse);
        }
        self.lists.profiles.items.retain(|item| item.shown.is_none() || item.id != doomed);
        Ok(true)
    }
}
