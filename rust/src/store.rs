
pub mod asked;
pub mod before;
pub mod copies;
pub mod history;
pub mod macports;
pub mod write;

use crate::blocklist::entry;
use crate::ffi::sqlite::statements::{APP_GROUPS, BLOCKLISTS, ENTRIES, PROFILES, RULES, RULE_GROUPS, SETTING};
use crate::ffi::sqlite::{Bound, Database, Failure, Sql};
use crate::json::Value;
use crate::names::Names;
use crate::saved::listed::{listed, Listed};
use crate::saved::one_by_one::{read_settings, Goes, Settings};
use crate::saved::settings::SETTINGS;
use crate::saved::{early_feed_key, ordered, read, Form, Model};
use std::collections::{BTreeSet, HashMap};

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum Part {
    #[default]
    RuleGroups,
    Rules,
    AppGroups,
    Profiles,
    Blocklists,
    HostGroups,
    PortGroups,
    Schedules,
    Settings,
}

impl Part {
    pub const ALL: [Part; 9] = [
        Part::RuleGroups, Part::Rules, Part::AppGroups, Part::Profiles, Part::Blocklists, Part::HostGroups, Part::PortGroups, Part::Schedules,
        Part::Settings,
    ];

    pub fn numbered(number: u8) -> Option<Part> {
        Part::ALL.get(usize::from(number)).copied()
    }

    fn model(self) -> Model {
        match self {
            Part::RuleGroups => Model::RuleGroup,
            Part::Rules => Model::Rule,
            Part::AppGroups => Model::AppGroup,
            Part::Profiles => Model::Profile,
            Part::Blocklists => Model::Blocklist,
            Part::HostGroups => Model::HostGroup,
            Part::PortGroups => Model::PortGroup,
            Part::Schedules => Model::Schedule,
            Part::Settings => Model::Settings,
        }
    }

    fn place(self) -> Place {
        match self {
            Part::RuleGroups => Place::Rows(RULE_GROUPS),
            Part::Rules => Place::Rows(RULES),
            Part::AppGroups => Place::Rows(APP_GROUPS),
            Part::Profiles => Place::Rows(PROFILES),
            Part::Blocklists => Place::Rows(BLOCKLISTS),
            Part::HostGroups => Place::Setting("hostGroups", "hostGroups.unreadable"),
            Part::PortGroups => Place::Setting("portGroups", "portGroups.unreadable"),
            Part::Schedules => Place::Setting("schedules", "schedules.unreadable"),
            Part::Settings => Place::Setting("appSettings", "appSettings.unreadable"),
        }
    }
}

enum Place {
    Rows(Sql),
    Setting(&'static str, &'static str),
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum Source {
    #[default]
    Missing,
    Saved,
    Copy,
    Unreadable,
}

#[derive(Default)]
pub struct Setup {
    parts: [(Part, Listed, Source); 9],
    entries: Vec<Names>,
    settings: Settings,
    pub feed_keys: Vec<(String, String)>,
}

impl Setup {
    pub fn read(database: &Database, now: f64) -> Result<Setup, Failure> {
        database.at_once(|| {
            let mut setup = Setup::default();
            for (part, (at, items, source)) in Part::ALL.into_iter().zip(&mut setup.parts) {
                *at = part;
                match part.place() {
                    Place::Rows(sql) => {
                        *items = rows(database, sql, part.model(), now, &mut setup.feed_keys)?;
                    }
                    Place::Setting(key, copy) if part == Part::Settings => {
                        let is_whole = |settings: &Settings| settings.damaged.is_empty();
                        let (found, from) = chosen(database, key, copy, read_settings, is_whole)?;
                        (setup.settings, *source) = (found.or_else(|| read_settings("{}")).unwrap_or_default(), from);
                    }
                    Place::Setting(key, copy) => {
                        let (found, from) = chosen(database, key, copy, |text| listed(part.model(), text), |found| found.refused.is_empty())?;
                        (*items, *source) = (found.unwrap_or_default(), from);
                    }
                }
            }
            let lists = setup.items(Part::Blocklists).iter().map(|list| entries(database, list.text_at("id").unwrap_or_default()));
            setup.entries = lists.collect::<Result<_, _>>()?;
            Ok(setup)
        })
    }

    pub fn items(&self, part: Part) -> &[Value] {
        self.parts.get(part as usize).map_or(&[], |(_, listed, _)| &listed.items)
    }

    pub fn refused(&self, part: Part) -> usize {
        if part == Part::Settings {
            return self.settings.damaged.len();
        }
        self.parts.get(part as usize).map_or(0, |(_, listed, _)| listed.refused.len())
    }

    pub fn source(&self, part: Part) -> Source {
        self.parts.get(part as usize).map_or(Source::Missing, |(_, _, source)| *source)
    }

    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    pub fn holds(&self, whom: Goes) -> bool {
        self.source(Part::Settings) == Source::Unreadable || self.settings.holds(whom)
    }

    pub fn entries(&self, list: usize) -> Option<&Names> {
        self.entries.get(list)
    }

    pub fn differences(&self, part: Part, other: &Value) -> Option<Differences> {
        if part == Part::Settings {
            let (ours, theirs) = (&self.settings.values, ordered(Model::Settings, other));
            let names: BTreeSet<&str> = [ours.members()?, theirs.members()?].into_iter().flatten().map(|(name, _)| name.as_str()).collect();
            let written = |settings: &Value, name: &str| settings.get(name).map(Value::write);
            let different = names.into_iter().filter(|name| written(ours, name) != written(&theirs, name));
            let place = |name: &str| SETTINGS.iter().position(|setting| setting.field.name == name).unwrap_or(SETTINGS.len());
            let mut places: Vec<usize> = different.map(place).collect();
            places.sort_unstable();
            return Some(Differences { count: places.len(), places });
        }
        let (_, listed, _) = self.parts.get(part as usize)?;
        let ours: Vec<String> = listed.items.iter().map(Value::write).collect();
        let theirs: Vec<String> = other.items()?.iter().map(|value| ordered(part.model(), value).write()).collect();
        let mut left: HashMap<&str, usize> = HashMap::new();
        for item in &theirs {
            let count = left.entry(item).or_default();
            *count = count.saturating_add(1);
        }
        let mut places = Vec::new();
        for (index, item) in ours.iter().enumerate() {
            match left.get_mut(item.as_str()).filter(|count| **count > 0) {
                Some(count) => *count = count.saturating_sub(1),
                None => places.push(listed.place(index)),
            }
        }
        let only_theirs = left.values().fold(0, |sum: usize, count| sum.saturating_add(*count));
        Some(Differences { count: places.len().max(only_theirs).max(usize::from(ours != theirs)), places })
    }

    pub fn refused_places(&self, part: Part) -> &[usize] {
        self.parts.get(part as usize).map_or(&[], |(_, listed, _)| &listed.refused)
    }
}

#[derive(Debug, PartialEq)]
pub struct Differences {
    pub count: usize,
    pub places: Vec<usize>,
}

fn rows(database: &Database, sql: Sql, model: Model, now: f64, keys: &mut Vec<(String, String)>) -> Result<Listed, Failure> {
    let mut found = Listed::default();
    database.each(sql, &[], |row| {
        let saved = row.bytes(0).and_then(Value::read_saved);
        let item = saved.as_ref().and_then(|saved| read(model, saved, Form { since_1970: true, now }));
        let id = item.as_ref().and_then(|item| item.text_at("id"));
        if let (Model::Blocklist, Some(key), Some(id)) = (model, saved.as_ref().and_then(early_feed_key), id) {
            keys.push((id.to_owned(), key.to_owned()));
        }
        found.add(item);
    })?;
    Ok(found)
}

fn entries(database: &Database, list: &str) -> Result<Names, Failure> {
    let mut names = Names::default();
    database.each(ENTRIES, &[Bound::Text(list)], |row| {
        if let Some((kind, text)) = row.text(0).as_deref().and_then(entry) {
            names.add(text.as_bytes(), kind);
        }
    })?;
    names.shrink();
    Ok(names)
}

fn setting(database: &Database, key: &str) -> Result<Option<String>, Failure> {
    let mut found = None;
    database.each(SETTING, &[Bound::Text(key)], |row| found = row.text(0))?;
    Ok(found)
}

fn chosen<T>(
    database: &Database, key: &str, copy: &str, read: impl Fn(&str) -> Option<T>, is_whole: impl Fn(&T) -> bool,
) -> Result<(Option<T>, Source), Failure> {
    if let Some(found) = setting(database, copy)?.and_then(|text| read(&text)).filter(is_whole) {
        return Ok((Some(found), Source::Copy));
    }
    let Some(saved) = setting(database, key)? else { return Ok((None, Source::Missing)) };
    let found = read(&saved);
    let source = if found.is_some() { Source::Saved } else { Source::Unreadable };
    Ok((found, source))
}

#[cfg(test)]
mod tests;
