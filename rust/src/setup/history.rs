
use super::order::changed_ids;
use super::rules::{chosen, goes_first, is_on, is_only_listed, set, SCANNERS};
use super::{ids, number, Draft, Item, Kind, Lists, Refusal, Why};
use crate::json::Value;
use crate::saved::number::real;
use crate::saved::text::tag;
use crate::tightening::{holds_more_than, Edit};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

const MOST_STEPS: usize = 10;
const COUNTERS: [&str; 2] = ["matchCount", "lastMatchedAt"];
const OBJECTS: [Kind; 3] = [Kind::PortGroups, Kind::AppGroups, Kind::HostGroups];

type Shown = Arc<Value>;

fn own_id(item: &Value) -> &str {
    item.text_at("id").unwrap_or_default()
}

fn is_same(one: &Shown, other: &Shown) -> bool {
    Arc::ptr_eq(one, other) || one == other
}

fn uncounted(rule: &Value) -> Value {
    let rule = set(rule.clone(), "matchCount", Some(Value::Whole(0)));
    set(rule, "lastMatchedAt", None)
}

fn is_same_rule(one: &Shown, other: &Shown) -> bool {
    let kept = |rule: &Shown| -> Vec<(String, Value)> {
        let Value::Object(members) = &**rule else { return Vec::new() };
        members.iter().filter(|(name, _)| !COUNTERS.contains(&name.as_str())).cloned().collect()
    };
    is_same(one, other) || own_id(one) == own_id(other) && kept(one) == kept(other)
}

fn are_same(one: &[Shown], other: &[Shown], is_same: impl Fn(&Shown, &Shown) -> bool) -> bool {
    one.len() == other.len() && one.iter().zip(other).all(|(one, other)| is_same(one, other))
}

fn by_id(items: &[Shown]) -> HashMap<&str, &Shown> {
    items.iter().rev().map(|item| (own_id(item), item)).collect()
}

fn lifetime(rule: &Value) -> Option<&str> {
    rule.get("lifetime").and_then(|lifetime| lifetime.text_at("kind"))
}

fn is_lasting(rule: &Value) -> bool {
    lifetime(rule) == Some("forever")
}

fn is_over(rule: &Value, now: f64) -> bool {
    lifetime(rule) == Some("until") && rule.get("lifetime").and_then(|lifetime| lifetime.get("date")).and_then(real).is_some_and(|end| end <= now)
}

fn only_blocks(rule: &Value) -> bool {
    !is_on(rule, "isManaged") && holds_more_than(Edit::NewRule, None, rule)
}

fn is_same_block(rule: &Value, other: &Value) -> bool {
    let is_block = |rule: &Value| rule.text_at("action") == Some("deny");
    let group = other.text_at("groupID");
    rule.text_at("groupID") == group
        && is_block(rule)
        && is_block(other)
        && (group == Some(SCANNERS) || goes_first(rule) && is_on(other, "isEnabled") && is_lasting(other))
        && rule.get("condition") == other.get("condition")
}

type Enabled = BTreeMap<String, BTreeSet<String>>;

fn enabled(lists: &Lists) -> Enabled {
    lists.profiles.shown().map(|(own_id, profile)| (own_id.to_owned(), changed_ids(profile, "enabledGroupIDs"))).collect()
}

#[derive(Clone, Default)]
struct Snapshot {
    order: Option<Arc<Vec<String>>>,
    rules: Vec<Shown>,
    temporary: Vec<Shown>,
    groups: Vec<Shown>,
    objects: [Vec<Shown>; 3],
    enabled: Enabled,
}

impl Snapshot {
    fn of(lists: &Lists, order: Option<&Arc<Vec<String>>>) -> Snapshot {
        let items = |kind: Kind| lists.of(kind).shown().map(|(_, item)| Arc::clone(item)).collect::<Vec<Shown>>();
        let (rules, temporary) = items(Kind::Rules).into_iter().partition(|rule| is_lasting(rule));
        Snapshot { order: order.cloned(), rules, temporary, groups: items(Kind::Groups), objects: OBJECTS.map(items), enabled: enabled(lists) }
    }

    fn has_groups_of(&self, other: &Snapshot) -> bool {
        are_same(&self.groups, &other.groups, is_same) && self.objects.iter().zip(&other.objects).all(|(one, other)| are_same(one, other, is_same))
    }

    fn is_as(&self, other: &Snapshot) -> bool {
        are_same(&self.rules, &other.rules, is_same_rule) && self.has_groups_of(other) && !self.is_moved_from(other)
    }

    fn is_moved_from(&self, old: &Snapshot) -> bool {
        let Some((new, old)) = self.order.as_ref().zip(old.order.as_ref()).filter(|(new, old)| !Arc::ptr_eq(new, old)) else { return false };
        let (here, there): (HashSet<&String>, HashSet<&String>) = (new.iter().collect(), old.iter().collect());
        !new.iter().filter(|own_id| there.contains(own_id)).eq(old.iter().filter(|own_id| here.contains(own_id)))
    }

    fn summary(&self, old: &Snapshot) -> Summary {
        let (before, after) = (by_id(&old.rules), by_id(&self.rules));
        let (ended_before, ends_now) = (by_id(&old.temporary), by_id(&self.temporary));
        let mut summary = Summary { is_moved: self.is_moved_from(old), has_other_groups: !self.has_groups_of(old), ..Summary::default() };
        for (own_id, rule) in &after {
            match before.get(own_id) {
                Some(former) if is_same_rule(former, rule) => {}
                None if !ended_before.contains_key(own_id) => summary.added = summary.added.saturating_add(1),
                _ => summary.changed = summary.changed.saturating_add(1),
            }
        }
        for own_id in before.keys().filter(|own_id| !after.contains_key(*own_id)) {
            let count = if ends_now.contains_key(own_id) { &mut summary.changed } else { &mut summary.deleted };
            *count = count.saturating_add(1);
        }
        summary
    }
}

#[derive(Clone, Copy, Default)]
struct Summary {
    added: usize,
    deleted: usize,
    changed: usize,
    is_moved: bool,
    has_other_groups: bool,
}

impl Summary {
    fn value(self) -> Value {
        Value::object([
            ("added", number(self.added)),
            ("deleted", number(self.deleted)),
            ("changed", number(self.changed)),
            ("isMoved", Value::Bool(self.is_moved)),
            ("hasOtherGroups", Value::Bool(self.has_other_groups)),
        ])
    }
}

fn plain(section: &Value) -> Value {
    let section = set(section.clone(), "isCollapsed", Some(Value::Bool(false)));
    let section = ["isBelow", "isOff", "keepsAtBottom"].into_iter().fold(section, |section, name| if section.get(name) == Some(&Value::Bool(false)) { set(section, name, None) } else { section });
    ["members", "groups", "excluded"].into_iter().fold(section, |section, name| {
        let ids = changed_ids(&section, name);
        with_ids(section, name, &ids)
    })
}

fn with_ids(section: Value, name: &str, ids: &BTreeSet<String>) -> Value {
    let ids = (name == "members" || !ids.is_empty()).then(|| Value::texts(ids.iter().map(String::as_str)));
    set(section, name, ids)
}

#[derive(Clone, Default)]
struct Beside {
    sections: Vec<Shown>,
    schedules: Vec<Shown>,
    temporary: Vec<Shown>,
    order: Option<Arc<Vec<String>>>,
}

impl Beside {
    fn of(lists: &Lists, order: Option<&Arc<Vec<String>>>) -> Beside {
        Beside {
            sections: lists.separators.shown().map(|(_, section)| Arc::new(plain(section))).collect(),
            schedules: lists.schedules.shown().map(|(_, schedule)| Arc::clone(schedule)).collect(),
            temporary: lists.rules.shown().filter(|(_, rule)| !is_lasting(rule)).map(|(_, rule)| Arc::clone(rule)).collect(),
            order: order.cloned(),
        }
    }

    fn is_as(&self, other: &Beside) -> bool {
        self.order == other.order
            && are_same(&self.sections, &other.sections, is_same)
            && are_same(&self.schedules, &other.schedules, is_same)
            && are_same(&self.temporary, &other.temporary, is_same_rule)
    }
}

#[derive(Clone)]
struct Leap {
    from: Beside,
    to: Beside,
}

impl Leap {
    fn sections(&self, now: &[Shown]) -> Vec<Value> {
        let (present, before, after) = (by_id(now), by_id(&self.from.sections), by_id(&self.to.sections));
        let mut next: Vec<Value> = Vec::new();
        for section in &self.to.sections {
            let here = present.get(own_id(section));
            match before.get(own_id(section)) {
                None => next.push((***here.unwrap_or(&section)).clone()),
                Some(old) => next.extend(here.map(|here| changed(here, old, section))),
            }
        }
        for section in now.iter().filter(|section| !after.contains_key(own_id(section))) {
            let Some(old) = before.get(own_id(section)) else {
                next.push((**section).clone());
                continue;
            };
            let rest = |name| -> BTreeSet<String> { changed_ids(section, name).difference(&changed_ids(old, name)).cloned().collect() };
            let (members, groups) = (rest("members"), rest("groups"));
            if !members.is_empty() || !groups.is_empty() {
                next.push(with_ids(with_ids((**section).clone(), "members", &members), "groups", &groups));
            }
        }
        let (below, mut sorted): (Vec<Value>, Vec<Value>) = next.into_iter().partition(|section| is_on(section, "isBelow"));
        sorted.extend(below);
        sorted
    }

    fn schedules(&self, now: &[Shown], is_used: impl Fn(&str) -> bool) -> Vec<Shown> {
        let (present, before, after) = (by_id(now), by_id(&self.from.schedules), by_id(&self.to.schedules));
        let stays = |schedule: &&Shown| {
            let own_id = own_id(schedule);
            after.contains_key(own_id) || !self.from.schedules.iter().any(|old| is_same(old, schedule)) || is_used(own_id)
        };
        let returns = |schedule: &&Shown| !present.contains_key(own_id(schedule)) && !before.contains_key(own_id(schedule));
        now.iter().filter(stays).chain(self.to.schedules.iter().filter(returns)).cloned().collect()
    }

    fn returning(&self) -> impl Iterator<Item = &Shown> {
        let before = by_id(&self.from.temporary);
        self.to.temporary.iter().filter(move |rule| !before.contains_key(own_id(rule)))
    }

    fn leaving(&self) -> HashSet<&str> {
        let after = by_id(&self.to.temporary);
        self.from.temporary.iter().map(|rule| own_id(rule)).filter(|own_id| !after.contains_key(own_id)).collect()
    }
}

fn changed(here: &Value, old: &Value, new: &Value) -> Value {
    let taken = ["name", "color", "isBelow", "isOff", "automatic", "scheduleID", "keepsAtBottom"].into_iter().fold(here.clone(), |next, name| {
        if here.get(name) == old.get(name) { set(next, name, new.get(name).cloned()) } else { next }
    });
    ["members", "groups", "excluded"].into_iter().fold(taken, |next, name| {
        let (was, will, mut ids) = (changed_ids(old, name), changed_ids(new, name), changed_ids(here, name));
        ids.retain(|own_id| will.contains(own_id) || !was.contains(own_id));
        ids.extend(will.difference(&was).cloned());
        with_ids(next, name, &ids)
    })
}

#[derive(Clone)]
struct Entry {
    before: Snapshot,
    summary: Summary,
    leap: Option<Leap>,
}

#[derive(Clone, Default)]
pub(super) struct History {
    current: Option<Snapshot>,
    held: Option<(Beside, Enabled)>,
    noted: Option<Beside>,
    undo: Vec<Entry>,
    redo: Vec<Entry>,
}

impl History {
    pub(super) fn run(&mut self, block: &Value, lists: &Lists, order: Option<&Arc<Vec<String>>>) -> Option<Vec<(&'static str, Value)>> {
        let mut more = Vec::new();
        match block.text_at("do")? {
            "observe" => self.observe(lists, order),
            "absorb" => self.absorb(Snapshot::of(lists, order)),
            "hold" => self.held = Some((Beside::of(lists, order), enabled(lists))),
            "note" => {
                let (beside, enabled) = self.held.take()?;
                self.noted = Some(beside);
                self.note_groups(enabled);
            }
            "forget" => {
                *self = History::default();
                self.observe(lists, order);
            }
            "next" => {
                let entry = if is_on(block, "isRedo") { self.redo.last() } else { self.undo.last() }?;
                let here = lists.rules.shown().map(|(own_id, _)| own_id).collect::<HashSet<&str>>();
                let asks = |rule: &&Shown| lifetime(rule) == Some("untilQuit") && !only_blocks(rule) && !here.contains(own_id(rule));
                let returning = entry.leap.iter().flat_map(Leap::returning).filter(asks).map(|rule| (**rule).clone()).collect();
                more.push(("returning", Value::List(returning)));
                more.push(("order", entry.before.order.as_ref().map_or(Value::Null, |order| Value::texts(order.iter().map(String::as_str)))));
            }
            _ => return None,
        }
        let title = |steps: &[Entry]| steps.last().map_or(Value::Null, |entry| entry.summary.value());
        more.push(("undo", title(&self.undo)));
        more.push(("redo", title(&self.redo)));
        Some(more)
    }

    fn observe(&mut self, lists: &Lists, order: Option<&Arc<Vec<String>>>) {
        let now = Snapshot::of(lists, order);
        let leap = self.noted.take().and_then(|before| {
            let after = Beside::of(lists, order);
            (!after.is_as(&before)).then_some(Leap { from: after, to: before })
        });
        if let Some(was) = self.current.take().filter(|was| leap.is_some() || !now.is_as(was)) {
            self.undo.push(Entry { summary: now.summary(&was), before: was, leap });
            if self.undo.len() > MOST_STEPS {
                self.undo.remove(0);
            }
            self.redo.clear();
        }
        self.current = Some(now);
    }

    pub(super) fn note_groups_of(&mut self, lists: &Lists) {
        self.note_groups(enabled(lists));
    }

    fn note_groups(&mut self, enabled: Enabled) {
        if let Some(current) = &mut self.current {
            current.enabled = enabled;
        }
    }

    fn absorb(&mut self, now: Snapshot) {
        if let Some(was) = self.current.take().filter(|was| !now.is_as(was)) {
            let (before, after, former_groups) = (by_id(&was.rules), by_id(&now.rules), by_id(&was.groups));
            let absorbed = Absorbed {
                added: now.rules.iter().filter(|rule| !before.contains_key(own_id(rule))).collect(),
                changed: before.into_iter().filter(|(own_id, rule)| after.get(own_id).is_none_or(|now| !is_same_rule(now, rule))).map(|(own_id, rule)| (own_id, (rule, after.get(own_id).copied()))).collect(),
                groups: now.groups.iter().filter(|group| !former_groups.contains_key(own_id(group))).collect(),
                enabled: &now.enabled,
            };
            for entry in self.undo.iter_mut().chain(&mut self.redo) {
                absorbed.go_into(&mut entry.before);
            }
        }
        self.current = Some(now);
    }

    fn step(&mut self, is_redo: bool) -> Option<Entry> {
        let (from, to) = if is_redo { (&mut self.redo, &mut self.undo) } else { (&mut self.undo, &mut self.redo) };
        let now = self.current.take()?;
        let Some(entry) = from.pop() else {
            self.current = Some(now);
            return None;
        };
        let leap = entry.leap.clone().map(|leap| Leap { from: leap.to, to: leap.from });
        to.push(Entry { before: now, summary: entry.summary, leap });
        self.current = Some(entry.before.clone());
        Some(entry)
    }
}

struct Absorbed<'a> {
    added: Vec<&'a Shown>,
    changed: HashMap<&'a str, (&'a Shown, Option<&'a Shown>)>,
    groups: Vec<&'a Shown>,
    enabled: &'a Enabled,
}

impl Absorbed<'_> {
    fn go_into(&self, step: &mut Snapshot) {
        let missing: Vec<Shown> = {
            let known = by_id(&step.rules);
            let is_new = |rule: &&&Shown| !known.contains_key(own_id(rule)) && !step.rules.iter().any(|other| is_same_block(rule, other));
            self.added.iter().filter(is_new).map(|rule| Arc::clone(rule)).collect()
        };
        let rules = std::mem::take(&mut step.rules).into_iter().filter_map(|rule| match self.changed.get(own_id(&rule)) {
            Some((was, now)) if is_same_rule(was, &rule) => now.cloned(),
            _ => Some(rule),
        });
        step.rules = rules.chain(missing).collect();
        step.temporary.retain(|rule| !self.added.iter().any(|added| own_id(added) == own_id(rule)));
        let new: Vec<Shown> = {
            let known = by_id(&step.groups);
            self.groups.iter().filter(|group| !known.contains_key(own_id(group))).map(|group| Arc::clone(group)).collect()
        };
        for (profile, on) in &mut step.enabled {
            let Some(here) = self.enabled.get(profile) else { continue };
            on.extend(new.iter().map(|group| own_id(group)).filter(|group| here.contains(*group)).map(str::to_owned));
        }
        step.groups.extend(new);
    }
}

fn named(rule: &Value) -> impl Iterator<Item = &str> {
    let condition = rule.get("condition");
    let part = |name| condition.and_then(|condition| condition.get(name));
    let of_kind = |name, member| part(name).filter(|part| part.text_at("kind") == Some("group")).and_then(|part| part.text_at(member));
    let port = part("port").and_then(|port| port.get("group")).and_then(|group| group.text_at("_0"));
    let extra = |name| rule.get("extras").and_then(|extras| extras.text_at(name));
    [rule.text_at("groupID"), of_kind("app", "group"), of_kind("server", "value"), port, extra("appGroupID"), extra("hostGroupID")].into_iter().flatten()
}

fn tag_of(rule: &Value) -> Option<String> {
    let app = rule.get("condition").and_then(|condition| condition.get("app"))?;
    app.text_at("tag").filter(|_| app.text_at("kind") == Some("tag")).and_then(tag)
}

fn tags(group: &Value) -> impl Iterator<Item = &str> {
    group.get("tags").map(Value::list).unwrap_or_default().iter().filter_map(Value::text)
}

impl Draft {
    pub(super) fn run_on_history(&mut self, command: &Value) -> Result<bool, Refusal> {
        let whole = |why| (why, None);
        let is_redo = match command.text_at("do") {
            Some("undo") => false,
            Some("redo") => true,
            _ => return Err(whole(Why::Unreadable)),
        };
        let running: HashSet<String> = ids(command, "running").map_err(whole)?.into_iter().collect();
        let history = Arc::make_mut(&mut self.history);
        history.note_groups_of(&self.lists);
        let Entry { before: step, leap, .. } = history.step(is_redo).ok_or(whole(Why::Missing))?;
        let previous: HashSet<String> = self.lists.groups.shown().map(|(own_id, _)| own_id.to_owned()).collect();
        self.put_back_rules(&step, leap.as_ref(), &running).map_err(whole)?;
        let reading = self.reading.take();
        self.put_back_named(&step)?;
        self.reading = reading;
        self.put_back_layout(&step, leap.as_ref()).map_err(whole)?;
        self.switch_groups(&previous, &step.enabled).map_err(whole)?;
        if let Some(leap) = &leap {
            let schedules: Vec<Shown> = self.lists.schedules.shown().map(|(_, schedule)| Arc::clone(schedule)).collect();
            let next = leap.schedules(&schedules, |own_id| self.is_scheduled(own_id));
            self.replace(Kind::Schedules, &next.iter().map(|schedule| (**schedule).clone()).collect::<Vec<Value>>())?;
        }
        Ok(true)
    }

    fn put_back_rules(&mut self, step: &Snapshot, leap: Option<&Leap>, running: &HashSet<String>) -> Result<(), Why> {
        let here: Vec<Shown> = self.lists.rules.shown().map(|(_, rule)| Arc::clone(rule)).collect();
        let (present, now) = (by_id(&here), self.form.now);
        let ending: Vec<&Shown> = step.temporary.iter().filter(|rule| present.get(own_id(rule)).is_some_and(|rule| is_lasting(rule))).collect();
        let still: Vec<&Shown> = here.iter().filter(|rule| !is_lasting(rule) && !is_over(rule, now)).collect();
        let gives_way = |rule: &Shown| {
            let is_gone = !present.contains_key(own_id(rule));
            is_only_listed(rule) && ending.iter().chain(still.iter().filter(|_| is_gone)).any(|block| is_same_block(block, rule))
        };
        let returned = |rule: &Shown| -> Value {
            let Some(current) = present.get(own_id(rule)) else { return uncounted(rule) };
            let rule = if is_on(current, "isEnabled") { chosen((**rule).clone()) } else { (**rule).clone() };
            COUNTERS.into_iter().fold(rule, |rule, name| set(rule, name, current.get(name).cloned()))
        };
        let kept: Vec<Value> = step.rules.iter().filter(|rule| !gives_way(rule)).chain(ending.iter().copied()).map(returned).collect();
        let returning: HashSet<&str> = kept.iter().map(own_id).collect();
        let leaving = leap.map(Leap::leaving).unwrap_or_default();
        let may_return = |rule: &Shown| !is_over(rule, now) && (lifetime(rule) != Some("untilQuit") || only_blocks(rule) || running.contains(own_id(rule)));
        let staying = here.iter().filter(|rule| !is_lasting(rule) && !leaving.contains(own_id(rule)));
        let back = leap.into_iter().flat_map(Leap::returning).filter(|rule| !present.contains_key(own_id(rule)) && may_return(rule));
        let temporary: Vec<Value> = staying
            .chain(back)
            .filter(|rule| !returning.contains(own_id(rule)))
            .filter(|rule| !kept.iter().any(|block| is_same_block(rule, block)))
            .map(|rule| (**rule).clone())
            .collect();
        let former = self.places(Kind::Rules);
        let items = kept.iter().chain(&temporary).map(|rule| {
            let former = former.get(own_id(rule)).and_then(|place| self.lists.rules.items.get(*place));
            match former {
                Some(item) if item.shown.as_deref() == Some(rule) => Ok(item.clone()),
                _ => self.item(Kind::Rules, former, rule),
            }
        });
        let mut items: Vec<Item> = items.collect::<Result<_, Why>>()?;
        items.extend(self.lists.rules.items.iter().filter(|item| item.shown.is_none()).cloned());
        self.lists.rules.items = items;
        Ok(())
    }

    fn put_back_named(&mut self, step: &Snapshot) -> Result<(), Refusal> {
        let used: HashSet<String> = {
            let theirs: HashSet<&str> = step.objects.iter().flatten().flat_map(|group| tags(group)).collect();
            let missing: HashSet<String> = self.lists.rules.shown().filter_map(|(_, rule)| tag_of(rule)).filter(|tag| !theirs.contains(tag.as_str())).collect();
            let tagged = self.lists.app_groups.shown().filter(|(_, group)| tags(group).any(|tag| missing.contains(tag))).map(|(own_id, _)| own_id);
            self.lists.rules.shown().flat_map(|(_, rule)| named(rule)).chain(tagged).map(str::to_owned).collect()
        };
        for (kind, old) in std::iter::once((Kind::Groups, &step.groups)).chain(OBJECTS.into_iter().zip(&step.objects)) {
            let known = by_id(old);
            let needed = self.lists.of(kind).shown().filter(|(own_id, _)| used.contains(*own_id) && !known.contains_key(own_id));
            let next: Vec<Value> = old.iter().chain(needed.map(|(_, item)| item)).map(|item| (**item).clone()).collect();
            self.replace(kind, &next)?;
        }
        Ok(())
    }

    fn put_back_layout(&mut self, step: &Snapshot, leap: Option<&Leap>) -> Result<(), Why> {
        if let Some(leap) = leap {
            if leap.from.order.is_none() != leap.to.order.is_none() && self.layout.order.is_none() == leap.from.order.is_none() {
                self.layout.order.clone_from(&leap.to.order);
            }
            let present: Vec<Shown> = self.lists.separators.shown().map(|(_, section)| Arc::new(plain(section))).collect();
            let folded: HashSet<String> = self.lists.separators.shown().filter(|(_, section)| is_on(section, "isCollapsed")).map(|(own_id, _)| own_id.to_owned()).collect();
            let next = leap.sections(&present).into_iter().map(|section| {
                let is_folded = folded.contains(own_id(&section));
                set(section, "isCollapsed", Some(Value::Bool(is_folded)))
            });
            let next = next.map(|section| self.item(Kind::Separators, self.lists.separators.find(own_id(&section)).map(|(item, _)| item), &section)).collect::<Result<Vec<Item>, Why>>()?;
            self.put_back_sections(next);
        }
        if self.layout.order.is_some() {
            if let Some(order) = &step.order {
                self.set_order((**order).clone());
            }
        }
        Ok(())
    }

    fn switch_groups(&mut self, previous: &HashSet<String>, was_on: &Enabled) -> Result<(), Why> {
        let present: HashSet<String> = self.lists.groups.shown().map(|(own_id, _)| own_id.to_owned()).collect();
        let returned: BTreeSet<String> = present.difference(previous).cloned().collect();
        let gone: HashSet<&String> = previous.difference(&present).collect();
        if returned.is_empty() && gone.is_empty() {
            return Ok(());
        }
        let loose: HashSet<&str> = self.lists.rules.shown().filter(|(_, rule)| !only_blocks(rule)).filter_map(|(_, rule)| rule.text_at("groupID")).collect();
        let blocking: BTreeSet<String> = returned.iter().filter(|group| !loose.contains(group.as_str())).cloned().collect();
        self.change_each(Kind::Profiles, |own_id, profile| {
            let was = changed_ids(&profile, "enabledGroupIDs");
            let mut on: BTreeSet<String> = was.iter().filter(|group| !gone.contains(group) && !returned.contains(*group)).cloned().collect();
            match was_on.get(own_id) {
                Some(had) => on.extend(had.intersection(&returned).cloned()),
                None => on.extend(blocking.iter().cloned()),
            }
            (on != was).then(|| set(profile, "enabledGroupIDs", Some(Value::texts(on.iter().map(String::as_str)))))
        })
    }

    fn is_scheduled(&self, schedule: &str) -> bool {
        [Kind::Rules, Kind::Separators, Kind::AppGroups, Kind::Profiles].into_iter().any(|kind| self.lists.of(kind).items.iter().any(|item| item.follows(schedule)))
    }
}
