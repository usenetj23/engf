
use super::groups::whole;
use super::rules::{goes_first, is_on, set, SCANNERS};
use super::{ids, with, Draft, Item, Kind, Refusal, Why};
use crate::json::Value;
use crate::saved::number::real;
use crate::saved::text::id;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

const END: &str = "00000000-0000-0000-0000-0000000E0D0D";
const BLOCKED_TRACKERS: &str = "7AC4E125-0001-4000-8000-00000000B10C";

#[derive(Clone, Default)]
pub(super) struct Layout {
    pub(super) order: Option<Arc<Vec<String>>>,
    places: Arc<BTreeMap<String, String>>,
}

impl Layout {
    pub(super) fn is_shown_as(&self, mirror: &Value) -> bool {
        let order = match mirror.get("ids") {
            None | Some(Value::Null) => Ok(None),
            Some(_) => ids(mirror, "ids").map(Some),
        };
        let Ok((order, places)) = order.and_then(|order| Ok((order, ids(mirror, "places")?))) else { return false };
        let (places, _) = places.as_chunks::<2>();
        let places: BTreeMap<&str, &str> = places.iter().map(|[section, place]| (section.as_str(), place.as_str())).collect();
        order.as_ref() == self.order.as_deref() && places.into_iter().eq(self.places.iter().map(|(section, place)| (section.as_str(), place.as_str())))
    }

    pub(super) fn changes(&self, next: &Layout) -> Option<Value> {
        let mut changes = Vec::new();
        if self.order != next.order {
            changes.push(("order", next.written_order()));
        }
        if self.places != next.places {
            changes.push(("places", next.written_places()));
        }
        (!changes.is_empty()).then(|| Value::Object(changes.into_iter().map(|(name, value)| (name.to_owned(), value)).collect()))
    }

    pub(super) fn whole(&self) -> Value {
        Value::object([("order", self.written_order()), ("places", self.written_places())])
    }

    fn written_order(&self) -> Value {
        let ids = self.order.as_ref().map(|order| ("ids".to_owned(), Value::texts(order.iter().map(String::as_str))));
        Value::Object(ids.into_iter().collect())
    }

    fn written_places(&self) -> Value {
        Value::texts(self.places.iter().flat_map(|(section, place)| [section.as_str(), place.as_str()]))
    }
}

pub(super) struct Reading {
    lists: Vec<String>,
    held: HashSet<String>,
}

impl Reading {
    pub(super) fn read(block: Option<&Value>) -> Option<Reading> {
        let block = block?;
        Some(Reading { lists: ids(block, "lists").ok()?, held: ids(block, "held").ok()?.into_iter().collect() })
    }
}

type Covers = HashMap<String, HashSet<String>>;

fn covers(command: &Value) -> Result<Covers, Why> {
    let Some(Value::List(all)) = command.get("covers") else { return Err(Why::Unreadable) };
    all.iter().map(|one| Ok((one.text_at("id").and_then(id).ok_or(Why::Unreadable)?, ids(one, "by")?.into_iter().collect()))).collect()
}

struct Section<'a> {
    id: &'a str,
    automatic: Option<&'a str>,
    members: HashSet<&'a str>,
    groups: HashSet<&'a str>,
    excluded: HashSet<&'a str>,
}

struct Sections<'a> {
    list: Vec<Section<'a>>,
    of_rules: HashMap<&'a str, Option<&'a str>>,
}

impl<'a> Sections<'a> {
    fn new(sections: &'a [Item], rules: impl Iterator<Item = (&'a str, &'a Arc<Value>)>) -> Sections<'a> {
        let texts = |section: &'a Value, name: &str| -> HashSet<&'a str> { section.get(name).map(Value::list).unwrap_or_default().iter().filter_map(Value::text).collect() };
        let list = sections
            .iter()
            .filter_map(|item| {
                let shown: &'a Value = item.shown.as_ref()?;
                let (members, groups, excluded) = (texts(shown, "members"), texts(shown, "groups"), texts(shown, "excluded"));
                Some(Section { id: &item.id, automatic: shown.text_at("automatic"), members, groups, excluded })
            })
            .collect();
        let mut all = Sections { list, of_rules: HashMap::new() };
        all.of_rules = rules.map(|(own_id, rule)| (own_id, all.holder(own_id, rule))).collect();
        all
    }

    fn holder(&self, own_id: &str, rule: &Value) -> Option<&'a str> {
        let first = goes_first(rule);
        let found = self
            .automatic(rule)
            .and_then(|kind| self.list.iter().find(|section| section.automatic == Some(kind)))
            .or_else(|| self.naming(own_id))
            .or_else(|| {
                let group = rule.text_at("groupID").filter(|_| !first)?;
                self.list.iter().find(|section| section.groups.contains(group) && !section.excluded.contains(own_id))
            });
        found.map(|section| section.id)
    }

    fn automatic(&self, rule: &Value) -> Option<&'static str> {
        let is_offered = |kind| self.list.iter().any(|section| section.automatic == Some(kind));
        if goes_first(rule) {
            return None;
        }
        if is_on(rule, "isUnapproved") && is_offered("unapproved") {
            return Some("unapproved");
        }
        let is_temporary = rule.get("lifetime").and_then(|lifetime| lifetime.text_at("kind")) != Some("forever");
        (is_temporary && rule.text_at("groupID") != Some(SCANNERS) && is_offered("temporary")).then_some("temporary")
    }

    fn naming(&self, own_id: &str) -> Option<&Section<'a>> {
        self.list.iter().find(|section| section.members.contains(own_id))
    }

    fn of(&self, own_id: &str) -> Option<&'a str> {
        self.of_rules.get(own_id).copied().unwrap_or_else(|| self.naming(own_id).map(|section| section.id))
    }

    fn kind(&self, section: &str) -> Option<&'a str> {
        self.list.iter().find(|one| one.id == section)?.automatic
    }

    fn is_held_by_state(&self, own_id: &str) -> bool {
        self.of_rules.get(own_id).copied().flatten().is_some_and(|section| self.kind(section).is_some())
    }
}

fn contiguous<'a>(order: &[&'a str], sections: &Sections) -> Vec<&'a str> {
    let of: Vec<Option<&str>> = order.iter().map(|own_id| sections.of(own_id)).collect();
    let mut members: HashMap<&str, Vec<&'a str>> = HashMap::new();
    let mut anchors: HashMap<&str, (usize, usize)> = HashMap::new();
    let (mut start, mut last) = (0, None);
    for (place, (own_id, section)) in order.iter().zip(&of).enumerate() {
        if last != Some(section) {
            start = place;
        }
        last = Some(section);
        let Some(section) = section else { continue };
        members.entry(section).or_default().push(own_id);
        let length = place.saturating_sub(start).saturating_add(1);
        if anchors.get(section).is_none_or(|(_, longest)| length > *longest) {
            anchors.insert(section, (start, length));
        }
    }
    let mut result = Vec::with_capacity(order.len());
    for (place, (own_id, section)) in order.iter().zip(&of).enumerate() {
        match section {
            None => result.push(*own_id),
            Some(section) if anchors.get(section).is_some_and(|(start, _)| *start == place) => result.extend(members.remove(section).unwrap_or_default()),
            Some(_) => {}
        }
    }
    result
}

fn moving<'a>(moved: &HashSet<&str>, target: Option<&str>, order: &[&'a str]) -> Vec<&'a str> {
    let anchor = target.and_then(|target| order.iter().skip_while(|own_id| **own_id != target).find(|own_id| !moved.contains(**own_id)));
    let (going, mut rest): (Vec<&str>, Vec<&str>) = order.iter().partition(|own_id| moved.contains(**own_id));
    let place = anchor.and_then(|anchor| rest.iter().position(|own_id| own_id == anchor)).unwrap_or(rest.len());
    rest.splice(place..place, going);
    rest
}

fn keeping<'a>(held: impl Fn(&str) -> bool, old: &[&'a str], new: Vec<&'a str>) -> Vec<&'a str> {
    let mut known: HashSet<&str> = new.iter().copied().collect();
    let mut result = new;
    let mut before = None;
    for own_id in old {
        if held(own_id) && known.insert(own_id) {
            let after = before.and_then(|before| result.iter().position(|one| *one == before));
            result.insert(after.map_or(0, |after| after.saturating_add(1)), own_id);
        }
        if known.contains(own_id) {
            before = Some(*own_id);
        }
    }
    result
}

fn boundary(place: usize, order: &[&str], sections: &Sections) -> usize {
    let Some(section) = order.get(place).and_then(|own_id| sections.of(own_id)) else { return place };
    order.iter().position(|own_id| sections.of(own_id) == Some(section)).unwrap_or(place)
}

fn arranged<'a>(moved: &HashSet<&str>, wanted: &[String], order: &[&'a str], sections: &Sections) -> Vec<&'a str> {
    let mut rank: HashMap<&str, usize> = HashMap::new();
    for (place, own_id) in wanted.iter().enumerate() {
        rank.entry(own_id).or_insert(place);
    }
    let is_moving = |own_id: &str| moved.contains(own_id) && rank.contains_key(own_id);
    let mut queues: HashMap<Option<&str>, Vec<&'a str>> = HashMap::new();
    for own_id in order.iter().filter(|own_id| is_moving(own_id)) {
        queues.entry(sections.of(own_id)).or_default().push(own_id);
    }
    let mut queues: HashMap<Option<&str>, _> = queues
        .into_iter()
        .map(|(section, mut queue)| {
            queue.sort_by_key(|own_id| rank.get(own_id));
            (section, queue.into_iter())
        })
        .collect();
    let next = |own_id: &&'a str| if is_moving(own_id) { queues.get_mut(&sections.of(own_id)).and_then(Iterator::next).unwrap_or(own_id) } else { own_id };
    order.iter().map(next).collect()
}

fn owned(order: Vec<&str>) -> Vec<String> {
    order.into_iter().map(str::to_owned).collect()
}

fn borrowed(order: &[String]) -> Vec<&str> {
    order.iter().map(String::as_str).collect()
}

impl Draft {
    fn sections(&self) -> Sections<'_> {
        Sections::new(&self.lists.separators.items, self.lists.rules.shown())
    }

    fn order(&self) -> &[String] {
        self.layout.order.as_ref().map_or(&[], |order| order)
    }

    fn is_ordered(&self) -> bool {
        self.layout.order.is_some()
    }

    fn place(&self, section: &str, sections: &Sections) -> Option<&str> {
        let place = self.layout.places.get(section).map(String::as_str);
        place.or_else(|| self.order().first().map(String::as_str).filter(|_| sections.kind(section) == Some("temporary")))
    }

    fn is_placed_at_top(&self, own_id: &str, rule: &Value, sections: &Sections) -> bool {
        let is_block = matches!(rule.text_at("groupID"), Some(SCANNERS | BLOCKED_TRACKERS));
        if is_on(rule, "isPriority") || goes_first(rule) || rule.text_at("action") == Some("pass") || is_block {
            return true;
        }
        let Some(section) = sections.of(own_id).filter(|section| sections.kind(section) == Some("temporary")) else { return false };
        !self.order().iter().any(|other| other != own_id && sections.of(other) == Some(section))
    }

    fn completed<'a>(&'a self, order: &[&str], lists: &'a [String], covers: &Covers, is_home: bool, sections: &Sections) -> Vec<&'a str> {
        let rules: HashMap<&str, &Arc<Value>> = self.lists.rules.shown().collect();
        let known: HashMap<&str, &'a str> = self.lists.rules.shown().map(|(own_id, _)| own_id).chain(lists.iter().map(String::as_str)).map(|own_id| (own_id, own_id)).collect();
        let mut seen: HashSet<&str> = HashSet::new();
        let present: Vec<&'a str> = order.iter().filter_map(|own_id| known.get(own_id).copied()).filter(|own_id| seen.insert(own_id)).collect();
        let mut result = contiguous(&present, sections);
        let created = |rule: &Value| rule.get("createdAt").and_then(real).unwrap_or(0.0);
        let mut added: Vec<(&'a str, &Arc<Value>)> = self.lists.rules.shown().filter(|(own_id, _)| !seen.contains(own_id)).collect();
        added.sort_by(|one, other| created(one.1).total_cmp(&created(other.1)));
        for (own_id, rule) in added {
            let section = sections.of(own_id);
            let is_top = self.is_placed_at_top(own_id, rule, sections);
            let (cover, exception) = (covers.get(own_id), rule.text_at("exceptionForBlocklistID"));
            let covering = result.iter().position(|other| cover.is_some_and(|cover| cover.contains(*other)) || !rules.contains_key(other) && exception == Some(*other));
            let block = section.and_then(|section| {
                let is_in = |other: &&str| sections.of(other) == Some(section);
                Some((result.iter().position(is_in)?, result.iter().rposition(is_in)?.saturating_add(1)))
            });
            let home = section.filter(|_| is_home).and_then(|section| self.place(section, sections));
            let place = match (block, home) {
                (Some((start, _)), _) if is_top => start,
                (Some((start, end)), _) => covering.unwrap_or(end).clamp(start, end),
                (None, Some(home)) => boundary(result.iter().position(|other| *other == home).unwrap_or(result.len()), &result, sections),
                (None, None) if is_top => boundary(0, &result, sections),
                (None, None) => boundary(covering.unwrap_or(result.len()), &result, sections),
            };
            result.insert(place, own_id);
        }
        for list in lists {
            if seen.contains(list.as_str()) {
                continue;
            }
            let is_any = |condition: &Value, name: &str| condition.get(name).and_then(|value| value.text_at("kind")) == Some("any");
            let takes_all = |own_id: &&str| {
                let Some(rule) = rules.get(own_id).filter(|rule| !is_on(rule, "isPriority")) else { return false };
                let is_any_port = |condition: &Value| condition.get("port").is_some_and(|port| port.get("any").is_some());
                rule.get("condition").is_some_and(|condition| is_any(condition, "app") && is_any(condition, "server") && is_any_port(condition))
            };
            let place = result.iter().position(takes_all).unwrap_or(result.len());
            result.insert(boundary(place, &result, sections), list);
        }
        contiguous(&result, sections)
    }

    fn settled<'a>(&self, order: Vec<&'a str>, sections: &Sections) -> Vec<&'a str> {
        let kept = |kind: Kind| -> HashSet<&str> { self.lists.of(kind).shown().filter(|(_, item)| is_on(item, "keepsAtBottom")).map(|(own_id, _)| own_id).collect() };
        let (in_sections, in_groups) = (kept(Kind::Separators), kept(Kind::Groups));
        if in_sections.is_empty() && in_groups.is_empty() {
            return order;
        }
        let sinking: HashSet<&str> = self.lists.rules.shown().filter(|(_, rule)| !goes_first(rule) && rule.text_at("groupID").is_some_and(|group| in_groups.contains(group))).map(|(own_id, _)| own_id).collect();
        let is_kept = |own_id: &&str| sections.of(own_id).map_or_else(|| sinking.contains(own_id), |section| in_sections.contains(section));
        let (kept, mut rest): (Vec<&str>, Vec<&str>) = order.into_iter().partition(is_kept);
        rest.extend(kept);
        rest
    }

    pub(super) fn set_order(&mut self, next: Vec<String>) {
        if self.layout.order.as_deref() == Some(&next) {
            return;
        }
        let next = if self.reading.is_some() { owned(self.settled(borrowed(&next), &self.sections())) } else { next };
        self.layout.order = Some(Arc::new(next));
    }

    fn reconcile(&mut self, forgotten: &HashSet<String>, covers: &Covers) {
        let Some(next) = self.reconciled(forgotten, covers) else { return };
        self.set_order(next);
        self.record_places();
    }

    fn reconciled(&self, forgotten: &HashSet<String>, covers: &Covers) -> Option<Vec<String>> {
        let (reading, order) = self.reading.as_ref().zip(self.layout.order.as_ref())?;
        let sections = self.sections();
        let old = borrowed(order);
        let kept: Vec<&str> = old.iter().copied().filter(|own_id| !forgotten.contains(*own_id)).collect();
        let next = self.completed(&kept, &reading.lists, covers, true, &sections);
        Some(owned(self.settled(keeping(|own_id| reading.held.contains(own_id), &old, next), &sections)))
    }

    fn record_places(&mut self) {
        if !self.is_ordered() {
            return;
        }
        let mut places = (*self.layout.places).clone();
        let sections = self.sections();
        let mut order = self.order().iter().peekable();
        while let Some(own_id) = order.next() {
            let Some(section) = sections.of(own_id) else { continue };
            match order.peek() {
                Some(next) if sections.of(next) == Some(section) => {}
                next => {
                    places.insert(section.to_owned(), next.map_or(END, |next| next.as_str()).to_owned());
                }
            }
        }
        self.set_places(places);
    }

    fn set_places(&mut self, places: BTreeMap<String, String>) {
        let known = places.into_iter().filter(|(section, _)| self.lists.separators.find(section).is_some()).collect();
        if *self.layout.places != known {
            self.layout.places = Arc::new(known);
        }
    }


    pub(super) fn run_on_order(&mut self, command: &Value) -> Result<bool, Why> {
        let above = |name| match command.get(name) {
            None | Some(Value::Null) => Ok(None),
            Some(place) => place.text().and_then(id).map(Some).ok_or(Why::Unreadable),
        };
        match command.text_at("do") {
            Some("put") if command.get("ids").is_none() => self.layout.order = None,
            Some("put") => self.set_order(ids(command, "ids")?),
            Some("putPlaces") => {
                let given = ids(command, "places")?;
                let (pairs, _) = given.as_chunks::<2>();
                self.layout.places = Arc::new(pairs.iter().cloned().map(|[section, place]| (section, place)).collect());
            }
            Some("reconcile") => self.reconcile(&HashSet::new(), &covers(command)?),
            Some("replace") => self.reconcile(&ids(command, "ids")?.into_iter().collect(), &covers(command)?),
            Some("start") => {
                let next = self.started(&ids(command, "from")?, &covers(command)?)?;
                self.set_order(next);
                self.record_places();
                return Ok(true);
            }
            Some("stop") => {
                let is_any = self.layout.order.take().is_some();
                return Ok(is_any);
            }
            Some("move") => return self.move_rules(&ids(command, "ids")?, above("before")?.as_deref(), above("section")?.as_deref()),
            Some("moveSection") => return self.move_section(&above("id")?.ok_or(Why::Unreadable)?, above("before")?.as_deref()),
            Some("top") => self.place_on_top(&above("id")?.ok_or(Why::Unreadable)?),
            Some("arrange") => {
                let (moved, wanted) = (ids(command, "ids")?, ids(command, "like")?);
                if self.is_ordered() {
                    self.set_order(self.arranged(&moved, &wanted, is_on(command, "isApart")));
                }
            }
            _ => return Err(Why::Unreadable),
        }
        Ok(false)
    }

    fn arranged(&self, moved: &[String], wanted: &[String], is_apart: bool) -> Vec<String> {
        let sections = self.sections();
        let is_top = |own_id: &str| is_apart && self.lists.rules.find(own_id).is_some_and(|(_, rule)| self.is_placed_at_top(own_id, rule, &sections));
        let (top, rest): (HashSet<&str>, HashSet<&str>) = moved.iter().map(String::as_str).partition(|own_id| is_top(own_id));
        let next = arranged(&top, wanted, &borrowed(self.order()), &sections);
        owned(arranged(&rest, wanted, &next, &sections))
    }

    fn started(&self, from: &[String], covers: &Covers) -> Result<Vec<String>, Why> {
        let reading = self.reading.as_ref().ok_or(Why::Unreadable)?;
        let sections = self.sections();
        Ok(owned(self.settled(self.completed(&borrowed(from), &reading.lists, covers, true, &sections), &sections)))
    }

    pub(super) fn ordered(&self, block: &Value) -> Result<Vec<String>, Why> {
        match block.text_at("do") {
            Some("start") => self.started(&ids(block, "from")?, &covers(block)?),
            Some("restored") => {
                let reading = self.reading.as_ref().ok_or(Why::Unreadable)?;
                Ok(owned(self.completed(&borrowed(&ids(block, "from")?), &reading.lists, &covers(block)?, false, &self.sections())))
            }
            Some("keep") => Ok(owned(keeping(|_| true, &borrowed(&ids(block, "of")?), borrowed(&ids(block, "ids")?)))),
            _ => Err(Why::Unreadable),
        }
    }

    fn move_rules(&mut self, moved: &[String], target: Option<&str>, section: Option<&str>) -> Result<bool, Why> {
        let (moved, joining): (Vec<&String>, Vec<&String>) = {
            let sections = self.sections();
            let moved: Vec<&String> = moved.iter().filter(|own_id| !sections.is_held_by_state(own_id) || sections.of(own_id) == section).collect();
            let joining = moved.iter().copied().filter(|own_id| sections.of(own_id) != section).collect();
            (moved, joining)
        };
        if !self.is_ordered() || moved.is_empty() {
            return Ok(false);
        }
        self.assign(&joining.into_iter().cloned().collect::<Vec<_>>(), section)?;
        let next = {
            let sections = self.sections();
            owned(contiguous(&moving(&moved.into_iter().map(String::as_str).collect(), target, &borrowed(self.order())), &sections))
        };
        self.set_order(next);
        self.record_places();
        Ok(true)
    }

    fn move_section(&mut self, section: &str, target: Option<&str>) -> Result<bool, Why> {
        if self.lists.separators.find(section).is_none() {
            return Err(Why::Missing);
        }
        if !self.is_ordered() {
            return Ok(false);
        }
        let (next, anchor) = {
            let sections = self.sections();
            let order = borrowed(self.order());
            let members: HashSet<&str> = order.iter().copied().filter(|own_id| sections.of(own_id) == Some(section)).collect();
            if target.is_some_and(|target| members.contains(target)) {
                return Ok(false);
            }
            let first_of = |target| sections.of(target).and_then(|around| order.iter().copied().find(|own_id| sections.of(own_id) == Some(around))).unwrap_or(target);
            let anchor = target.map(first_of);
            ((!members.is_empty()).then(|| owned(moving(&members, anchor, &order))), anchor.map(str::to_owned))
        };
        match next {
            Some(next) => {
                self.set_order(next);
                self.record_places();
            }
            None => {
                let mut places = (*self.layout.places).clone();
                places.insert(section.to_owned(), anchor.unwrap_or_else(|| END.to_owned()));
                self.set_places(places);
            }
        }
        Ok(true)
    }

    fn place_on_top(&mut self, own_id: &str) {
        let next = {
            let order = borrowed(self.order());
            if self.sections().of(own_id).is_some() || !order.contains(&own_id) {
                return;
            }
            owned(moving(&HashSet::from([own_id]), order.first().copied(), &order))
        };
        self.set_order(next);
    }


    pub(super) fn run_on_separators(&mut self, command: &Value) -> Result<bool, Refusal> {
        let to = |name| match command.get(name) {
            None | Some(Value::Null) => Ok(None),
            Some(place) => place.text().and_then(id).map(Some).ok_or(whole(Why::Unreadable)),
        };
        match command.text_at("do") {
            Some("add") => self.add_section(command).map_err(whole),
            Some("change") => self.change_section(command).map_err(whole),
            Some("delete") => self.delete_section(&to("id")?.ok_or(whole(Why::Unreadable))?).map_err(whole),
            Some("arrange") => self.arrange_sections(command).map_err(whole),
            Some("collapse") => {
                let is_collapsed = command.get("isOn").cloned();
                self.change_each(Kind::Separators, |_, section| Some(with(section, "isCollapsed", |was| is_collapsed.clone().unwrap_or(was)))).map_err(whole)?;
                Ok(false)
            }
            Some("assign") => self.assign(&ids(command, "ids").map_err(whole)?, to("to")?.as_deref()).map_err(whole),
            Some("assignGroups") => self.assign_groups(&ids(command, "ids").map_err(whole)?, to("to")?.as_deref()).map_err(whole),
            Some("put") => {
                let former = self.lists.separators.items.clone();
                self.put(Kind::Separators, command)?;
                self.after_sections(former, is_on(command, "joins"));
                Ok(false)
            }
            _ => Err(whole(Why::Unreadable)),
        }
    }

    pub(super) fn put_back_sections(&mut self, next: Vec<Item>) {
        let former = std::mem::replace(&mut self.lists.separators.items, next);
        if self.reading.is_some() && self.is_ordered() {
            self.join(&former);
        }
    }

    fn join(&mut self, former: &[Item]) {
        let next = {
            let (old, new) = (Sections::new(former, self.lists.rules.shown()), self.sections());
            owned(self.joined(&old, &new))
        };
        self.set_order(next);
    }

    fn after_sections(&mut self, former: Vec<Item>, joins: bool) {
        if self.reading.is_none() || !self.is_ordered() {
            return;
        }
        if joins {
            self.join(&former);
        }
        self.reconcile(&HashSet::new(), &Covers::new());
    }

    fn joined(&self, old: &Sections, new: &Sections) -> Vec<&str> {
        let order = borrowed(self.order());
        let staying: HashSet<&str> = order.iter().filter_map(|own_id| new.of(own_id).filter(|section| old.of(own_id) == Some(section))).collect();
        let is_new = |own_id: &&str| new.of(own_id).is_some_and(|section| old.of(own_id) != Some(section) && (staying.contains(section) || self.place(section, old).is_some()));
        let (coming, mut result): (Vec<&str>, Vec<&str>) = order.into_iter().partition(is_new);
        for own_id in coming {
            let Some(section) = new.of(own_id) else { continue };
            let place = match result.iter().rposition(|other| new.of(other) == Some(section)) {
                Some(last) => last.saturating_add(1),
                None => {
                    let home = self.place(section, old).and_then(|home| result.iter().position(|other| *other == home));
                    boundary(home.unwrap_or(result.len()), &result, new)
                }
            };
            result.insert(place, own_id);
        }
        result
    }

    fn add_section(&mut self, command: &Value) -> Result<bool, Why> {
        let former = self.lists.separators.items.clone();
        let own_id = self.append_item(Kind::Separators, command)?;
        let Some(new) = self.lists.separators.items.pop() else { return Err(Why::Missing) };
        let kind = new.shown.as_ref().and_then(|section| section.text_at("automatic")).map(str::to_owned);
        if kind.is_some() && self.lists.separators.shown().any(|(_, section)| section.text_at("automatic") == kind.as_deref()) {
            return Err(Why::Present);
        }
        let is_below = |item: &Item| item.shown.as_ref().is_some_and(|section| is_on(section, "isBelow"));
        let items = &mut self.lists.separators.items;
        let place = if kind.as_deref() == Some("temporary") { 0 } else { items.iter().position(is_below).unwrap_or(items.len()) };
        items.insert(place, new);
        debug_assert!(self.lists.separators.holds(&own_id));
        self.after_sections(former, kind.is_some());
        Ok(kind.is_some() && self.is_ordered())
    }

    fn change_section(&mut self, command: &Value) -> Result<bool, Why> {
        let given = command.get("item").ok_or(Why::Unreadable)?;
        let (own_id, new) = self.read_named(Kind::Separators, given)?;
        let (_, shown) = self.lists.separators.find(&own_id).ok_or(Why::Missing)?;
        let plain = |section: &Value| ["name", "color", "isCollapsed"].into_iter().fold(section.clone(), |section, name| set(section, name, None));
        let loosens = plain(shown) != plain(&new);
        let former = self.lists.separators.items.clone();
        self.change_each(Kind::Separators, |other, _| (other == own_id).then(|| new.clone()))?;
        self.after_sections(former, false);
        Ok(loosens)
    }

    fn delete_section(&mut self, doomed: &str) -> Result<bool, Why> {
        if self.lists.separators.find(doomed).is_none() {
            return Err(Why::Missing);
        }
        let former = self.lists.separators.items.clone();
        self.lists.separators.items.retain(|item| item.shown.is_none() || item.id != doomed);
        self.after_sections(former, false);
        Ok(true)
    }

    fn arrange_sections(&mut self, command: &Value) -> Result<bool, Why> {
        let (above, below) = (ids(command, "above")?, ids(command, "below")?);
        let former = self.lists.separators.items.clone();
        let mut left: HashMap<String, Item> = former.iter().filter(|item| item.shown.is_some()).map(|item| (item.id.clone(), item.clone())).collect();
        let mut next = Vec::with_capacity(former.len());
        for (own_id, is_below) in above.iter().map(|own_id| (own_id, false)).chain(below.iter().map(|own_id| (own_id, true))) {
            let item = left.remove(own_id).ok_or(Why::Missing)?;
            let Some(shown) = &item.shown else { continue };
            let moved = set((**shown).clone(), "isBelow", is_below.then_some(Value::Bool(true)));
            next.push(if is_on(shown, "isBelow") == is_below { item } else { self.item(Kind::Separators, Some(&item), &moved)? });
        }
        if !left.is_empty() {
            return Err(Why::Missing);
        }
        next.extend(former.iter().filter(|item| item.shown.is_none()).cloned());
        let is_same = next.iter().map(|item| (&item.id, &item.shown)).eq(former.iter().map(|item| (&item.id, &item.shown)));
        if is_same {
            return Ok(false);
        }
        self.lists.separators.items = next;
        self.after_sections(former, false);
        Ok(self.is_ordered())
    }

    fn takes(&self, section: Option<&str>) -> Result<bool, Why> {
        let Some(section) = section else { return Ok(true) };
        self.lists.separators.find(section).map(|(_, found)| found.text_at("automatic").is_none()).ok_or(Why::Missing)
    }

    fn assign(&mut self, moved: &[String], to: Option<&str>) -> Result<bool, Why> {
        let (moved, groups): (HashSet<String>, HashMap<String, String>) = {
            let sections = self.sections();
            let is_free = |own_id: &&String| !sections.is_held_by_state(own_id) && self.lists.separators.find(own_id).is_none();
            let moved: HashSet<String> = moved.iter().filter(is_free).cloned().collect();
            let groups = self.lists.rules.shown().filter(|(own_id, _)| moved.contains(*own_id));
            let groups = groups.filter_map(|(own_id, rule)| Some((own_id.to_owned(), rule.text_at("groupID")?.to_owned()))).collect();
            (moved, groups)
        };
        if moved.is_empty() || !self.takes(to)? {
            return Ok(false);
        }
        self.change_sections(|own_id, section| {
            if Some(own_id) == to {
                let section = changed(section, "members", |members| members.extend(moved.iter().cloned()));
                return without_ids(section, "excluded", &moved);
            }
            let section = without_ids(section, "members", &moved);
            let held = held_groups(&section);
            let out: Vec<String> = groups.iter().filter(|(_, group)| to.is_none() && held.contains(*group)).map(|(own_id, _)| own_id.clone()).collect();
            if out.is_empty() { section } else { changed(section, "excluded", |excluded| excluded.extend(out)) }
        })?;
        Ok(true)
    }

    fn assign_groups(&mut self, moved: &[String], to: Option<&str>) -> Result<bool, Why> {
        let moved: HashSet<String> = moved.iter().filter(|own_id| self.lists.groups.find(own_id).is_some()).cloned().collect();
        if moved.is_empty() || !self.takes(to)? {
            return Ok(false);
        }
        let theirs = self.lists.rules.shown().filter(|(_, rule)| rule.text_at("groupID").is_some_and(|group| moved.contains(group)));
        let theirs: HashSet<String> = theirs.map(|(own_id, _)| own_id.to_owned()).collect();
        self.change_sections(|own_id, section| {
            let section = without_ids(without_ids(section, "members", &theirs), "excluded", &theirs);
            let mut held = held_groups(&section);
            if Some(own_id) == to { held.extend(moved.iter().cloned()) } else { held.retain(|group| !moved.contains(group)) }
            if held == held_groups(&section) {
                return section;
            }
            let held = (!held.is_empty()).then(|| Value::texts(held.iter().map(String::as_str)));
            set(section, "groups", held)
        })?;
        Ok(true)
    }

    fn change_sections(&mut self, change: impl Fn(&str, Value) -> Value) -> Result<(), Why> {
        let former = self.lists.separators.items.clone();
        self.change_each(Kind::Separators, |own_id, section| Some(change(own_id, section)))?;
        let is_any = former.iter().zip(&self.lists.separators.items).any(|(one, other)| !Arc::ptr_eq(&one.saved, &other.saved));
        if is_any {
            self.after_sections(former, true);
        }
        Ok(())
    }
}

pub(super) fn changed_ids(section: &Value, name: &str) -> BTreeSet<String> {
    section.get(name).map(Value::list).unwrap_or_default().iter().filter_map(Value::text).map(str::to_owned).collect()
}

fn held_groups(section: &Value) -> BTreeSet<String> {
    changed_ids(section, "groups")
}

fn changed(section: Value, name: &str, change: impl FnOnce(&mut BTreeSet<String>)) -> Value {
    let former = changed_ids(&section, name);
    let mut ids = former.clone();
    change(&mut ids);
    if ids == former && section.get(name).is_some() { section } else { set(section, name, Some(Value::texts(ids.iter().map(String::as_str)))) }
}

fn without_ids(section: Value, name: &str, gone: &HashSet<String>) -> Value {
    if section.get(name).is_none() { section } else { changed(section, name, |ids| ids.retain(|own_id| !gone.contains(own_id))) }
}
