
use super::differs::is_same_value;
use super::listing::{entry, Known, Lists};
use super::number::real;
use super::ordered::ordered;
use super::review::{has_same_conditions, id, ids, is_loose, opened_by_itself, with_id};
use super::settings_values::is_same;
use super::weakened::{is_on, items, with};
use super::Model;
use crate::filter::objects::servers;
use crate::json::Value;
use crate::pcap::block::Block;
use std::collections::{BTreeSet, HashMap, HashSet};

const MOST_ENTRIES: usize = 5_000;
const OWN: [&str; 11] = [
    "id", "createdAt", "modifiedAt", "lastMatchedAt", "matchCount", "groupID", "sortOrder", "isUnapproved", "isAutomaticBlock", "sectionScheduleID", "exceptionForBlocklistID",
];

type Longer = (usize, Vec<String>);

#[derive(Debug, Default, PartialEq)]
pub struct Offer {
    pub added: Vec<usize>,
    pub changed: Vec<usize>,
    pub deletions: Vec<usize>,
    pub app_groups: Vec<usize>,
    pub host_groups: Vec<usize>,
    pub port_groups: Vec<usize>,
    pub blocked: Vec<Longer>,
    pub allowed: Vec<Longer>,
    pub profiles: Vec<Profile>,
}

#[derive(Debug, PartialEq)]
pub struct Profile {
    pub place: usize,
    pub is_new: bool,
    pub needs_look: bool,
    pub groups: BTreeSet<String>,
    pub lists: BTreeSet<String>,
}

struct Question<'a> {
    whole: &'a Value,
    mine: &'a Value,
    theirs: &'a Value,
    rules: Vec<Known<'a>>,
    offered: Vec<Known<'a>>,
    passing: Vec<Known<'a>>,
    by_id: HashMap<&'a str, usize>,
    lists: Lists<'a>,
    offered_lists: Lists<'a>,
}

fn known(rules: &[Value]) -> Vec<Known<'_>> {
    rules.iter().map(Known::new).collect()
}

fn text<'a>(item: &'a Value, name: &str) -> &'a str {
    item.text_at(name).unwrap_or_default()
}

fn last_change(rule: &Value) -> Option<f64> {
    rule.get("modifiedAt").and_then(real).or_else(|| rule.get("createdAt").and_then(real))
}

fn is_here(question: &Value, item: &Value) -> bool {
    item.text_at("machineID").is_none_or(|machine| is_same(Some(machine), question.text_at("here")))
}

fn times<'a>(stones: impl Iterator<Item = &'a Value>) -> HashMap<&'a str, f64> {
    let mut times = HashMap::new();
    for stone in stones {
        if let (Some(id), Some(at)) = (id(stone), stone.get("at").and_then(real)) {
            times.entry(id).and_modify(|time: &mut f64| *time = time.max(at)).or_insert(at);
        }
    }
    times
}

fn says_the_same(model: Model, one: &Value, other: &Value, except: &[&str]) -> bool {
    let (one, other) = (ordered(model, one), ordered(model, other));
    let mut names = [&one, &other].into_iter().flat_map(|item| item.members().unwrap_or_default()).map(|(name, _)| name.as_str());
    names.all(|name| except.contains(&name) || is_same_value(one.get(name), other.get(name)))
}

impl<'a> Question<'a> {
    fn new(whole: &'a Value) -> Option<Self> {
        let (mine, theirs) = (whole.get("mine")?, whole.get("theirs")?);
        let rules = known(items(mine, "rules"));
        let mut by_id = HashMap::new();
        for (place, rule) in rules.iter().enumerate() {
            by_id.entry(rule.id).or_insert(place);
        }
        Some(Question {
            whole, mine, theirs, rules, by_id, offered: known(items(theirs, "rules")), passing: known(items(mine, "passing")),
            lists: Lists::new(items(mine, "hostGroups").iter()), offered_lists: Lists::new(items(theirs, "hostGroups").iter().filter(|list| is_here(whole, list))),
        })
    }

    fn here(&self, id: &str) -> Option<&Known<'a>> {
        self.rules.get(*self.by_id.get(id)?)
    }

    fn is_listed(&self, rule: &Known) -> bool {
        self.rules.iter().any(|holder| self.lists.hold(rule, &self.offered_lists, holder))
    }

    fn is_decided_otherwise<'b>(&self, rule: &Known, server: &str, entry: Option<&str>, mut by: impl Iterator<Item = &'b Known<'b>>) -> bool {
        by.any(|other| {
            let decides = is_on(other.value, "isEnabled") && other.action != rule.action && other.action != "pass" && other.rest == rule.rest;
            decides && (other.server == server || entry.is_some_and(|entry| other.is_plain && self.lists.own(other).is_some_and(|list| list.holds(entry))))
        })
    }

    fn deleted_here(&self) -> HashMap<&'a str, f64> {
        let mut offered = HashMap::new();
        for rule in &self.offered {
            offered.entry(rule.id).or_insert(rule);
        }
        times(items(self.mine, "deleted").iter().filter(|stone| {
            let rule = id(stone).and_then(|id| offered.get(id)).filter(|rule| is_on(stone, "isMerged") && rule.action != "allow");
            rule.is_none_or(|rule| self.is_decided_otherwise(rule, &rule.server, None, self.rules.iter().chain(&self.passing)))
        }))
    }

    fn may_replace(&self, mine: &Known, theirs: &Known) -> bool {
        if !mine.has_own_list() && !theirs.has_own_list() {
            return true;
        }
        if mine.action != "allow" && theirs.action == "allow" {
            return false;
        }
        let Some(held) = self.lists.own(mine) else { return true };
        let Some(list) = self.offered_lists.own(theirs) else { return false };
        mine.action != "deny" || list.holds_all(held)
    }

    fn rules(&self, offer: &mut Offer) {
        let now = self.whole.get("now").and_then(real);
        let deleted = self.deleted_here();
        let said: HashSet<(&str, &str)> = self.rules.iter().map(|rule| (rule.action, rule.condition.as_str())).collect();
        let mut stricter = Vec::new();
        for (place, rule) in self.offered.iter().enumerate() {
            let changed_at = last_change(rule.value);
            let ends = rule.value.get("lifetime").filter(|lifetime| lifetime.text_at("kind") == Some("until")).and_then(|lifetime| lifetime.get("date")).and_then(real);
            let is_over = ends.is_some_and(|end| now.is_none_or(|now| end <= now));
            let Some(mine) = self.here(rule.id) else {
                let is_deleted = deleted.get(rule.id).is_some_and(|at| changed_at.is_none_or(|changed| changed <= *at));
                if !is_over && !is_deleted && !said.contains(&(rule.action, rule.condition.as_str())) && !self.is_listed(rule) {
                    offer.added.push(place);
                }
                continue;
            };
            let is_newer = !is_over && changed_at > last_change(mine.value) && !says_the_same(Model::Rule, rule.value, mine.value, &OWN);
            let is_stricter = ["deny", "ask"].contains(&rule.action) && is_on(rule.value, "isEnabled") && rule.has_own_list()
                && self.rules.iter().any(|mine| mine.id == rule.id && mine.action == "allow" && mine.has_own_list());
            if (is_newer || is_stricter) && self.may_replace(mine, rule) {
                if is_newer { &mut offer.changed } else { &mut stricter }.push(place);
            }
        }
        offer.changed.append(&mut stricter);
        let built_in = ids(self.whole, "builtIn");
        let gone = times(items(self.theirs, "deletedRules").iter());
        offer.deletions = self.rules.iter().enumerate().filter(|(_, rule)| {
            let is_older = gone.get(rule.id).is_some_and(|at| last_change(rule.value).is_some_and(|changed| changed <= *at));
            is_older && !built_in.contains(rule.id) && (rule.action != "deny" || !rule.has_own_list())
        }).map(|(place, _)| place).collect();
    }

    fn longer(&self, action: &str) -> Vec<Longer> {
        self.offered.iter().filter(|rule| rule.action == action && self.here(rule.id).is_some_and(|mine| mine.action == action)).filter_map(|rule| {
            let (theirs, mine) = (self.offered_lists.own(rule)?, self.lists.named(rule.id)?);
            let added = theirs.entries.iter().filter(|text| {
                let Some(server) = servers(text).into_iter().next().filter(|_| !mine.holds(text)) else { return false };
                let (server, entry) = entry(server);
                !self.is_decided_otherwise(rule, &server, entry.as_deref().filter(|_| action == "allow"), self.rules.iter())
            });
            let added: Vec<String> = added.take(MOST_ENTRIES.saturating_sub(mine.entries.len())).map(|text| (*text).to_owned()).collect();
            (!added.is_empty()).then_some((mine.place, added))
        }).collect()
    }

    fn differing(&self, name: &str, model: Model, but: &HashSet<&str>) -> Vec<usize> {
        let mine = items(self.mine, name);
        let differs = |item: &Value| with_id(mine, id(item)).is_some_and(|mine| !says_the_same(model, item, mine, &[]));
        let theirs = items(self.theirs, name).iter().enumerate();
        theirs.filter(|(_, item)| is_here(self.whole, item) && !but.contains(text(item, "id")) && differs(item)).map(|(place, _)| place).collect()
    }

    fn mapped(&self, profile: &Value, mine: Option<&Value>) -> (BTreeSet<String>, BTreeSet<String>) {
        let (here, there) = (items(self.mine, "groups"), items(self.theirs, "groups"));
        let named = |group: &Value| there.iter().any(|other| id(other) == id(group) || is_same(other.text_at("name"), group.text_at("name")));
        let same = |wanted: &str| {
            let name = with_id(there, Some(wanted)).and_then(|group| group.text_at("name"));
            here.iter().find(|group| id(group) == Some(wanted) || is_same(group.text_at("name"), name)).and_then(id)
        };
        let (used, held) = (ids(profile, "enabledGroupIDs"), mine.map(|mine| ids(mine, "enabledGroupIDs")).unwrap_or_default());
        let mut groups: BTreeSet<&str> = used.into_iter().filter_map(same).collect();
        let shared: HashSet<&str> = here.iter().filter(|group| named(group)).filter_map(id).collect();
        groups.extend(held.iter().copied().filter(|id| !shared.contains(id)));

        let known = ids(self.mine, "listIDs");
        let mut lists: BTreeSet<&str> = ids(profile, "enabledBlocklistIDs").into_iter().filter(|id| known.contains(id)).collect();
        let subscriptions = || items(self.mine, "subscriptions").iter().filter_map(|one| Some((one.text_at("groupID")?, one.text_at("listID")?)));
        if let Some(mine) = mine {
            let own = ids(mine, "enabledBlocklistIDs");
            for (_, list) in subscriptions() {
                if own.contains(list) { lists.insert(list) } else { lists.remove(list) };
            }
        }
        for (group, list) in subscriptions() {
            if !groups.contains(group) {
                lists.remove(list);
            } else if !held.contains(group) {
                lists.insert(list);
            }
        }
        let owned = |ids: BTreeSet<&str>| ids.into_iter().map(str::to_owned).collect();
        (owned(groups), owned(lists))
    }

    fn profiles(&self) -> Vec<Profile> {
        let here = items(self.mine, "profiles");
        items(self.theirs, "profiles").iter().enumerate().filter_map(|(place, theirs)| {
            let mine = with_id(here, id(theirs));
            let (groups, lists) = self.mapped(theirs, mine);
            let Some(mine) = mine else {
                return Some(Profile { place, is_new: true, needs_look: is_loose(theirs), groups, lists });
            };
            let list = |ids: &BTreeSet<String>| Some(Value::texts(ids.iter().map(String::as_str)));
            let kept = ["sortOrder", "isFallback"].iter().fold(theirs.clone(), |profile, name| with(&profile, name, mine.get(name).cloned()));
            let result = with(&with(&kept, "enabledGroupIDs", list(&groups)), "enabledBlocklistIDs", list(&lists));
            if !is_here(self.whole, theirs) || says_the_same(Model::Profile, &result, mine, &[]) {
                return None;
            }
            let needs_look = is_loose(&result) || !has_same_conditions(&result, mine) || !opened_by_itself(&result, mine).is_empty()
                || !ids(mine, "enabledBlocklistIDs").iter().all(|id| lists.contains(*id));
            Some(Profile { place, is_new: false, needs_look, groups, lists })
        }).collect()
    }
}

pub fn offer(question: &Value) -> Option<Offer> {
    let question = Question::new(question)?;
    let mut offer = Offer::default();
    question.rules(&mut offer);
    let own: HashSet<&str> = question.offered.iter().chain(&question.rules).filter(|rule| rule.has_own_list()).map(|rule| rule.id).collect();
    offer.app_groups = question.differing("appGroups", Model::AppGroup, &HashSet::new());
    offer.host_groups = question.differing("hostGroups", Model::HostGroup, &own);
    offer.port_groups = question.differing("portGroups", Model::PortGroup, &HashSet::new());
    offer.blocked = question.longer("deny");
    offer.allowed = question.longer("allow");
    offer.profiles = question.profiles();
    Some(offer)
}

fn number(place: usize) -> u64 {
    place.try_into().unwrap_or(u64::MAX)
}

impl Offer {
    pub fn write(&self, out: &mut Block) {
        for places in [&self.added, &self.changed, &self.deletions, &self.app_groups, &self.host_groups, &self.port_groups] {
            out.list(places, |out, place| out.u64(number(*place)));
        }
        for lists in [&self.blocked, &self.allowed] {
            out.list(lists, |out, (place, added)| {
                out.u64(number(*place));
                out.list(added, |out, text| out.text(text));
            });
        }
        out.list(&self.profiles, |out, profile| {
            out.u64(number(profile.place));
            out.u8(u8::from(profile.is_new));
            out.u8(u8::from(profile.needs_look));
            for ids in [&profile.groups, &profile.lists] {
                let ids: Vec<&String> = ids.iter().collect();
                out.list(&ids, |out, id| out.text(id));
            }
        });
    }
}

#[cfg(test)]
#[path = "offered_tests.rs"]
mod tests;
