
use super::condition::{Id, Server};
use super::connection::Connection;
use super::Rules;
use crate::blocked::{Address, Index};
use crate::dns_servers::ignores_aliases;
use crate::programs::{Action, App};
use crate::wire::Reader;
use std::sync::Arc;

const ALIAS: Server = Server { rank: 3, detail: 0 };

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum View {
    InForce = 0,
    Reported = 1,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Status {
    Off,
    On,
    ReportOnly,
}

pub struct List {
    pub id: Id,
    status: Status,
    is_for_browsers: bool,
    schedule: u32,
    group_schedule: u32,
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Slot {
    pub list: u32,
    pub index: u32,
}

#[derive(Default)]
struct Shelf {
    index: Option<Arc<Index>>,
    lists: Vec<u32>,
}

#[derive(Default)]
pub struct Lists {
    all: Vec<List>,
    positions: Vec<u32>,
    shelves: [Vec<Shelf>; 2],
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Hit {
    pub server: Server,
    pub position: u32,
    pub index: u32,
    pub list: u32,
    pub entry: u32,
    pub alias: u32,
    pub reports_only: bool,
}

impl List {
    pub fn read(r: &mut Reader) -> Option<Self> {
        Some(Self {
            id: r.id()?,
            status: match r.u8()? {
                0 => Status::Off,
                1 => Status::On,
                2 => Status::ReportOnly,
                _ => return None,
            },
            is_for_browsers: r.bool()?,
            schedule: r.u32()?,
            group_schedule: r.u32()?,
        })
    }

    fn is_restricted(&self) -> bool {
        self.is_for_browsers || self.schedule != super::ALWAYS || self.group_schedule != super::ALWAYS
    }

    fn applies(&self, c: &Connection, app: &App) -> bool {
        [self.schedule, self.group_schedule].iter().all(|schedule| c.is_in_schedule(*schedule, Action::Deny)) && (!self.is_for_browsers || app.is_browser)
    }
}

impl Hit {
    fn outranks(&self, other: &Self, is_ordered: bool) -> bool {
        (is_ordered && self.position < other.position) || ((!is_ordered || self.position == other.position) && self.server > other.server)
    }
}

impl Lists {
    pub fn new(all: Vec<List>, is_in_profile: impl Fn(&Id) -> bool, positions: Option<Vec<u32>>) -> Self {
        let is_ordered = positions.is_some();
        let positions = positions.unwrap_or_else(|| vec![u32::MAX; all.len()]);
        let shelves = |view: View| {
            let mut active: Vec<(u32, u32, &List)> = (0..).zip(&positions).zip(&all).map(|((number, position), list)| (number, *position, list))
                .filter(|(_, _, list)| list.status == Status::On || (view == View::Reported && list.status == Status::ReportOnly))
                .filter(|(_, _, list)| is_in_profile(&list.id))
                .collect();
            if is_ordered {
                active.sort_by_key(|(_, position, _)| *position);
            }
            let open = active.iter().filter(|(_, _, list)| !list.is_restricted()).map(|(number, _, _)| *number).collect();
            let alone = active.iter().filter(|(_, _, list)| list.is_restricted()).map(|(number, _, _)| vec![*number]);
            [open].into_iter().chain(alone).map(|lists| Shelf { index: None, lists }).collect()
        };
        let reported = if all.iter().any(|list| list.status == Status::ReportOnly) { shelves(View::Reported) } else { Vec::new() };
        let shelves = [shelves(View::InForce), reported];
        Self { all, positions, shelves }
    }

    pub fn reports(&self) -> bool {
        !self.shelves(View::Reported).is_empty()
    }

    fn shelves(&self, view: View) -> &[Shelf] {
        let [in_force, reported] = &self.shelves;
        match view {
            View::InForce => in_force,
            View::Reported => reported,
        }
    }

    pub fn slots(&self, view: View) -> Vec<Slot> {
        (0..).zip(self.shelves(view)).flat_map(|(index, shelf)| shelf.lists.iter().map(move |list| Slot { list: *list, index })).collect()
    }

    pub fn set_index(&mut self, view: View, number: usize, index: Arc<Index>) -> bool {
        let [in_force, reported] = &mut self.shelves;
        let shelves = match view { View::InForce => in_force, View::Reported => reported };
        shelves.get_mut(number).map(|shelf| shelf.index = Some(index)).is_some()
    }

    pub fn is_scheduled(&self, hit: &Hit) -> bool {
        self.shelves(View::InForce).get(hit.index as usize).and_then(|shelf| shelf.lists.get(hit.list as usize)).and_then(|list| self.all.get(*list as usize))
            .is_some_and(|list| list.schedule != super::ALWAYS || list.group_schedule != super::ALWAYS)
    }

    fn position(&self, list: u32) -> u32 {
        self.positions.get(list as usize).copied().unwrap_or(u32::MAX)
    }

    fn listed(&self, view: View, name: Option<&[u8]>, address: Option<Address>, is_ordered: bool, c: &Connection, app: &App) -> Option<Hit> {
        let mut best: Option<Hit> = None;
        for (number, shelf) in (0..).zip(self.shelves(view)) {
            let Some(index) = &shelf.index else { continue };
            let list = |place: u32| shelf.lists.get(place as usize).copied();
            let is_wanted = |place| list(place).and_then(|list| self.all.get(list as usize)).is_some_and(|list| list.applies(c, app));
            let position = |place| list(place).map_or(u32::MAX, |list| self.position(list));
            let Some(found) = index.best(name, address, is_wanted, is_ordered.then_some(&position)) else { continue };
            let (rank, detail) = found.rank();
            let hit = Hit {
                server: Server { rank, detail },
                position: position(found.list),
                index: number,
                list: found.list,
                entry: found.entry,
                alias: 0,
                reports_only: list(found.list).and_then(|list| self.all.get(list as usize)).is_some_and(|list| list.status == Status::ReportOnly),
            };
            if best.is_none_or(|best| hit.outranks(&best, is_ordered)) {
                best = Some(hit);
            }
        }
        best
    }
}

impl Rules {
    pub(super) fn blocked(&self, view: View, c: &Connection, app: &App) -> Option<Hit> {
        let is_ordered = self.settings.is_ordered;
        let name = c.host.filter(|_| !c.is_incoming).map(|_| c.name);
        let mut best = self.lists.listed(view, name, c.address, is_ordered, c, app);
        if !self.settings.follows_aliases || name.is_none() || ignores_aliases(c.port, !c.is_incoming, app.program.is_system_resolver()) {
            return best;
        }
        for (place, (_, alias)) in c.aliases.iter().enumerate() {
            let Some(mut hit) = self.lists.listed(view, Some(alias), None, is_ordered, c, app) else { continue };
            hit.server = ALIAS;
            if best.is_some_and(|best| !hit.outranks(&best, is_ordered)) || self.is_excepted(view, place, c, app) {
                continue;
            }
            hit.alias = u32::try_from(place).unwrap_or(u32::MAX).saturating_add(1);
            best = Some(hit);
        }
        best
    }

    fn is_excepted(&self, view: View, alias: usize, c: &Connection, app: &App) -> bool {
        c.to_alias(alias).is_some_and(|direct| {
            let decision = self.decision(view, &direct, app);
            decision.action == Action::Allow && decision.cause.names_rule()
        })
    }
}
