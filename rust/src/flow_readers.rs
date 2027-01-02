
use crate::datapath::{rest, Rest};
use std::collections::{HashMap, HashSet, VecDeque};

const NAME_READS: u8 = 32;

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reader {
    Rest = 0,
    Inspection = 1,
    Name = 2,
    Judgement = 3,
    Lookup = 4,
    Undecided = 5,
}

#[derive(Clone, Copy)]
struct Inspection {
    lingers: bool,
    reads_name: bool,
}

#[derive(Default)]
struct Entry {
    waits: bool,
    is_judged: bool,
    inspection: Option<Inspection>,
    name_reads: u8,
    queries: Option<HashMap<u16, String>>,
    late: bool,
}

impl Entry {
    fn is_empty(&self) -> bool {
        !self.waits && !self.is_judged && self.inspection.is_none() && self.name_reads == 0 && self.queries.is_none() && !self.late
    }
}

pub mod state {
    pub const WAITS: u16 = 1;
    pub const INSPECTED: u16 = 2;
    pub const LINGERS: u16 = 4;
    pub const NAMED: u16 = 8;
    pub const LOOKUP: u16 = 16;
    pub const LATE: u16 = 32;
    pub const REFUSED: u16 = 64;
    pub const READS_NAME: u16 = 128;
    pub const JUDGED: u16 = 256;
}

pub struct Readers {
    flows: HashMap<u128, Entry>,
    slots: usize,
    most_slots: usize,
    most_queries: usize,
    refused: HashSet<u128>,
    refusals: VecDeque<u128>,
    most_refused: usize,
}

impl Readers {
    pub fn new(most_slots: usize, most_queries: usize, most_refused: usize) -> Self {
        Self {
            flows: HashMap::new(),
            slots: 0,
            most_slots,
            most_queries: most_queries.max(1),
            refused: HashSet::new(),
            refusals: VecDeque::new(),
            most_refused: most_refused.max(1),
        }
    }

    pub fn len(&self) -> usize {
        self.flows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    #[cfg(test)]
    pub fn slots(&self) -> usize {
        self.slots
    }

    pub fn is_undecided(&self, id: u128) -> bool {
        self.flows.get(&id).is_some_and(|entry| entry.waits || entry.is_judged)
    }

    pub fn wait(&mut self, id: u128) {
        self.flows.entry(id).or_default().waits = true;
    }

    pub fn inspect(&mut self, id: u128, reads_name: bool) -> bool {
        self.end_inspection(id);
        if self.slots >= self.most_slots {
            return false;
        }
        self.slots = self.slots.saturating_add(1);
        self.flows.entry(id).or_default().inspection = Some(Inspection { lingers: false, reads_name });
        true
    }

    pub fn read_name(&mut self, id: u128) {
        self.flows.entry(id).or_default().name_reads = NAME_READS;
    }

    pub fn look_up(&mut self, id: u128) {
        self.flows.entry(id).or_default().queries = Some(HashMap::new());
    }

    pub fn set_late(&mut self, id: u128, late: bool) {
        self.change(id, late, |entry| entry.late = late);
    }

    pub fn next(&mut self, id: u128, outbound: bool) -> Reader {
        let Some(entry) = self.flows.get(&id) else { return Reader::Rest };
        if entry.inspection.is_some() {
            Reader::Inspection
        } else if outbound && entry.name_reads > 0 {
            Reader::Name
        } else if entry.waits {
            self.change(id, false, |entry| (entry.waits, entry.is_judged) = (false, true));
            Reader::Judgement
        } else if entry.is_judged {
            Reader::Undecided
        } else if entry.queries.is_some() {
            Reader::Lookup
        } else {
            Reader::Rest
        }
    }

    pub fn name_read(&mut self, id: u128, needs_more: bool) -> bool {
        let mut goes_on = false;
        self.change(id, false, |entry| {
            entry.name_reads = if needs_more { entry.name_reads.saturating_sub(1) } else { 0 };
            goes_on = entry.name_reads > 0;
        });
        goes_on
    }

    pub fn end_inspection(&mut self, id: u128) {
        let mut had_slot = false;
        self.change(id, false, |entry| had_slot = entry.inspection.take().is_some_and(|inspection| !inspection.lingers));
        if had_slot {
            self.slots = self.slots.saturating_sub(1);
        }
    }

    pub fn linger(&mut self, id: u128) {
        if let Some(inspection) = self.flows.get_mut(&id).and_then(|entry| entry.inspection.as_mut()).filter(|inspection| !inspection.lingers) {
            inspection.lingers = true;
            self.slots = self.slots.saturating_sub(1);
        }
    }

    pub fn asked(&mut self, id: u128, query: u16, name: &str) {
        let most = self.most_queries;
        if let Some(queries) = self.flows.get_mut(&id).and_then(|entry| entry.queries.as_mut()) {
            if queries.len() >= most {
                queries.clear();
            }
            queries.insert(query, name.to_owned());
        }
    }

    pub fn answers(&mut self, id: u128, query: u16, name: &str) -> bool {
        let Some(queries) = self.flows.get_mut(&id).and_then(|entry| entry.queries.as_mut()) else { return false };
        queries.get(&query).is_some_and(|asked| asked == name) && queries.remove(&query).is_some()
    }

    pub fn rest(&self, id: u128, awaits_proxy: bool, relays: bool) -> Rest {
        let entry = self.flows.get(&id);
        rest(entry.is_some_and(|entry| entry.queries.is_some()), awaits_proxy, entry.is_some_and(|entry| entry.late) && !relays)
    }

    pub fn forget(&mut self, id: u128) {
        if self.flows.remove(&id).and_then(|entry| entry.inspection).is_some_and(|inspection| !inspection.lingers) {
            self.slots = self.slots.saturating_sub(1);
        }
    }

    pub fn refuse(&mut self, id: u128) {
        self.forget(id);
        if !self.refused.insert(id) {
            return;
        }
        if self.refusals.len() >= self.most_refused {
            if let Some(oldest) = self.refusals.pop_front() {
                self.refused.remove(&oldest);
            }
        }
        self.refusals.push_back(id);
    }

    pub fn is_refused(&self, id: u128) -> bool {
        self.refused.contains(&id)
    }

    pub fn renew(&mut self, id: u128) {
        self.forget(id);
        if self.refused.remove(&id) {
            self.refusals.retain(|refused| *refused != id);
        }
    }

    pub fn state(&self, id: u128) -> u16 {
        let refused = if self.is_refused(id) { state::REFUSED } else { 0 };
        let Some(entry) = self.flows.get(&id) else { return refused };
        let inspection = entry.inspection;
        [
            (entry.waits, state::WAITS),
            (entry.is_judged, state::JUDGED),
            (inspection.is_some(), state::INSPECTED),
            (inspection.is_some_and(|inspection| inspection.lingers), state::LINGERS),
            (inspection.is_some_and(|inspection| inspection.reads_name), state::READS_NAME),
            (entry.name_reads > 0, state::NAMED),
            (entry.queries.is_some(), state::LOOKUP),
            (entry.late, state::LATE),
        ]
        .iter()
        .filter(|(holds, _)| *holds)
        .fold(refused, |all, (_, bit)| all | bit)
    }

    fn change(&mut self, id: u128, adds: bool, change: impl FnOnce(&mut Entry)) {
        if adds {
            self.flows.entry(id).or_default();
        }
        let Some(entry) = self.flows.get_mut(&id) else { return };
        change(entry);
        if entry.is_empty() {
            self.flows.remove(&id);
        }
    }
}

#[cfg(test)]
mod tests;
