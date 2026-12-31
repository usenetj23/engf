
use std::collections::HashMap;
use std::sync::Arc;

pub type Program = Arc<[u8]>;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Execution {
    pub pid: i32,
    pub version: i32,
}

struct Entry {
    program: Program,
    sequence: u64,
    ended: Option<f64>,
}

struct Vouched {
    version: i32,
    program: Program,
}

pub struct Table {
    entries: HashMap<Execution, Entry>,
    current: HashMap<i32, i32>,
    vouched: HashMap<i32, Vouched>,
    sequence: u64,
    last_prune: f64,
    capacity: usize,
    grace: f64,
    eviction_batch: usize,
}

const PRUNE_INTERVAL: f64 = 1.0;

impl Table {
    pub fn new(capacity: usize, grace: f64, eviction_batch: usize) -> Self {
        Self {
            entries: HashMap::new(), current: HashMap::new(), vouched: HashMap::new(), sequence: 0, last_prune: 0.0, capacity: capacity.max(1), grace,
            eviction_batch: eviction_batch.max(1),
        }
    }

    pub fn running(&self) -> usize {
        self.current.len()
    }

    pub fn stored(&self) -> usize {
        self.entries.len()
    }

    pub fn executed(&mut self, execution: Execution, program: Program, now: f64) {
        if self.current.get(&execution.pid) != Some(&execution.version) {
            self.end(execution.pid, now);
        }
        self.prune(now);
        if !self.entries.contains_key(&execution) && self.entries.len() >= self.capacity {
            self.evict();
        }
        self.sequence = self.sequence.wrapping_add(1);
        self.entries.insert(execution, Entry { program, sequence: self.sequence, ended: None });
        self.current.insert(execution.pid, execution.version);
    }

    pub fn replaced(&mut self, execution: Execution, now: f64) {
        if self.current.get(&execution.pid).is_some_and(|known| execution.version.wrapping_sub(*known) > 0) {
            self.end(execution.pid, now);
        }
    }

    pub fn forked(&mut self, child: Execution, parent: Execution, now: f64) {
        match self.find(parent, now).cloned() {
            Some(program) => self.executed(child, program, now),
            None => self.end(child.pid, now),
        }
    }

    pub fn exited(&mut self, execution: Execution, now: f64) {
        if self.current.get(&execution.pid) == Some(&execution.version) {
            self.end(execution.pid, now);
        }
        if self.vouched.get(&execution.pid).is_some_and(|vouch| vouch.version == execution.version) {
            self.vouched.remove(&execution.pid);
        }
    }

    pub fn learned(&mut self, execution: Execution, program: Program, now: f64) {
        if self.current.get(&execution.pid).is_some_and(|known| execution.version.wrapping_sub(*known) <= 0) {
            return;
        }
        self.executed(execution, program, now);
    }

    pub fn vouch(&mut self, execution: Execution, program: Program) {
        self.vouched.insert(execution.pid, Vouched { version: execution.version, program });
    }

    pub fn forget(&mut self, pid: i32) {
        self.vouched.remove(&pid);
    }

    pub fn find(&self, execution: Execution, now: f64) -> Option<&Program> {
        if let Some(vouch) = self.vouched.get(&execution.pid).filter(|vouch| vouch.version == execution.version) {
            return Some(&vouch.program);
        }
        self.entries.get(&execution).filter(|entry| !is_over(entry, now, self.grace)).map(|entry| &entry.program)
    }

    fn end(&mut self, pid: i32, now: f64) {
        let Some(version) = self.current.remove(&pid) else { return };
        if let Some(entry) = self.entries.get_mut(&Execution { pid, version }) {
            entry.ended = Some(now);
        }
    }

    fn prune(&mut self, now: f64) {
        if now - self.last_prune < PRUNE_INTERVAL {
            return;
        }
        self.last_prune = now;
        if self.entries.len() > self.current.len() {
            let grace = self.grace;
            self.entries.retain(|_, entry| !is_over(entry, now, grace));
        }
    }

    fn evict(&mut self) {
        let mut order: Vec<(bool, u64, Execution)> =
            self.entries.iter().map(|(execution, entry)| (entry.ended.is_none(), entry.sequence, *execution)).collect();
        order.sort_unstable_by_key(|(runs, sequence, _)| (*runs, *sequence));
        for (_, _, execution) in order.into_iter().take(self.eviction_batch) {
            self.entries.remove(&execution);
            if self.current.get(&execution.pid) == Some(&execution.version) {
                self.current.remove(&execution.pid);
            }
        }
    }
}

fn is_over(entry: &Entry, now: f64, grace: f64) -> bool {
    entry.ended.is_some_and(|ended| now - ended > grace)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(pid: i32, version: i32) -> Execution {
        Execution { pid, version }
    }

    #[test]
    fn a_program_not_known_yet_ends_the_one_before_it() {
        let mut table = Table::new(8, 5.0, 2);
        table.executed(run(1, 1), b"a"[..].into(), 10.0);
        table.replaced(run(1, 1), 10.0);
        table.replaced(run(2, 1), 10.0);
        assert_eq!(table.running(), 1);
        table.replaced(run(1, 2), 10.0);
        assert!(table.find(run(1, 1), 15.0).is_some() && table.find(run(1, 1), 15.1).is_none() && table.find(run(1, 2), 10.0).is_none());
        table.learned(run(1, 2), b"b"[..].into(), 11.0);
        assert_eq!(table.find(run(1, 2), 99.0).map(|p| &**p), Some(&b"b"[..]));
        table.replaced(run(1, 1), 12.0);
        assert!(table.running() == 1 && table.find(run(1, 2), 99.0).is_some());
    }

    #[test]
    fn a_vouch_ends_with_the_program_it_was_for() {
        let mut table = Table::new(8, 5.0, 2);
        table.vouch(run(1, 5), b"own"[..].into());
        assert!(table.find(run(1, 5), 0.0).is_some() && table.find(run(1, 6), 0.0).is_none());
        table.exited(run(1, 4), 0.0);
        assert!(table.find(run(1, 5), 0.0).is_some());
        table.exited(run(1, 5), 0.0);
        assert!(table.find(run(1, 5), 0.0).is_none());
    }

    #[test]
    fn an_ended_execution_answers_for_the_grace_only() {
        let mut table = Table::new(8, 5.0, 2);
        table.executed(run(1, 1), b"a"[..].into(), 10.0);
        table.executed(run(1, 2), b"b"[..].into(), 11.0);
        assert_eq!(table.find(run(1, 1), 16.0).map(|p| &**p), Some(&b"a"[..]));
        assert!(table.find(run(1, 1), 16.1).is_none() && table.find(run(1, 2), 99.0).is_some());
        table.learned(run(1, i32::MIN), b"c"[..].into(), 99.0);
        assert!(table.find(run(1, i32::MIN), 99.0).is_some());
    }

    #[test]
    fn a_full_table_drops_what_ended_first() {
        let mut table = Table::new(3, 100.0, 1);
        for pid in 1..=3 {
            table.executed(run(pid, 1), b"p"[..].into(), 0.0);
        }
        table.exited(run(2, 1), 0.0);
        table.executed(run(4, 1), b"p"[..].into(), 0.0);
        assert!(table.stored() == 3 && table.running() == 3 && table.find(run(1, 1), 0.0).is_some() && table.find(run(2, 1), 0.0).is_none());
    }
}
