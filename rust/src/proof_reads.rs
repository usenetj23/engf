
use std::collections::{HashMap, VecDeque};

pub const WIDTH: usize = 4;
pub const PER_VOLUME: usize = 2;
pub const MOST_WAITING: usize = 256;
pub const PER_PROGRAM: usize = 32;
pub const PAUSE: f64 = 60.0;
pub const MOST_HANGING: usize = 4;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Authorization = 0,
    Notice = 1,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Asked {
    Waits = 0,
    Slow = 3,
    Busy = 6,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Outcome {
    Unnamed = 0,
    Named = 1,
    LeftOut = 2,
}

pub fn outcome(answer: u8, kind: Kind) -> Outcome {
    const PROVEN: u8 = 0;
    const BUSY: u8 = Asked::Busy as u8;
    match (answer, kind) {
        (PROVEN, _) => Outcome::Named,
        (BUSY, Kind::Notice) => Outcome::LeftOut,
        _ => Outcome::Unnamed,
    }
}

struct Read {
    program: u64,
    volume: u64,
    began: f64,
    events: [usize; 2],
}

pub struct Reads {
    running: Vec<Read>,
    waiting: VecDeque<Read>,
    slow_until: HashMap<u64, f64>,
    slow_after: f64,
}

impl Reads {
    pub fn new(slow_after: f64) -> Self {
        Self { running: Vec::new(), waiting: VecDeque::new(), slow_until: HashMap::new(), slow_after }
    }

    pub fn ask(&mut self, program: u64, volume: u64, kind: Kind, now: f64) -> Asked {
        if self.is_slow(volume, now) || self.running.iter().any(|read| read.program == program && self.is_late(read, now)) {
            return Asked::Slow;
        }
        let of_kind = |read: &Read| read.events.get(kind as usize).copied().unwrap_or(0);
        if self.running.iter().chain(&self.waiting).map(of_kind).sum::<usize>() >= MOST_WAITING {
            return Asked::Busy;
        }
        if !self.running.iter().chain(&self.waiting).any(|read| read.program == program) {
            self.waiting.push_back(Read { program, volume, began: 0.0, events: [0; 2] });
        }
        let Some(events) = self.events(program, kind).filter(|events| **events < PER_PROGRAM) else { return Asked::Busy };
        *events = events.saturating_add(1);
        Asked::Waits
    }

    pub fn next(&mut self, now: f64) -> Option<u64> {
        if self.running.iter().filter(|read| !self.is_late(read, now)).count() >= WIDTH {
            return None;
        }
        let has_place = |read: &Read| {
            !self.is_slow(read.volume, now) && self.running.iter().filter(|other| other.volume == read.volume && !self.is_late(other, now)).count() < PER_VOLUME
        };
        let place = self.waiting.iter().position(has_place)?;
        let read = self.waiting.remove(place)?;
        let program = read.program;
        self.running.push(Read { began: now, ..read });
        Some(program)
    }

    pub fn left(&mut self, program: u64, kind: Kind) -> bool {
        if let Some(events) = self.events(program, kind) {
            *events = events.saturating_sub(1);
        }
        let before = self.waiting.len();
        self.waiting.retain(|read| read.program != program || read.events != [0; 2]);
        self.waiting.len() < before
    }

    pub fn ended(&mut self, program: u64, now: f64) {
        self.slow_until.retain(|_, until| *until > now);
        let Some(place) = self.running.iter().position(|read| read.program == program) else { return };
        let read = self.running.swap_remove(place);
        if self.is_late(&read, now) {
            self.slow_until.insert(read.volume, now + PAUSE);
        }
    }

    pub fn given_up(&mut self, now: f64) -> Option<u64> {
        let place = self.waiting.iter().position(|read| self.is_slow(read.volume, now))?;
        self.waiting.remove(place).map(|read| read.program)
    }

    fn events(&mut self, program: u64, kind: Kind) -> Option<&mut usize> {
        self.running.iter_mut().chain(&mut self.waiting).find(|read| read.program == program)?.events.get_mut(kind as usize)
    }

    fn is_late(&self, read: &Read, now: f64) -> bool {
        now - read.began >= self.slow_after
    }

    fn is_slow(&self, volume: u64, now: f64) -> bool {
        let mut late = self.running.iter().filter(|read| read.volume == volume && self.is_late(read, now));
        self.slow_until.get(&volume).is_some_and(|until| *until > now)
            || late.clone().any(|read| now - read.began < self.slow_after + PAUSE)
            || late.nth(MOST_HANGING.saturating_sub(1)).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::Kind::{Authorization, Notice};
    use super::*;

    fn asked(programs: &[(u64, u64)]) -> Reads {
        let mut reads = Reads::new(5.0);
        assert!(programs.iter().all(|(program, volume)| reads.ask(*program, *volume, Authorization, 0.0) == Asked::Waits));
        reads
    }

    fn started(reads: &mut Reads, now: f64) -> Vec<u64> {
        std::iter::from_fn(|| reads.next(now)).collect()
    }

    #[test]
    fn one_volume_never_has_all_the_places() {
        let mut reads = asked(&[(1, 7), (2, 7), (3, 7), (4, 8), (5, 8), (6, 9)]);
        assert_eq!(started(&mut reads, 0.0), [1, 2, 4, 5]);
        reads.ended(4, 0.1);
        assert_eq!(started(&mut reads, 0.1), [6]);
        reads.ended(1, 0.1);
        assert_eq!(started(&mut reads, 0.1), [3]);
    }

    #[test]
    fn a_program_is_read_once_for_all_who_wait() {
        let mut reads = asked(&[(1, 7), (1, 7)]);
        assert_eq!(started(&mut reads, 0.0), [1]);
        assert!(reads.ask(1, 7, Notice, 0.0) == Asked::Waits && started(&mut reads, 0.0).is_empty());
    }

    #[test]
    fn room_is_kept_for_others() {
        let mut reads = Reads::new(5.0);
        let mut fill = |kind: Kind, programs: std::ops::Range<u64>| programs.map(|program| (0..40).filter(|_| reads.ask(program, 7, kind, 0.0) == Asked::Waits).count()).collect::<Vec<_>>();
        assert_eq!(fill(Notice, 1..10), [32, 32, 32, 32, 32, 32, 32, 32, 0]);
        assert_eq!(fill(Authorization, 1..10), [32, 32, 32, 32, 32, 32, 32, 32, 0]);
        assert!(!reads.left(1, Notice) && reads.ask(2, 7, Notice, 0.0) == Asked::Busy && reads.ask(1, 7, Authorization, 0.0) == Asked::Busy);
        assert!(reads.ask(1, 7, Notice, 0.0) == Asked::Waits && reads.ask(1, 7, Notice, 0.0) == Asked::Busy);
        assert_eq!(started(&mut reads, 0.0), [1, 2]);
        reads.ended(1, 0.0);
        assert_eq!(reads.ask(10, 7, Authorization, 0.0), Asked::Waits);
    }

    #[test]
    fn an_event_in_a_hurry_makes_no_volume_slow() {
        let mut reads = asked(&[(1, 7), (1, 7), (2, 7), (3, 7)]);
        assert_eq!(started(&mut reads, 0.0), [1, 2]);
        assert!(!reads.left(1, Authorization) && !reads.left(1, Authorization) && reads.left(3, Authorization));
        assert!(reads.given_up(4.9).is_none() && reads.ask(4, 7, Authorization, 4.9) == Asked::Waits);
        reads.ended(1, 4.9);
        assert_eq!(started(&mut reads, 4.9), [4]);
    }

    #[test]
    fn a_volume_with_a_slow_read_is_left_alone() {
        let mut reads = asked(&[(1, 7), (2, 7), (3, 7), (4, 8)]);
        assert_eq!(started(&mut reads, 0.0), [1, 2, 4]);
        reads.ended(2, 1.0);
        reads.ended(4, 1.0);
        assert_eq!((reads.given_up(4.9), reads.given_up(5.0), reads.given_up(5.0)), (None, Some(3), None));
        assert_eq!([7, 8].map(|volume| reads.ask(5, volume, Authorization, 5.0)), [Asked::Slow, Asked::Waits]);
        reads.ended(1, 20.0);
        assert_eq!([79.9, 80.1].map(|now| reads.ask(6, 7, Authorization, now)), [Asked::Slow, Asked::Waits]);
    }

    #[test]
    fn a_read_that_hangs_gives_its_place_back() {
        let mut reads = asked(&[(1, 7)]);
        assert_eq!(started(&mut reads, 0.0), [1]);
        assert_eq!([64.9, 65.1].map(|now| reads.ask(2, 7, Authorization, now)), [Asked::Slow, Asked::Waits]);
        assert_eq!((reads.ask(1, 7, Authorization, 65.1), started(&mut reads, 65.1)), (Asked::Slow, vec![2]));
        assert!(reads.ask(3, 7, Authorization, 65.2) == Asked::Waits && started(&mut reads, 65.2) == [3]);
        assert!(reads.ask(4, 7, Authorization, 200.0) == Asked::Waits && started(&mut reads, 200.0) == [4]);
        assert_eq!(reads.ask(5, 7, Authorization, 1000.0), Asked::Slow);
        reads.ended(1, 1000.0);
        assert_eq!([1059.0, 1061.0].map(|now| reads.ask(5, 7, Authorization, now)), [Asked::Slow, Asked::Waits]);
    }

    #[test]
    fn volumes_that_hang_leave_room_for_others() {
        let mut reads = asked(&[(1, 7), (2, 7), (3, 8), (4, 8), (5, 9)]);
        assert_eq!(started(&mut reads, 0.0), [1, 2, 3, 4]);
        assert!(started(&mut reads, 4.9).is_empty());
        assert_eq!(started(&mut reads, 5.0), [5]);
    }

    #[test]
    fn only_a_proof_names_and_only_a_notice_is_left_out() {
        assert_eq!([Authorization, Notice].map(|kind| outcome(0, kind)), [Outcome::Named; 2]);
        for answer in 1..=u8::MAX {
            assert_eq!(outcome(answer, Authorization), Outcome::Unnamed);
            assert_eq!(outcome(answer, Notice), if answer == 6 { Outcome::LeftOut } else { Outcome::Unnamed });
        }
    }
}
