
use std::collections::VecDeque;

const MAXIMUM_WAITING: usize = 4;
pub const MAXIMUM_STUCK: usize = 3;
pub const RUNNING_SECONDS: f64 = 10.0;
pub const WAITING_SECONDS: f64 = 20.0;

#[derive(Default)]
pub struct Queue {
    waiting: VecDeque<u64>,
    running: Option<u64>,
    stuck: usize,
    last: u64,
}

#[derive(Debug, PartialEq)]
pub enum Turn {
    Nothing,
    Start(u64),
    Refuse(u64),
}

impl Queue {
    pub fn stuck(&self) -> usize {
        self.stuck
    }

    pub fn add(&mut self) -> Option<u64> {
        if self.waiting.len() >= MAXIMUM_WAITING || self.stuck >= MAXIMUM_STUCK {
            return None;
        }
        self.last = self.last.wrapping_add(1);
        self.waiting.push_back(self.last);
        Some(self.last)
    }

    pub fn turn(&mut self) -> Turn {
        if self.running.is_some() {
            return Turn::Nothing;
        }
        let Some(next) = self.waiting.pop_front() else { return Turn::Nothing };
        if self.stuck >= MAXIMUM_STUCK {
            return Turn::Refuse(next);
        }
        self.running = Some(next);
        Turn::Start(next)
    }

    pub fn finished(&mut self, lookup: u64) -> bool {
        let is_awaited = self.running.take_if(|running| *running == lookup).is_some();
        if !is_awaited {
            self.stuck = self.stuck.saturating_sub(1);
        }
        is_awaited
    }

    pub fn ran_out(&mut self, lookup: u64) -> bool {
        let runs = self.running.take_if(|running| *running == lookup).is_some();
        self.stuck = self.stuck.saturating_add(usize::from(runs));
        runs
    }

    pub fn gives_up(&mut self, lookup: u64) -> bool {
        let count = self.waiting.len();
        self.waiting.retain(|waiting| *waiting != lookup);
        self.waiting.len() < count
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_runs_and_a_few_wait() {
        let mut queue = Queue::default();
        let first = queue.add().unwrap();
        assert_eq!((queue.turn(), queue.turn()), (Turn::Start(first), Turn::Nothing));
        let waiting: Vec<u64> = (0..4).map(|_| queue.add().unwrap()).collect();
        assert_eq!((queue.add(), queue.turn()), (None, Turn::Nothing));
        assert!(queue.gives_up(waiting[0]) && !queue.gives_up(waiting[0]) && !queue.gives_up(first));
        assert!(queue.finished(first));
        assert_eq!((queue.turn(), queue.stuck()), (Turn::Start(waiting[1]), 0));
        assert!(!queue.ran_out(first) && queue.stuck() == 0, "its time ends after it is back");
    }

    #[test]
    fn those_that_never_come_back_are_counted() {
        let mut queue = Queue::default();
        let mut lost = Vec::new();
        for _ in 0..3 {
            let lookup = queue.add().unwrap();
            assert_eq!(queue.turn(), Turn::Start(lookup));
            lost.push(lookup);
            if lost.len() == 3 {
                break;
            }
            assert!(queue.ran_out(lookup) && !queue.ran_out(lookup));
        }
        let waiting = [queue.add().unwrap(), queue.add().unwrap()];
        assert!(queue.ran_out(lost[2]) && queue.stuck() == 3);
        assert_eq!([queue.turn(), queue.turn(), queue.turn()], [Turn::Refuse(waiting[0]), Turn::Refuse(waiting[1]), Turn::Nothing]);
        assert_eq!(queue.add(), None);
        assert!(!queue.finished(lost[0]) && queue.stuck() == 2, "one that comes back makes room");
        let next = queue.add().unwrap();
        assert_eq!(queue.turn(), Turn::Start(next));
        assert!(!queue.finished(lost[1]) && queue.finished(next) && queue.stuck() == 1);
    }

    #[test]
    fn whatever_happens_no_more_than_the_bound_run() {
        let mut queue = Queue::default();
        let (mut seed, mut out, mut known) = (7_u64, Vec::new(), vec![0]);
        for _ in 0..50_000 {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            let any = known[(seed >> 40) as usize % known.len()];
            match (seed >> 33) % 5 {
                0 | 1 => known.extend(queue.add()),
                2 => _ = queue.ran_out(any),
                3 => _ = queue.gives_up(any),
                _ if !out.is_empty() => {
                    let back = out.swap_remove((seed >> 40) as usize % out.len());
                    queue.finished(back);
                }
                _ => {}
            }
            loop {
                match queue.turn() {
                    Turn::Start(lookup) => out.push(lookup),
                    Turn::Refuse(_) => {}
                    Turn::Nothing => break,
                }
            }
            assert!(out.len() <= MAXIMUM_STUCK && out.len() == queue.stuck + usize::from(queue.running.is_some()) && queue.waiting.len() <= MAXIMUM_WAITING);
        }
    }
}
