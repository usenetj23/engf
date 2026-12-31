
#[derive(Debug)]
struct Queued {
    id: u128,
    key: Vec<u8>,
    attempts: u64,
    folded: Vec<u128>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Taken {
    Known = 0,
    Queued = 1,
    Folded = 2,
    Full = 3,
}

pub struct AlertQueue {
    capacity: usize,
    queued: Vec<Queued>,
    current: usize,
}

impl AlertQueue {
    pub fn new(capacity: usize) -> Self {
        Self { capacity: capacity.max(1), queued: Vec::new(), current: 0 }
    }

    pub fn waiting(&self) -> impl ExactSizeIterator<Item = (u128, u64)> + '_ {
        self.queued.iter().map(|queued| (queued.id, queued.attempts))
    }

    pub fn current(&self) -> usize {
        self.current
    }

    fn place(&self, id: u128) -> Option<usize> {
        self.queued.iter().position(|queued| queued.id == id)
    }

    pub fn add(&mut self, id: u128, key: &[u8], attempts: u64) -> Taken {
        if self.queued.iter().any(|queued| queued.id == id || queued.folded.contains(&id)) {
            return Taken::Known;
        }
        if let Some(queued) = self.queued.iter_mut().find(|queued| queued.key == key) {
            queued.attempts = queued.attempts.saturating_add(attempts.max(1));
            queued.folded.push(id);
            return Taken::Folded;
        }
        if self.queued.len() >= self.capacity {
            return Taken::Full;
        }
        self.queued.push(Queued { id, key: key.to_vec(), attempts, folded: Vec::new() });
        Taken::Queued
    }

    pub fn resolve(&mut self, id: u128) -> Vec<u128> {
        let Some(place) = self.place(id) else {
            return if self.unfold(id) { vec![id] } else { Vec::new() };
        };
        let queued = self.queued.remove(place);
        if place < self.current {
            self.current = self.current.saturating_sub(1);
        }
        self.current = self.current.min(self.queued.len().saturating_sub(1));
        std::iter::once(queued.id).chain(queued.folded).collect()
    }

    fn unfold(&mut self, id: u128) -> bool {
        let Some(queued) = self.queued.iter_mut().find(|queued| queued.folded.contains(&id)) else { return false };
        queued.folded.retain(|folded| *folded != id);
        queued.attempts = queued.attempts.saturating_sub(1).max(1);
        true
    }

    pub fn withdraw(&mut self, id: u128) {
        match self.queued.iter_mut().find(|queued| queued.id == id && !queued.folded.is_empty()) {
            Some(queued) => {
                queued.id = queued.folded.remove(0);
                queued.attempts = queued.attempts.saturating_sub(1).max(1);
            }
            None => drop(self.resolve(id)),
        }
    }

    pub fn show(&mut self, id: u128) {
        self.current = self.place(id).unwrap_or(self.current);
    }

    pub fn show_next(&mut self) {
        self.current = self.current.saturating_add(1).min(self.queued.len().saturating_sub(1));
    }

    pub fn show_previous(&mut self) {
        self.current = self.current.saturating_sub(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn waiting(queue: &AlertQueue) -> Vec<(u128, u64)> {
        queue.waiting().collect()
    }

    #[test]
    fn a_repeated_alert_folds_and_is_answered_with_the_first() {
        let mut queue = AlertQueue::new(2);
        assert_eq!([queue.add(1, b"a", 1), queue.add(2, b"a", 2), queue.add(3, b"b", 1)], [Taken::Queued, Taken::Folded, Taken::Queued]);
        assert_eq!([queue.add(1, b"a", 1), queue.add(2, b"x", 1), queue.add(4, b"c", 1)], [Taken::Known, Taken::Known, Taken::Full]);
        assert_eq!(queue.add(5, b"b", 0), Taken::Folded);
        assert_eq!(waiting(&queue), [(1, 3), (3, 2)]);
        assert_eq!(queue.resolve(1), [1, 2]);
        assert!(queue.resolve(1).is_empty() && queue.resolve(2).is_empty());
        assert_eq!(queue.add(1, b"a", 1), Taken::Queued);
    }

    #[test]
    fn one_folded_alert_goes_alone() {
        let mut queue = AlertQueue::new(9);
        (1..4).for_each(|id| drop(queue.add(id, b"a", 1)));
        assert_eq!(queue.resolve(2), [2]);
        assert_eq!(waiting(&queue), [(1, 2)]);
        queue.withdraw(3);
        assert_eq!(waiting(&queue), [(1, 1)]);
        assert_eq!(queue.resolve(1), [1]);
    }

    #[test]
    fn a_withdrawn_alert_gives_its_place_to_the_oldest_folded_one() {
        let mut queue = AlertQueue::new(9);
        (1..4).for_each(|id| drop(queue.add(id, b"a", 1)));
        queue.add(9, b"b", 1);
        queue.withdraw(1);
        assert_eq!(waiting(&queue), [(2, 2), (9, 1)]);
        assert_eq!(queue.add(7, b"a", 1), Taken::Folded);
        assert_eq!(queue.resolve(2), [2, 3, 7]);
        queue.withdraw(9);
        queue.withdraw(9);
        assert!(waiting(&queue).is_empty());
    }

    #[test]
    fn the_alert_shown_stays_while_others_go() {
        let mut queue = AlertQueue::new(9);
        (0..4u8).for_each(|id| drop(queue.add(u128::from(id), &[id], 1)));
        queue.show(2);
        queue.show(77);
        assert_eq!(queue.current(), 2);
        queue.resolve(0);
        assert_eq!(queue.current(), 1);
        (0..5).for_each(|_| queue.show_next());
        assert_eq!(queue.current(), 2);
        queue.resolve(3);
        assert_eq!(queue.current(), 1);
        queue.resolve(1);
        queue.resolve(2);
        queue.show_next();
        queue.show_previous();
        assert_eq!(queue.current(), 0);
    }
}
