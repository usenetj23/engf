
use std::collections::HashMap;

const CAPACITY: usize = 4_096;
const GRACE: f64 = 2.0;
const HELD: f64 = 900.0;
const DECLINED: f64 = 60.0;

#[derive(Clone, Copy)]
struct Admission {
    noted: f64,
    let_through: Option<f64>,
}

impl Admission {
    fn is_stale(&self, now: f64) -> bool {
        self.let_through.is_none() && now - self.noted >= HELD
    }
}

#[derive(Default)]
pub struct Admissions {
    admitted: HashMap<u128, Admission>,
    declined: HashMap<u128, f64>,
}

impl Admissions {
    pub fn pending(&self) -> usize {
        self.admitted.len()
    }

    pub fn is_empty(&self) -> bool {
        self.admitted.is_empty() && self.declined.is_empty()
    }

    pub fn admit(&mut self, id: u128, now: f64) -> bool {
        if self.admitted.len() >= CAPACITY && !self.admitted.contains_key(&id) {
            self.admitted.retain(|_, admission| !admission.is_stale(now));
            if self.admitted.len() >= CAPACITY {
                return false;
            }
        }
        self.admitted.insert(id, Admission { noted: now, let_through: None });
        true
    }

    pub fn let_through(&mut self, id: u128, now: f64) {
        if let Some(admission) = self.admitted.get_mut(&id) {
            admission.let_through.get_or_insert(now);
        }
    }

    pub fn is_admitted(&self, id: u128) -> bool {
        self.admitted.contains_key(&id)
    }

    pub fn take(&mut self, id: u128) -> bool {
        self.admitted.remove(&id).is_some()
    }

    pub fn note_declined(&mut self, id: u128, now: f64) {
        if self.declined.len() >= CAPACITY && !self.declined.contains_key(&id) {
            self.declined.retain(|_, at| now - *at < DECLINED);
            if self.declined.len() >= CAPACITY {
                let oldest = self.declined.iter().min_by(|a, b| a.1.total_cmp(b.1)).map(|(id, _)| *id);
                oldest.map(|id| self.declined.remove(&id));
            }
        }
        self.declined.insert(id, now);
    }

    pub fn take_decline(&mut self, id: u128) -> bool {
        self.declined.remove(&id).is_some()
    }

    pub fn forget(&mut self, id: u128) {
        self.admitted.remove(&id);
        self.declined.remove(&id);
    }

    pub fn overdue(&mut self, now: f64, most: usize) -> Vec<u128> {
        let is_late = |admission: &Admission| admission.let_through.is_some_and(|at| now - at >= GRACE);
        let late: Vec<u128> = self.admitted.iter().filter(|(_, admission)| is_late(admission)).map(|(id, _)| *id).take(most).collect();
        for id in &late {
            self.admitted.remove(id);
        }
        self.admitted.retain(|_, admission| !admission.is_stale(now));
        self.declined.retain(|_, at| now - *at < DECLINED);
        late
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn overdue(a: &mut Admissions, now: f64) -> Vec<u128> {
        a.overdue(now, CAPACITY)
    }

    #[test]
    fn a_flow_nobody_takes_in_time_is_given_out_once() {
        let mut a = Admissions::default();
        assert!(a.admit(1, 0.0) && a.admit(2, 0.0) && a.admit(3, 0.0));
        a.let_through(1, 1.0);
        a.let_through(1, 2.5);
        a.let_through(2, 1.0);
        assert!(a.take(2) && !a.take(2));
        assert!(overdue(&mut a, 2.9).is_empty());
        assert_eq!(overdue(&mut a, 3.0), [1]);
        assert!(overdue(&mut a, 100.0).is_empty() && a.is_admitted(3));
        assert!(overdue(&mut a, HELD).is_empty() && a.is_empty());
    }

    #[test]
    fn a_flow_that_waited_for_an_answer_must_be_taken_too() {
        let mut a = Admissions::default();
        a.admit(1, 0.0);
        assert!(overdue(&mut a, 601.0).is_empty() && a.is_admitted(1));
        a.let_through(1, 601.0);
        assert!(overdue(&mut a, 602.0).is_empty());
        assert_eq!(overdue(&mut a, 603.0), [1]);
    }

    #[test]
    fn full_it_admits_nothing_and_the_oldest_decline_goes() {
        let mut a = Admissions::default();
        assert!((0..CAPACITY).all(|n| a.admit(n as u128, 0.0)));
        assert!(!a.admit(CAPACITY as u128, 1.0) && a.admit(5, 1.0));
        a.let_through(5, 1.0);
        assert!(a.admit(CAPACITY as u128, HELD));
        assert_eq!(a.pending(), 2);
        for n in 0..=CAPACITY {
            a.note_declined(n as u128, HELD + n as f64 / 1_000.0);
        }
        assert!(!a.take_decline(0) && a.take_decline(1) && a.take_decline(CAPACITY as u128));
    }

    #[test]
    fn late_flows_that_do_not_fit_come_next_time() {
        let mut a = Admissions::default();
        for n in 0..3 {
            a.admit(n, 0.0);
            a.let_through(n, 0.0);
        }
        assert_eq!((a.overdue(9.0, 2).len(), a.pending()), (2, 1));
        assert_eq!(overdue(&mut a, 9.0).len(), 1);
    }
}
