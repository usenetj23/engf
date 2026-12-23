
use std::collections::HashMap;

pub const NO_APP_GRACE: f64 = 10.0;

#[derive(Clone, Copy)]
struct Held {
    deadline: f64,
    requires_allow: bool,
    suspect: Option<u128>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    User,
    AlertsOff,
    QueueFull,
    FirstStart,
    Watched,
}

impl Origin {
    pub fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::User),
            1 => Some(Self::AlertsOff),
            2 => Some(Self::QueueFull),
            3 => Some(Self::FirstStart),
            4 => Some(Self::Watched),
            _ => None,
        }
    }
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    Ignored = 0,
    Allow = 1,
    Deny = 2,
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expiry {
    UnansweredAllow = 1,
    UnansweredDeny = 2,
    NoAppAllow = 3,
    NoAppDeny = 4,
}

pub struct HeldAlerts {
    held: HashMap<u128, Held>,
    capacity: usize,
    app_left_at: Option<f64>,
}

impl HeldAlerts {
    pub fn new(capacity: usize) -> Self {
        Self { held: HashMap::new(), capacity, app_left_at: None }
    }

    pub fn len(&self) -> usize {
        self.held.len()
    }

    pub fn is_empty(&self) -> bool {
        self.held.is_empty()
    }

    pub fn hold(&mut self, id: u128, now: f64, wait: f64, requires_allow: bool, suspect: Option<u128>) -> bool {
        if !self.held.contains_key(&id) && self.held.len() >= self.capacity {
            return false;
        }
        self.held.insert(id, Held { deadline: now + wait.max(0.0), requires_allow, suspect });
        true
    }

    pub fn answer(&self, id: u128, allow: bool, origin: u8) -> Answer {
        let (Some(held), Some(origin)) = (self.held.get(&id), Origin::from_code(origin)) else { return Answer::Ignored };
        if allow && (origin == Origin::User || !held.requires_allow) { Answer::Allow } else { Answer::Deny }
    }

    pub fn suspect(&self, id: u128) -> Option<u128> {
        self.held.get(&id).and_then(|held| held.suspect)
    }

    pub fn release(&mut self, id: u128) -> bool {
        self.held.remove(&id).is_some()
    }

    pub fn app_left(&mut self, now: f64) {
        if self.app_left_at.is_none() {
            self.app_left_at = Some(now);
        }
    }

    pub fn app_returned(&mut self) {
        self.app_left_at = None;
    }

    pub fn due(&mut self, now: f64, allow_unanswered: bool, most: usize) -> Vec<(u128, Expiry)> {
        let app_gone = self.app_left_at.is_some_and(|left| now - left >= NO_APP_GRACE);
        let mut ended: Vec<(u128, Expiry)> = self
            .held
            .iter()
            .filter_map(|(id, held)| {
                let expiry = if app_gone {
                    if held.requires_allow { Expiry::NoAppDeny } else { Expiry::NoAppAllow }
                } else if now >= held.deadline {
                    if allow_unanswered && !held.requires_allow { Expiry::UnansweredAllow } else { Expiry::UnansweredDeny }
                } else {
                    return None;
                };
                Some((*id, expiry))
            })
            .collect();
        ended.sort_unstable_by_key(|(id, _)| *id);
        ended.truncate(most);
        for (id, _) in &ended {
            self.held.remove(id);
        }
        ended
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_table_holds_nothing_more() {
        let mut table = HeldAlerts::new(2);
        assert!(table.hold(1, 0.0, 120.0, false, None));
        assert!(table.hold(2, 0.0, 120.0, false, None));
        assert!(!table.hold(3, 0.0, 120.0, false, None));
        assert!(table.release(1));
        assert!(!table.release(1));
        assert!(table.hold(3, 0.0, 120.0, false, None));
    }

    #[test]
    fn only_the_user_opens_what_requires_the_user() {
        let mut table = HeldAlerts::new(8);
        table.hold(1, 0.0, 120.0, true, None);
        table.hold(2, 0.0, 120.0, false, None);
        assert_eq!(table.answer(1, true, 0), Answer::Allow);
        assert_eq!(table.answer(1, true, 1), Answer::Deny);
        assert_eq!(table.answer(2, true, 1), Answer::Allow);
        assert_eq!(table.answer(2, false, 0), Answer::Deny);
    }

    #[test]
    fn a_watched_program_opens_only_what_may_be_opened_without_the_user() {
        let mut table = HeldAlerts::new(8);
        table.hold(1, 0.0, 120.0, true, None);
        table.hold(2, 0.0, 120.0, false, None);
        assert_eq!(table.answer(1, true, 4), Answer::Deny);
        assert_eq!(table.answer(2, true, 4), Answer::Allow);
    }

    #[test]
    fn an_unknown_origin_or_alert_changes_nothing() {
        let mut table = HeldAlerts::new(8);
        table.hold(1, 0.0, 120.0, false, None);
        assert_eq!(table.answer(1, true, 9), Answer::Ignored);
        assert_eq!(table.answer(1, true, u8::MAX), Answer::Ignored);
        assert_eq!(table.answer(5, true, 0), Answer::Ignored);
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn the_unanswered_verdict_is_the_setting_in_force_at_expiry() {
        let mut table = HeldAlerts::new(8);
        table.hold(1, 0.0, 120.0, false, None);
        table.hold(2, 0.0, 120.0, true, None);
        table.hold(3, 0.0, 300.0, false, None);
        assert!(table.due(119.0, true, usize::MAX).is_empty());
        assert_eq!(table.due(120.0, true, usize::MAX), vec![(1, Expiry::UnansweredAllow), (2, Expiry::UnansweredDeny)]);
        assert_eq!(table.due(300.0, false, usize::MAX), vec![(3, Expiry::UnansweredDeny)]);
        assert!(table.is_empty());
    }

    #[test]
    fn what_does_not_fit_stays_due() {
        let mut table = HeldAlerts::new(8);
        for id in 1..=3 {
            table.hold(id, 0.0, 1.0, false, None);
        }
        assert_eq!(table.due(2.0, false, 2), vec![(1, Expiry::UnansweredDeny), (2, Expiry::UnansweredDeny)]);
        assert_eq!(table.due(2.0, false, 2), vec![(3, Expiry::UnansweredDeny)]);
    }

    #[test]
    fn held_connections_follow_no_app_after_the_grace() {
        let mut table = HeldAlerts::new(8);
        table.hold(1, 0.0, 120.0, false, None);
        table.hold(2, 0.0, 120.0, true, None);
        table.app_left(5.0);
        assert!(table.due(5.0 + NO_APP_GRACE - 1.0, false, usize::MAX).is_empty());
        table.app_returned();
        assert!(table.due(5.0 + NO_APP_GRACE, false, usize::MAX).is_empty());
        table.app_left(20.0);
        table.app_left(25.0);
        assert_eq!(table.due(20.0 + NO_APP_GRACE, false, usize::MAX), vec![(1, Expiry::NoAppAllow), (2, Expiry::NoAppDeny)]);
    }

    #[test]
    fn the_suspect_goes_with_its_alert() {
        let mut table = HeldAlerts::new(8);
        table.hold(1, 0.0, 120.0, false, Some(77));
        assert_eq!(table.suspect(1), Some(77));
        table.release(1);
        assert_eq!(table.suspect(1), None);
    }

    #[test]
    fn odd_times_do_no_harm() {
        let mut table = HeldAlerts::new(8);
        table.hold(1, f64::NAN, f64::NAN, false, None);
        table.hold(2, 0.0, -5.0, false, None);
        assert_eq!(table.due(0.0, false, usize::MAX), vec![(2, Expiry::UnansweredDeny)]);
        assert_eq!(table.len(), 1);
    }
}
