
use std::collections::HashMap;

pub const NO_APP_GRACE: f64 = 10.0;
pub const RETURN_GRACE: f64 = 5.0;

#[derive(Clone, Copy)]
struct Held {
    since: f64,
    deadline: f64,
    requires_allow: bool,
    suspect: Option<u128>,
    has_returned: bool,
    is_kept: bool,
    is_due: bool,
    is_ending: bool,
}

impl Held {
    fn waits(&self) -> bool {
        !self.is_kept && !self.is_due && !self.is_ending
    }
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    Over = 0,
    Now = 1,
    Later = 2,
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

#[derive(Clone, Copy, Default)]
pub struct Unasked {
    pub requires_allow: bool,
    pub denies_without_app: bool,
    pub is_loopback: bool,
    pub is_outgoing: bool,
    pub is_resolver: bool,
    pub is_own: bool,
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WithoutApp {
    Allow = 0,
    DenyNeedsUser = 1,
    DenyByChoice = 2,
}

pub fn without_app(c: Unasked) -> WithoutApp {
    let stays_open = c.is_loopback || (c.is_outgoing && (c.is_resolver || c.is_own));
    match (c.requires_allow, c.denies_without_app && !stays_open) {
        (true, _) => WithoutApp::DenyNeedsUser,
        (false, true) => WithoutApp::DenyByChoice,
        (false, false) => WithoutApp::Allow,
    }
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
        self.held.insert(id, Held { since: now, deadline: now + wait.max(0.0), requires_allow, suspect, has_returned: false, is_kept: false, is_due: false, is_ending: false });
        true
    }

    pub fn answer(&mut self, id: u128, allow: bool, origin: u8) -> Answer {
        let (Some(held), Some(origin)) = (self.held.get_mut(&id).filter(|held| held.waits()), Origin::from_code(origin)) else { return Answer::Ignored };
        held.is_due = true;
        if allow && (origin == Origin::User || !held.requires_allow) { Answer::Allow } else { Answer::Deny }
    }

    pub fn suspect(&self, id: u128) -> Option<u128> {
        self.held.get(&id).and_then(|held| held.suspect)
    }

    pub fn is_held(&self, id: u128) -> bool {
        self.held.contains_key(&id)
    }

    pub fn waits(&self, id: u128) -> bool {
        self.held.get(&id).is_some_and(Held::waits)
    }

    pub fn claim(&mut self, id: u128) -> bool {
        self.held.get_mut(&id).filter(|held| held.waits()).map(|held| held.is_due = true).is_some()
    }

    pub fn end(&mut self, id: u128) -> End {
        match self.held.get_mut(&id) {
            None | Some(Held { is_kept: true, .. } | Held { is_ending: true, .. }) => End::Over,
            Some(held) if held.has_returned => {
                held.is_ending = true;
                End::Now
            }
            Some(held) => {
                held.is_kept = true;
                End::Later
            }
        }
    }

    pub fn returned(&mut self, id: u128) -> bool {
        self.held.get_mut(&id).is_some_and(|held| {
            held.has_returned = true;
            let was_kept = std::mem::take(&mut held.is_kept);
            held.is_due |= was_kept;
            was_kept
        })
    }

    pub fn unreturned(&self, now: f64, most: usize) -> Vec<u128> {
        let mut late: Vec<u128> = self.held.iter().filter(|(_, held)| !held.has_returned && now - held.since >= RETURN_GRACE).map(|(id, _)| *id).collect();
        late.sort_unstable();
        late.truncate(most);
        late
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
            .filter(|(_, held)| held.waits())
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
            if let Some(held) = self.held.get_mut(id) {
                held.is_due = true;
            }
        }
        ended
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn without_an_app_the_choice_decides_and_the_users_own_allow_goes_first() {
        let c = Unasked { is_outgoing: true, ..Unasked::default() };
        let closed = Unasked { denies_without_app: true, ..c };
        assert_eq!((without_app(c), without_app(closed)), (WithoutApp::Allow, WithoutApp::DenyByChoice));
        for open in [Unasked { is_loopback: true, is_outgoing: false, ..closed }, Unasked { is_resolver: true, ..closed }, Unasked { is_own: true, ..closed }] {
            assert_eq!(without_app(open), WithoutApp::Allow);
            assert_eq!(without_app(Unasked { requires_allow: true, ..open }), WithoutApp::DenyNeedsUser);
        }
        assert_eq!(without_app(Unasked { is_resolver: true, is_own: true, is_outgoing: false, ..closed }), WithoutApp::DenyByChoice);
    }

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
        assert_eq!(table.answer(2, true, 1), Answer::Allow);
        table.hold(1, 0.0, 120.0, true, None);
        table.hold(2, 0.0, 120.0, false, None);
        assert_eq!(table.answer(1, true, 1), Answer::Deny);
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
        assert_eq!((table.answer(1, true, 9), table.waits(1)), (Answer::Ignored, true));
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
        assert!(table.due(301.0, false, usize::MAX).is_empty() && table.len() == 3 && !table.waits(1));
        assert_eq!(table.answer(1, true, 0), Answer::Ignored);
        assert!((1..=3).all(|id| table.release(id)) && table.is_empty());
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
        assert!(table.waits(1) && !table.waits(2));
    }

    #[test]
    fn what_ends_it_before_the_callback_returned_is_kept() {
        let mut table = HeldAlerts::new(8);
        table.hold(1, 0.0, 120.0, false, None);
        assert_eq!((table.end(1), table.end(1), table.end(2)), (End::Later, End::Over, End::Over));
        assert_eq!(table.answer(1, true, 0), Answer::Ignored);
        assert!(!table.waits(1) && table.due(500.0, true, usize::MAX).is_empty() && table.is_held(1));
        assert!(table.returned(1) && !table.returned(1) && !table.returned(2));
        assert_eq!((table.answer(1, true, 0), table.waits(1)), (Answer::Ignored, false));
        table.app_left(0.0);
        assert!(table.due(500.0, true, usize::MAX).is_empty());
        assert_eq!((table.end(1), table.end(1)), (End::Now, End::Over));
        assert!(table.release(1) && table.end(1) == End::Over);
    }

    #[test]
    fn once_the_callback_returned_it_ends_at_once() {
        let mut table = HeldAlerts::new(8);
        table.hold(1, 0.0, 120.0, false, None);
        assert!(!table.returned(1) && table.waits(1));
        assert_eq!(table.answer(1, true, 0), Answer::Allow);
        assert_eq!(table.end(1), End::Now);
        table.hold(2, 0.0, 120.0, false, None);
        table.returned(2);
        assert_eq!((table.end(2), table.waits(2), table.answer(2, true, 0), table.end(2)), (End::Now, false, Answer::Ignored, End::Over));
        assert!(table.due(500.0, true, usize::MAX).is_empty());
    }

    #[test]
    fn a_rule_and_an_answer_exclude_each_other() {
        for has_returned in [false, true] {
            let mut table = HeldAlerts::new(8);
            for id in [1, 2] {
                table.hold(id, 0.0, 120.0, false, None);
                if has_returned {
                    table.returned(id);
                }
            }
            assert_eq!((table.answer(1, false, 0), table.claim(1)), (Answer::Deny, false));
            assert_eq!((table.claim(2), table.claim(2), table.answer(2, true, 0)), (true, false, Answer::Ignored));
            let end = if has_returned { End::Now } else { End::Later };
            assert_eq!((table.end(1), table.end(2), table.claim(3)), (end, end, false));
        }
    }

    #[test]
    fn an_answer_is_the_only_one() {
        for allow in [false, true] {
            let mut table = HeldAlerts::new(8);
            table.hold(1, 0.0, 120.0, false, None);
            table.returned(1);
            assert_eq!(table.answer(1, allow, 0), if allow { Answer::Allow } else { Answer::Deny });
            assert!(!table.waits(1) && table.due(500.0, true, usize::MAX).is_empty());
            assert_eq!((table.answer(1, !allow, 0), table.end(1), table.end(1)), (Answer::Ignored, End::Now, End::Over));
        }
    }

    #[test]
    fn silence_is_kept_too() {
        let mut table = HeldAlerts::new(8);
        table.hold(1, 0.0, 0.0, false, None);
        assert_eq!(table.due(0.0, false, usize::MAX).len(), 1);
        assert_eq!(table.end(1), End::Later);
        assert!(table.returned(1) && table.end(1) == End::Now);
    }

    #[test]
    fn the_times_are_as_documented() {
        assert_eq!((NO_APP_GRACE, RETURN_GRACE), (10.0, 5.0));
    }

    #[test]
    fn a_return_nobody_told_of_is_found() {
        let mut table = HeldAlerts::new(8);
        for id in 1..=3 {
            table.hold(id, 0.0, 120.0, false, None);
        }
        table.returned(2);
        assert!(table.unreturned(RETURN_GRACE - 0.1, usize::MAX).is_empty());
        assert_eq!((table.unreturned(RETURN_GRACE, usize::MAX), table.unreturned(RETURN_GRACE, 1)), (vec![1, 3], vec![1]));
    }
}
