
const CHOICES: [f64; 4] = [30.0, 60.0, 120.0, 300.0];
const FURTHEST: f64 = 600.0;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Change {
    Other(bool),
    Mode,
    Filter(bool),
    MonitorOnly(bool),
    Pause,
    Lockdown(bool),
}

impl Change {
    pub fn numbered(number: u8, is_on: bool) -> Option<Self> {
        [Self::Other(is_on), Self::Mode, Self::Filter(is_on), Self::MonitorOnly(is_on), Self::Pause, Self::Lockdown(is_on)].get(usize::from(number)).copied()
    }

    fn raises_protection(self) -> bool {
        match self {
            Self::Other(is_on) | Self::Filter(is_on) | Self::Lockdown(is_on) => is_on,
            Self::MonitorOnly(is_on) => !is_on,
            Self::Mode | Self::Pause => false,
        }
    }

    fn is_managed(self, facts: Facts) -> bool {
        match self {
            Self::Mode => facts.manages_mode && facts.origin != Origin::App,
            Self::Filter(false) | Self::MonitorOnly(true) => facts.enforces && facts.origin != Origin::App,
            Self::Pause => facts.enforces,
            _ => false,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Origin {
    App,
    User,
    Window,
}

impl Origin {
    pub fn numbered(number: u8) -> Option<Self> {
        [Self::App, Self::User, Self::Window].get(usize::from(number)).copied()
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Facts {
    pub origin: Origin,
    pub is_locked: bool,
    pub is_by_hand: bool,
    pub enforces: bool,
    pub manages_mode: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict {
    Allowed = 0,
    Managed = 1,
    NotByHand = 2,
    Locked = 3,
}

pub fn judge(change: Change, facts: Facts) -> Verdict {
    if change.is_managed(facts) {
        return Verdict::Managed;
    }
    if facts.origin == Origin::App || change.raises_protection() {
        return Verdict::Allowed;
    }
    if facts.origin == Origin::Window && !facts.is_by_hand {
        return Verdict::NotByHand;
    }
    if facts.is_locked { Verdict::Locked } else { Verdict::Allowed }
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Step {
    Stay,
    Close,
    Open(f64),
    Grow(f64),
}

pub fn step(open: Option<(u8, f64)>, risky: u8, is_guarded: bool, seconds: f64, now: f64) -> Step {
    let full = now + bounded(seconds);
    match open {
        Some(_) if risky == 0 => Step::Close,
        Some((waiting, deadline)) => Step::Grow(if risky & !waiting == 0 && deadline - now <= FURTHEST { deadline } else { full }),
        None if risky != 0 && is_guarded => Step::Open(full),
        None => Step::Stay,
    }
}

fn bounded(seconds: f64) -> f64 {
    CHOICES.into_iter().rfind(|choice| *choice <= seconds).unwrap_or(CHOICES[0])
}

pub fn is_over(deadline: f64, now: f64) -> bool {
    !(deadline > now && deadline - now <= FURTHEST)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn every_case() -> impl Iterator<Item = (Change, Facts)> {
        (0..6u8).flat_map(|change| {
            (0..96u8).map(move |bits| {
                let has = |bit: u8| bits % 32 & 1 << bit != 0;
                let facts = Facts { origin: Origin::numbered(bits / 32).unwrap(), is_locked: has(0), is_by_hand: has(1), enforces: has(2), manages_mode: has(3) };
                (Change::numbered(change, has(4)).unwrap(), facts)
            })
        })
    }

    #[test]
    fn a_locked_app_lets_nobody_lower_protection() {
        for (change, facts) in every_case().filter(|(_, facts)| facts.is_locked && facts.origin != Origin::App) {
            let is_allowed = judge(change, facts) == Verdict::Allowed;
            assert_eq!(is_allowed, change.raises_protection(), "{change:?} {facts:?}");
        }
    }

    #[test]
    fn an_organization_that_keeps_protection_on_is_heeded_also_when_unlocked() {
        for (change, facts) in every_case().filter(|(_, facts)| facts.enforces && facts.origin != Origin::App) {
            let lowers = matches!(change, Change::Filter(false) | Change::MonitorOnly(true) | Change::Pause);
            assert!(!lowers || judge(change, facts) == Verdict::Managed, "{change:?} {facts:?}");
        }
    }

    #[test]
    fn lockdown_and_the_filter_can_always_be_switched_on() {
        for (change, facts) in every_case() {
            if matches!(change, Change::Lockdown(true) | Change::Filter(true) | Change::MonitorOnly(false)) {
                assert_eq!(judge(change, facts), Verdict::Allowed, "{facts:?}");
            }
        }
    }

    #[test]
    fn only_a_pause_is_refused_to_the_app_itself() {
        for (change, facts) in every_case().filter(|(_, facts)| facts.origin == Origin::App) {
            let expected = if change == Change::Pause && facts.enforces { Verdict::Managed } else { Verdict::Allowed };
            assert_eq!(judge(change, facts), expected, "{change:?} {facts:?}");
        }
    }

    #[test]
    fn a_press_by_a_program_counts_only_for_the_settings_window() {
        for (change, facts) in every_case() {
            assert!(judge(change, facts) != Verdict::NotByHand || facts.origin == Origin::Window && !facts.is_by_hand);
        }
        assert!(Change::numbered(6, true).is_none() && Origin::numbered(3).is_none());
    }

    #[test]
    fn the_window_opens_grows_and_closes() {
        assert_eq!(step(None, 0b10, true, 60.0, 100.0), Step::Open(160.0));
        assert_eq!(step(None, 0b10, false, 60.0, 100.0), Step::Stay);
        assert_eq!(step(None, 0, true, 60.0, 100.0), Step::Stay);
        assert_eq!(step(Some((0b10, 160.0)), 0b10, false, 60.0, 120.0), Step::Grow(160.0));
        assert_eq!(step(Some((0b10, 160.0)), 0b110, false, 60.0, 120.0), Step::Grow(180.0));
        assert_eq!(step(Some((0b110, 160.0)), 0b10, true, 60.0, 120.0), Step::Grow(160.0));
        assert_eq!(step(Some((0b10, 160.0)), 0, true, 60.0, 120.0), Step::Close);
        assert_eq!(step(Some((0b10, 4_000.0)), 0b10, true, 60.0, 100.0), Step::Grow(160.0));
    }

    #[test]
    fn times_are_within_the_choices() {
        for (seconds, expected) in [(0.0, 30.0), (-5.0, 30.0), (59.0, 30.0), (60.0, 60.0), (9e9, 300.0), (f64::NAN, 30.0)] {
            assert_eq!(bounded(seconds), expected, "{seconds}");
        }
    }

    #[test]
    fn a_clock_set_back_ends_the_wait() {
        assert!(!is_over(160.0, 100.0) && is_over(100.0, 100.0) && is_over(90.0, 100.0));
        assert!(!is_over(700.0, 100.0) && is_over(701.0, 100.0));
        assert!(is_over(f64::NAN, 100.0) && is_over(100.0, f64::NAN));
    }
}
