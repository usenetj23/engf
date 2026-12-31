
const FIRST: f64 = 60.0;
const LONGEST_FOR_ALL: f64 = 300.0;
const LONGEST: f64 = 1_800.0;
const MAXIMUM_PROGRAMS: usize = 64;
const SHARED: [&str; 6] = ["/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/System/"];

#[derive(Clone, Copy)]
struct Pause {
    refusals: u32,
    until: f64,
    is_for_lookups: bool,
}

impl Pause {
    const NONE: Pause = Pause { refusals: 0, until: f64::NEG_INFINITY, is_for_lookups: false };

    fn lengthen(&mut self, now: f64, longest: f64) {
        self.until = self.until.max(now + longest.min(FIRST * f64::from(self.refusals.min(10)).exp2()));
        self.refusals = self.refusals.saturating_add(1);
    }
}

pub struct Patience {
    own: Option<String>,
    for_all: Pause,
    programs: Vec<(String, Pause)>,
}

impl Patience {
    pub fn new(own: Option<String>) -> Self {
        Self { own, for_all: Pause::NONE, programs: Vec::new() }
    }

    fn caller<'a>(&self, programs: &[&'a str]) -> Option<&'a str> {
        let mut programs = programs.iter().copied();
        let first = programs.next()?;
        let caller = if self.own.as_deref() == Some(first) { programs.next()? } else { first };
        (!SHARED.iter().any(|folder| caller.starts_with(folder))).then_some(caller)
    }

    pub fn seconds_left(&self, now: f64, programs: &[&str]) -> u32 {
        let own = self.caller(programs).and_then(|caller| self.programs.iter().find(|(name, _)| name == caller));
        let until = own.map_or(self.for_all.until, |(_, pause)| pause.until.max(self.for_all.until));
        (until - now).clamp(0.0, LONGEST).ceil() as u32
    }

    pub fn seconds_to_lookup(&self, now: f64, programs: &[&str]) -> u32 {
        let own = self.caller(programs).and_then(|caller| self.programs.iter().find(|(name, pause)| name == caller && pause.is_for_lookups));
        own.map_or(0, |(_, pause)| (pause.until - now).clamp(0.0, LONGEST).ceil() as u32)
    }

    pub fn accepted(&mut self, programs: &[&str]) {
        self.for_all = Pause::NONE;
        let caller = self.caller(programs);
        self.programs.retain(|(name, _)| Some(name.as_str()) != caller);
    }

    pub fn refused(&mut self, now: f64, programs: &[&str]) {
        self.for_all.lengthen(now, LONGEST_FOR_ALL);
        self.blame(now, programs, false);
    }

    pub fn abandoned(&mut self, now: f64, programs: &[&str]) {
        if self.blame(now, programs, false) { self.interrupted(now) } else { self.for_all.lengthen(now, LONGEST_FOR_ALL) }
    }

    pub fn stalled(&mut self, now: f64, programs: &[&str]) {
        self.blame(now, programs, true);
    }

    pub fn interrupted(&mut self, now: f64) {
        self.for_all.until = self.for_all.until.max(now + FIRST);
    }

    fn blame(&mut self, now: f64, programs: &[&str], is_for_lookups: bool) -> bool {
        let Some(caller) = self.caller(programs) else { return false };
        if let Some((_, pause)) = self.programs.iter_mut().find(|(name, _)| name == caller) {
            pause.lengthen(now, LONGEST);
            pause.is_for_lookups = is_for_lookups;
            return true;
        }
        if self.programs.len() >= MAXIMUM_PROGRAMS {
            let oldest = self.programs.iter().enumerate().min_by(|(_, a), (_, b)| a.1.until.total_cmp(&b.1.until)).map(|(index, _)| index);
            oldest.map(|index| self.programs.swap_remove(index));
        }
        let mut pause = Pause { is_for_lookups, ..Pause::NONE };
        pause.lengthen(now, LONGEST);
        self.programs.push((caller.to_owned(), pause));
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWN: &str = "/Applications/eNGF.app/Contents/MacOS/eNGF";
    const TERMINAL: &str = "/Applications/iTerm.app/Contents/MacOS/iTerm2";

    #[test]
    fn each_refusal_waits_longer_and_a_yes_starts_over() {
        let mut patience = Patience::new(None);
        let (nagging, other) = (["/tmp/a"], ["/bin/zsh"]);
        assert_eq!(patience.seconds_left(0.0, &other), 0);
        patience.refused(100.0, &nagging);
        assert_eq!((patience.seconds_left(100.0, &other), patience.seconds_left(159.5, &nagging), patience.seconds_left(160.0, &nagging)), (60, 1, 0));
        patience.refused(200.0, &nagging);
        assert_eq!(patience.seconds_left(200.0, &nagging), 120);
        for _ in 0..100 {
            patience.refused(300.0, &nagging);
        }
        assert_eq!((patience.seconds_left(300.0, &nagging), patience.seconds_left(300.0, &other)), (1_800, 300));
        patience.accepted(&other);
        assert_eq!((patience.seconds_left(300.0, &nagging), patience.seconds_left(300.0, &other)), (1_800, 0));
        for _ in 0..100 {
            patience.interrupted(400.0);
        }
        assert_eq!(patience.seconds_left(400.0, &other), 60);
        for name in 0..1_000 {
            patience.refused(500.0, &[name.to_string().as_str()]);
        }
        assert_eq!(patience.seconds_left(500.0, &["new"]), 300);
        assert!(patience.programs.len() <= MAXIMUM_PROGRAMS);
    }

    #[test]
    fn a_program_with_its_own_pause_waits_for_the_shared_one_too() {
        let mut patience = Patience::new(None);
        patience.refused(0.0, &["/tmp/a"]);
        patience.refused(50.0, &["/tmp/b"]);
        assert_eq!(patience.seconds_left(100.0, &["/tmp/a"]), 70, "its own is over at 60, the one for all at 170");
    }

    #[test]
    fn a_yes_ends_the_pause_of_the_program_itself() {
        let mut patience = Patience::new(None);
        for _ in 0..4 {
            patience.refused(0.0, &["/tmp/a"]);
        }
        patience.accepted(&["/tmp/a"]);
        assert_eq!(patience.seconds_left(0.0, &["/tmp/a"]), 0);
        patience.refused(0.0, &["/tmp/a"]);
        assert_eq!(patience.seconds_left(0.0, &["/tmp/a"]), 60, "and counts from the start");
    }

    #[test]
    fn a_pause_never_gets_shorter() {
        let mut patience = Patience::new(None);
        for _ in 0..3 {
            patience.refused(0.0, &["/bin/zsh"]);
        }
        patience.interrupted(1.0);
        assert_eq!(patience.seconds_left(1.0, &["/bin/zsh"]), 239);
        let mut patience = Patience::new(None);
        patience.refused(1_000.0, &["/tmp/a"]);
        patience.refused(0.0, &["/tmp/a"]);
        assert_eq!((patience.seconds_left(1_000.0, &["/tmp/a"]), patience.seconds_left(1_000.0, &["/tmp/b"])), (60, 60));
    }

    #[test]
    fn of_too_many_programs_the_one_nearest_its_end_is_forgotten() {
        let mut patience = Patience::new(None);
        for _ in 0..10 {
            patience.refused(0.0, &["/tmp/worst"]);
        }
        for name in 0..MAXIMUM_PROGRAMS {
            patience.stalled(0.0, &[name.to_string().as_str()]);
        }
        assert_eq!(patience.seconds_left(0.0, &["/tmp/worst"]), 1_800);
    }

    #[test]
    fn a_lookup_that_stalls_holds_up_only_its_caller() {
        let mut patience = Patience::new(None);
        for _ in 0..3 {
            patience.stalled(0.0, &["/tmp/a"]);
            patience.stalled(0.0, &["/bin/zsh"]);
        }
        assert_eq!((patience.seconds_left(0.0, &["/tmp/a"]), patience.seconds_left(0.0, &["/tmp/b"]), patience.seconds_left(0.0, &["/bin/zsh"])), (240, 0, 0));
        assert_eq!((patience.seconds_to_lookup(0.0, &["/tmp/a"]), patience.seconds_to_lookup(0.0, &["/tmp/b"]), patience.seconds_to_lookup(300.0, &["/tmp/a"])), (240, 0, 0));
        patience.refused(0.0, &["/tmp/b"]);
        assert_eq!((patience.seconds_left(0.0, &["/tmp/b"]), patience.seconds_to_lookup(0.0, &["/tmp/b"])), (60, 0));
    }

    #[test]
    fn hanging_up_lengthens_the_pause_of_the_one_that_does_it() {
        let mut patience = Patience::new(Some(OWN.into()));
        for _ in 0..20 {
            patience.abandoned(0.0, &[OWN, "/tmp/rude", TERMINAL]);
        }
        assert_eq!((patience.seconds_left(0.0, &["/tmp/rude"]), patience.seconds_left(0.0, &[TERMINAL])), (1_800, 60));
        for _ in 0..20 {
            patience.abandoned(0.0, &[OWN, "/bin/zsh", TERMINAL]);
        }
        assert_eq!((patience.seconds_left(0.0, &[TERMINAL]), patience.seconds_left(0.0, &[])), (300, 300));
    }
}
