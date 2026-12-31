
use crate::models::{Offer, Reach};
use crate::wire::{Reader, Writer};

pub mod differs {
    pub const PROGRAM: u8 = 1;
    pub const PRIORITY: u8 = 2;
    pub const REST: u8 = 4;
}

pub mod obstacle {
    pub const OTHER_MAC: u8 = 1;
    pub const SECTION_OFF: u8 = 2;
    pub const GROUP_OFF: u8 = 4;
    pub const PROFILE: u8 = 8;
    pub const NOT_APPLIED: u8 = 16;
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Candidate {
    pub is_ours: bool,
    pub is_on: bool,
    pub differs: u8,
    pub obstacles: u8,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Opening {
    pub is_managed: bool,
    pub is_priority: bool,
    pub place: u32,
    pub specificity: u8,
    pub names_helper: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Holder {
    pub is_priority: bool,
    pub place: Option<u32>,
}

pub fn before(holder: Holder, openings: &[Opening]) -> Vec<u32> {
    let mut found: Vec<(&Opening, u32)> = openings
        .iter()
        .zip(0u32..)
        .filter(|(rule, _)| {
            let is_closer = rule.specificity > 1 || (rule.specificity == 1 && rule.names_helper);
            let wins = if rule.is_priority == holder.is_priority { is_closer } else { rule.is_priority };
            rule.is_managed
                || match holder.place {
                    Some(place) if rule.place != place => rule.place < place,
                    _ => wins,
                }
        })
        .collect();
    let place = |rule: &Opening| if holder.place.is_some() { rule.place } else { 0 };
    found.sort_by_key(|(rule, _)| (!rule.is_managed, place(rule), !rule.is_priority, u8::MAX.saturating_sub(rule.specificity)));
    found.into_iter().map(|(_, number)| number).collect()
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Circumstances {
    pub has_program: bool,
    pub has_group: bool,
    pub is_filtering: bool,
    pub still_allowed: bool,
    pub still_open: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    None = 0,
    SharedProgram = 1,
    MovingScript = 2,
    NoProgram = 3,
    NoGroup = 4,
    NotFiltering = 5,
    OtherMac = 6,
    SectionOff = 7,
    GroupOff = 8,
    Profile = 9,
    NotApplied = 10,
    OldProgram = 11,
    StillAllowed = 12,
    StillOpen = 13,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Unavailable = 0,
    Off = 1,
    On = 2,
    OwnRule = 3,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    pub state: State,
    pub reason: Reason,
    pub rule: Option<u32>,
    pub restores: Option<u32>,
    pub deletes: Vec<u32>,
}

pub fn decide(offer: Offer, now: Circumstances, rules: &[Candidate]) -> Decision {
    let first = |fits: &dyn Fn(&Candidate) -> bool| rules.iter().zip(0u32..).find(|(rule, _)| fits(rule)).map(|(rule, place)| (*rule, place));
    let deletes = rules.iter().zip(0u32..).filter(|(r, _)| r.is_ours && r.differs & !differs::PROGRAM == 0).map(|(_, place)| place).collect();
    let on = first(&|r| r.is_ours && r.is_on && r.differs == 0 && r.obstacles == 0)
        .or_else(|| first(&|r| r.is_ours && r.is_on && r.differs == 0))
        .map(|found| (State::On, found))
        .or_else(|| first(&|r| !r.is_ours && r.is_on && r.differs == 0 && r.obstacles == 0).map(|found| (State::OwnRule, found)))
        .or_else(|| first(&|r| r.is_ours && r.is_on && r.differs == differs::PROGRAM).map(|found| (State::On, found)));
    if let Some((state, (rule, place))) = on {
        return Decision { state, reason: weakness(rule, now), rule: Some(place), restores: None, deletes };
    }
    let reason = match offer {
        Offer::Shared => Reason::SharedProgram,
        Offer::Moving => Reason::MovingScript,
        _ if !now.has_program => Reason::NoProgram,
        _ if !now.has_group => Reason::NoGroup,
        _ => Reason::None,
    };
    Decision {
        state: if reason == Reason::None { State::Off } else { State::Unavailable },
        reason,
        rule: first(&|r| r.is_ours && r.is_on).map(|(_, place)| place),
        restores: first(&|r| r.is_ours && r.differs & !differs::PRIORITY == 0).map(|(_, place)| place),
        deletes,
    }
}

fn weakness(rule: Candidate, now: Circumstances) -> Reason {
    let is = |obstacle| rule.obstacles & obstacle != 0;
    match () {
        () if !now.is_filtering => Reason::NotFiltering,
        () if is(obstacle::OTHER_MAC) => Reason::OtherMac,
        () if is(obstacle::SECTION_OFF) => Reason::SectionOff,
        () if is(obstacle::GROUP_OFF) => Reason::GroupOff,
        () if is(obstacle::PROFILE) => Reason::Profile,
        () if rule.differs & differs::PROGRAM != 0 => Reason::OldProgram,
        () if rule.obstacles != 0 => Reason::NotApplied,
        () if now.still_allowed => Reason::StillAllowed,
        () if now.still_open => Reason::StillOpen,
        () => Reason::None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Naming {
    pub by_path: bool,
    pub for_script: bool,
    pub covers_helpers: bool,
}

pub fn naming(offer: Offer, is_file: bool, reach: Reach) -> Option<Naming> {
    match offer {
        Offer::Program => Some(Naming { by_path: is_file, for_script: false, covers_helpers: reach != Reach::Itself }),
        Offer::Script => Some(Naming { by_path: is_file, for_script: true, covers_helpers: false }),
        Offer::Shared | Offer::Moving => None,
    }
}

impl Offer {
    pub fn read(code: u8) -> Option<Self> {
        [Self::Program, Self::Script, Self::Shared, Self::Moving].into_iter().find(|offer| *offer as u8 == code)
    }
}

pub fn answer(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut r = Reader::new(bytes);
    let offer = Offer::read(r.u8()?)?;
    let now = Circumstances { has_program: r.bool()?, has_group: r.bool()?, is_filtering: r.bool()?, still_allowed: r.bool()?, still_open: r.bool()? };
    let rules = r.list(|r| Some(Candidate { is_ours: r.bool()?, is_on: r.bool()?, differs: r.u8()?, obstacles: r.u8()? }))?;
    let (is_priority, is_ordered, place) = (r.bool()?, r.bool()?, r.u32()?);
    let openings = r.list(|r| {
        Some(Opening { is_managed: r.bool()?, is_priority: r.bool()?, place: r.u32()?, specificity: r.u8()?, names_helper: r.bool()? })
    })?;
    if !r.is_empty() {
        return None;
    }
    let first = before(Holder { is_priority, place: is_ordered.then_some(place) }, &openings);
    let decision = decide(offer, Circumstances { still_allowed: now.still_allowed || !first.is_empty(), ..now }, &rules);
    let mut w = Writer::default();
    w.raw(&[decision.state as u8, decision.reason as u8]);
    for place in [decision.rule, decision.restores] {
        w.raw(&place.unwrap_or(u32::MAX).to_le_bytes());
    }
    for places in [&decision.deletes, &first] {
        w.count(places.len());
        places.iter().for_each(|place| w.raw(&place.to_le_bytes()));
    }
    Some(w.bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: Circumstances = Circumstances { has_program: true, has_group: true, is_filtering: true, still_allowed: false, still_open: false };
    const OURS: Candidate = Candidate { is_ours: true, is_on: true, differs: 0, obstacles: 0 };
    const THEIRS: Candidate = Candidate { is_ours: false, ..OURS };

    fn program(now: Circumstances, rules: &[Candidate]) -> Decision {
        decide(Offer::Program, now, rules)
    }

    #[test]
    fn on_and_holding() {
        let found = program(GOOD, &[THEIRS, OURS]);
        assert_eq!((found.state, found.reason, found.rule, found.deletes), (State::On, Reason::None, Some(1), vec![1]));
        let found = program(GOOD, &[THEIRS]);
        assert_eq!((found.state, found.reason, found.rule, found.deletes), (State::OwnRule, Reason::None, Some(0), vec![]));
        assert_eq!(program(GOOD, &[]), Decision { state: State::Off, reason: Reason::None, rule: None, restores: None, deletes: vec![] });
    }

    #[test]
    fn says_why_the_rule_does_not_hold() {
        for (obstacles, expected) in [
            (obstacle::OTHER_MAC, Reason::OtherMac), (obstacle::SECTION_OFF, Reason::SectionOff), (obstacle::GROUP_OFF, Reason::GroupOff),
            (obstacle::PROFILE, Reason::Profile), (obstacle::NOT_APPLIED, Reason::NotApplied),
            (obstacle::NOT_APPLIED | obstacle::GROUP_OFF, Reason::GroupOff),
        ] {
            let found = program(GOOD, &[Candidate { obstacles, ..OURS }]);
            assert_eq!((found.state, found.reason, found.deletes.len()), (State::On, expected, 1));
        }
        for (now, expected) in [
            (Circumstances { is_filtering: false, still_allowed: true, ..GOOD }, Reason::NotFiltering),
            (Circumstances { still_allowed: true, still_open: true, ..GOOD }, Reason::StillAllowed),
            (Circumstances { still_open: true, ..GOOD }, Reason::StillOpen),
        ] {
            assert_eq!(program(now, &[OURS]).reason, expected);
            assert_eq!(program(now, &[THEIRS]).reason, expected);
        }
        assert_eq!(program(GOOD, &[Candidate { obstacles: obstacle::GROUP_OFF, ..OURS }, OURS]).rule, Some(1));
        assert_eq!(program(GOOD, &[Candidate { obstacles: obstacle::PROFILE, ..THEIRS }]).state, State::Off);
    }

    #[test]
    fn a_changed_rule_is_the_persons() {
        let changed = Candidate { differs: differs::REST, ..OURS };
        let found = program(GOOD, &[changed]);
        assert_eq!((found.state, found.rule, found.restores, found.deletes), (State::Off, Some(0), None, vec![]));
        let weaker = Candidate { differs: differs::PRIORITY, ..OURS };
        let found = program(GOOD, &[weaker]);
        assert_eq!((found.state, found.restores, found.deletes), (State::Off, Some(0), vec![]));
        let off = Candidate { is_on: false, ..OURS };
        let found = program(GOOD, &[off]);
        assert_eq!((found.state, found.rule, found.restores, found.deletes), (State::Off, None, Some(0), vec![0]));
        assert_eq!(program(GOOD, &[THEIRS, changed, OURS]).deletes, [2]);
        assert_eq!(program(GOOD, &[Candidate { is_on: false, ..THEIRS }]).restores, None);
    }

    #[test]
    fn a_rule_for_the_program_as_it_was_can_be_taken_away() {
        let old = Candidate { differs: differs::PROGRAM, ..OURS };
        let found = program(GOOD, &[old]);
        assert_eq!((found.state, found.reason, found.deletes), (State::On, Reason::OldProgram, vec![0]));
        assert_eq!(decide(Offer::Shared, GOOD, &[old]).state, State::On);
        assert_eq!(program(GOOD, &[old, OURS]).rule, Some(1));
        assert_eq!(program(GOOD, &[old, OURS]).deletes, [0, 1]);
        assert_eq!(program(GOOD, &[Candidate { differs: differs::PROGRAM | differs::REST, ..OURS }]).deletes, Vec::<u32>::new());
    }

    #[test]
    fn says_why_there_is_no_switch() {
        let reason = |offer, now| (decide(offer, now, &[]).state, decide(offer, now, &[]).reason);
        assert_eq!(reason(Offer::Shared, Circumstances::default()), (State::Unavailable, Reason::SharedProgram));
        assert_eq!(reason(Offer::Moving, GOOD), (State::Unavailable, Reason::MovingScript));
        assert_eq!(reason(Offer::Script, Circumstances { has_program: false, ..GOOD }), (State::Unavailable, Reason::NoProgram));
        assert_eq!(reason(Offer::Program, Circumstances { has_group: false, ..GOOD }), (State::Unavailable, Reason::NoGroup));
        assert_eq!(reason(Offer::Script, GOOD), (State::Off, Reason::None));
    }

    #[test]
    fn names_only_the_model() {
        let named = |offer, is_file, reach| naming(offer, is_file, reach).map(|n| (n.by_path, n.for_script, n.covers_helpers));
        assert_eq!(named(Offer::Program, false, Reach::Started), Some((false, false, true)));
        assert_eq!(named(Offer::Program, true, Reach::Itself), Some((true, false, false)));
        assert_eq!(named(Offer::Script, false, Reach::Itself), Some((false, true, false)));
        assert_eq!(named(Offer::Shared, false, Reach::Itself).or(named(Offer::Moving, false, Reach::Itself)), None);
    }

    #[test]
    fn finds_what_comes_first() {
        let rule = Opening { is_priority: true, place: u32::MAX, specificity: 2, ..Opening::default() };
        let holder = Holder { is_priority: true, place: None };
        let first = |rule| !before(holder, &[rule]).is_empty();
        assert!(first(rule));
        assert!(!first(Opening { is_priority: false, ..rule }));
        assert!(first(Opening { is_priority: false, is_managed: true, specificity: 0, ..rule }));
        assert!(!first(Opening { specificity: 1, ..rule }));
        assert!(first(Opening { specificity: 1, names_helper: true, ..rule }));
        assert!(!first(Opening { specificity: 0, names_helper: true, ..rule }));
        let managed = Opening { is_managed: true, is_priority: false, specificity: 0, ..rule };
        assert_eq!(before(holder, &[Opening { specificity: 1, names_helper: true, ..rule }, rule, managed]), [2, 1, 0]);
    }

    #[test]
    fn read_top_to_bottom_the_place_decides() {
        let holder = Holder { is_priority: true, place: Some(5) };
        let at = |place| Opening { place, ..Opening::default() };
        let strong = Opening { is_priority: true, specificity: 2, ..at(6) };
        let managed = Opening { is_managed: true, ..at(u32::MAX) };
        assert_eq!(before(holder, &[at(4), strong, at(1), managed, at(u32::MAX)]), [3, 2, 0]);
        let last = Holder { place: Some(u32::MAX), ..holder };
        assert_eq!(before(last, &[at(u32::MAX), Opening { place: u32::MAX, ..strong }]), [1]);
    }

    #[test]
    fn broken_bytes_give_no_answer() {
        let good = [0, 1, 1, 1, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(answer(&good), Some(vec![1, 0, 255, 255, 255, 255, 255, 255, 255, 255, 0, 0, 0, 0, 0, 0, 0, 0]));
        assert_eq!(answer(&[good.as_slice(), &[7]].concat()), None);
        assert_eq!(answer(&good[..19]), None);
        assert_eq!(answer(&[[9].as_slice(), &good[1..]].concat()), None);
        assert_eq!(answer(&[]), None);
    }
}
