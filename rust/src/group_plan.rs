
use std::collections::{HashMap, HashSet};

const MOST_RULES: usize = 5_000;
const MOST_PLAIN_RULES: usize = 500;

#[derive(Clone, Copy, Debug)]
pub struct Wanted {
    pub condition: u32,
    pub is_plain: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    Gone,
    Taken,
    Off,
    On,
}

impl State {
    pub fn numbered(number: u8) -> Self {
        [Self::Gone, Self::Taken, Self::Off, Self::On].get(usize::from(number)).copied().unwrap_or(Self::Taken)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Made {
    pub condition: u32,
    pub state: State,
    pub is_absent: bool,
    pub is_placed: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct Facts {
    pub lists_plain_rules: bool,
    pub list_blocks: bool,
    pub in_order: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fate {
    Known = 0,
    New = 1,
    Back = 2,
    Listed = 3,
    LeftOut = 4,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum End {
    Wanted = 0,
    Remove = 1,
    RemoveOff = 2,
    Remember = 3,
    Move = 4,
}

#[derive(PartialEq, Debug)]
pub struct Plan {
    pub wanted: Vec<Fate>,
    pub made: Vec<End>,
    pub lists_plain_rules: bool,
}

pub fn plan(wanted: &[Wanted], made: &[Made], facts: Facts) -> Plan {
    let mut known: HashMap<u32, &Made> = HashMap::new();
    for one in made {
        known.entry(one.condition).or_insert(one);
    }
    let plain: HashSet<u32> = wanted.iter().filter(|one| one.is_plain).map(|one| one.condition).collect();
    let is_listing = facts.lists_plain_rules || !facts.in_order && plain.len() > MOST_PLAIN_RULES;
    let is_listed = |condition: u32| {
        let moves = |made: &&Made| facts.list_blocks && !facts.in_order && !made.is_placed && made.state == State::On;
        is_listing && plain.contains(&condition) && known.get(&condition).is_none_or(moves)
    };
    let certain = wanted.iter().filter(|one| !one.is_plain || known.contains_key(&one.condition)).count();
    let mut room = if is_listing || !facts.in_order { usize::MAX } else { MOST_RULES.saturating_sub(certain) };
    let mut kept = HashSet::new();
    let fates = wanted.iter().map(|one| {
        if is_listed(one.condition) {
            return Fate::Listed;
        }
        let made = known.get(&one.condition);
        if one.is_plain && made.is_none() {
            if room == 0 {
                return Fate::LeftOut;
            }
            room = room.saturating_sub(1);
        }
        kept.insert(one.condition);
        match made {
            None => Fate::New,
            Some(made) if made.is_absent && made.state == State::Gone => Fate::Back,
            Some(_) => Fate::Known,
        }
    });
    let wanted = fates.collect();
    let ends = made.iter().map(|one| match one.state {
        _ if kept.contains(&one.condition) => End::Wanted,
        State::On if is_listed(one.condition) => End::Move,
        State::On => End::Remove,
        State::Off => End::RemoveOff,
        State::Gone | State::Taken => End::Remember,
    });
    Plan { made: ends.collect(), wanted, lists_plain_rules: is_listing }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULES: Facts = Facts { lists_plain_rules: false, list_blocks: true, in_order: false };
    const LIST: Facts = Facts { lists_plain_rules: true, ..RULES };

    fn plain(condition: u32) -> Wanted {
        Wanted { condition, is_plain: true }
    }

    fn made(condition: u32, state: State) -> Made {
        Made { condition, state, is_absent: false, is_placed: false }
    }

    #[test]
    fn an_update_touches_only_its_own_rules() {
        let before = [made(1, State::On), made(2, State::On), made(3, State::Off), made(4, State::Taken), made(5, State::Gone)];
        let next = plan(&[plain(1), plain(9)], &before, RULES);
        assert_eq!(next.wanted, [Fate::Known, Fate::New]);
        assert_eq!(next.made, [End::Wanted, End::Remove, End::RemoveOff, End::Remember, End::Remember]);
        assert!(!next.lists_plain_rules);
    }

    #[test]
    fn what_the_user_deleted_stays_away_and_what_was_off_comes_back_off() {
        let absent = Made { is_absent: true, ..made(2, State::Gone) };
        assert_eq!(plan(&[plain(1), plain(2)], &[made(1, State::Gone), absent], RULES).wanted, [Fate::Known, Fate::Back]);
    }

    #[test]
    fn many_plain_rules_become_a_list_but_not_what_the_user_touched() {
        let many: Vec<Wanted> = (0..501).map(plain).collect();
        let placed = Made { is_placed: true, ..made(3, State::On) };
        let before = [made(0, State::On), made(1, State::Off), made(2, State::Gone), placed];
        let next = plan(&many, &before, RULES);
        assert!(next.lists_plain_rules);
        assert_eq!(next.wanted[..5], [Fate::Listed, Fate::Known, Fate::Known, Fate::Known, Fate::Listed]);
        assert_eq!(next.made, [End::Move, End::Wanted, End::Wanted, End::Wanted]);
        assert_eq!(plan(&many[..500], &[], RULES).wanted[0], Fate::New);
        assert_eq!(plan(&many[..1], &[], LIST).wanted, [Fate::Listed]);
        assert_eq!(plan(&many[..1], &before[..1], Facts { list_blocks: false, ..LIST }).wanted, [Fate::Known]);
        assert_eq!(plan(&[Wanted { condition: 7, is_plain: false }], &[], LIST).wanted, [Fate::New]);
    }

    #[test]
    fn read_top_to_bottom_only_so_many_rules_fit() {
        let many: Vec<Wanted> = (0..6_000).map(plain).collect();
        let next = plan(&many, &[made(5_999, State::On)], Facts { in_order: true, ..RULES });
        assert_eq!(next.wanted.iter().filter(|fate| **fate == Fate::New).count(), MOST_RULES - 1);
        assert_eq!((next.wanted[4_998], next.wanted[4_999], next.wanted[5_999]), (Fate::New, Fate::LeftOut, Fate::Known));
        assert!(!next.lists_plain_rules);
    }

    #[test]
    fn of_two_made_for_one_condition_the_first_counts() {
        let next = plan(&[plain(1)], &[made(1, State::On), made(1, State::Gone)], LIST);
        assert_eq!((next.wanted, next.made), (vec![Fate::Listed], vec![End::Move, End::Remember]));
        assert!(plan(&[], &[], LIST).wanted.is_empty());
    }
}
