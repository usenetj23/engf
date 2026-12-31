
use crate::due;

pub const INTERVAL: f64 = 600.0;
pub const AFTER_FAILURE: f64 = 60.0;

pub fn wait(has_failed: bool) -> f64 {
    if has_failed { AFTER_FAILURE } else { INTERVAL }
}

pub fn is_due(last: Option<f64>, has_failed: bool, is_same_network: bool, now: f64) -> bool {
    !is_same_network || due::is_due(last, wait(has_failed), now)
}

const FEWEST_FAILURES: usize = 3;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Lookup {
    Failed,
    ByPrimary,
    ByBackup,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Health {
    Good,
    Backup(usize),
    None,
}

pub fn health(lookups: impl Iterator<Item = Lookup>) -> Health {
    let (mut last, mut count) = (None, 0usize);
    for (place, lookup) in lookups.enumerate() {
        count = count.saturating_add(1);
        match lookup {
            Lookup::Failed => {}
            Lookup::ByPrimary => last = Some(Health::Good),
            Lookup::ByBackup => last = Some(Health::Backup(place)),
        }
    }
    last.unwrap_or(if count >= FEWEST_FAILURES { Health::None } else { Health::Good })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_lookup_is_repeated_sooner() {
        assert!(is_due(None, false, true, 0.0) && is_due(Some(0.0), false, false, 1.0) && is_due(Some(5.0), false, true, 4.0));
        assert_eq!([59.0, 60.0].map(|now| is_due(Some(0.0), true, true, now)), [false, true]);
        assert_eq!([599.0, 600.0].map(|now| is_due(Some(0.0), false, true, now)), [false, true]);
    }

    #[test]
    fn the_last_answer_tells_who_answers() {
        use Lookup::{ByBackup, ByPrimary, Failed};
        let of = |lookups: &[Lookup]| health(lookups.iter().copied());
        assert_eq!(of(&[Failed, Failed]), Health::Good);
        assert_eq!(of(&[Failed, Failed, Failed]), Health::None);
        assert_eq!(of(&[ByPrimary, Failed, ByBackup, Failed]), Health::Backup(2));
        assert_eq!(of(&[ByBackup, ByPrimary, Failed, Failed, Failed]), Health::Good);
    }
}
