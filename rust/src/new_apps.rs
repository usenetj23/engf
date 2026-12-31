
const MOST: usize = 60;
const DAY: f64 = 86_400.0;
const SETTLING: f64 = 7.0 * DAY;
const KEPT: f64 = 30.0 * DAY;

pub fn is_new(began: Option<f64>, installed: Option<f64>, now: f64) -> bool {
    began.is_none_or(|began| now >= began + SETTLING || installed.is_some_and(|installed| installed >= began))
}

pub fn has_room(watched: usize) -> bool {
    watched < MOST
}

#[derive(Clone, Copy, Debug)]
pub struct Watch {
    pub is_ready: bool,
    pub ends: f64,
    pub waits_since: Option<f64>,
    pub has_rule: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Stage {
    Stays = 0,
    Due = 1,
    Old = 2,
}

pub fn stage(watch: Watch, now: f64) -> Stage {
    if !watch.is_ready {
        return if watch.ends <= now { Stage::Due } else { Stage::Stays };
    }
    if !watch.has_rule && now > watch.waits_since.unwrap_or(watch.ends) + KEPT { Stage::Old } else { Stage::Stays }
}

pub fn is_reported(is_held: bool, is_used: bool, is_here: bool) -> bool {
    is_held || is_used && is_here
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn while_the_history_is_young_only_what_was_installed_since_is_new() {
        assert!(is_new(None, None, 0.0));
        assert!(!is_new(Some(100.0), None, 200.0) && !is_new(Some(100.0), Some(99.0), 200.0) && is_new(Some(100.0), Some(100.0), 200.0));
        assert!(!is_new(Some(100.0), None, 99.0 + SETTLING) && is_new(Some(100.0), None, 100.0 + SETTLING));
        assert!(has_room(59) && !has_room(60));
    }

    #[test]
    fn a_report_goes_when_nobody_answers_but_never_a_block() {
        let watch = Watch { is_ready: false, ends: 100.0, waits_since: None, has_rule: true };
        assert_eq!([99.0, 100.0].map(|now| stage(watch, now)), [Stage::Stays, Stage::Due]);
        let ready = Watch { is_ready: true, has_rule: false, ..watch };
        assert_eq!([100.0 + KEPT, 101.0 + KEPT].map(|now| stage(ready, now)), [Stage::Stays, Stage::Old]);
        assert_eq!(stage(Watch { waits_since: Some(200.0), ..ready }, 200.0 + KEPT), Stage::Stays);
        assert_eq!(stage(Watch { has_rule: true, ..ready }, f64::MAX), Stage::Stays);
    }

    #[test]
    fn what_did_nothing_or_is_gone_is_reported_only_when_held() {
        assert!(is_reported(false, true, true) && !is_reported(false, true, false) && !is_reported(false, false, true) && is_reported(true, false, false));
    }
}
