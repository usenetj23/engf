
use crate::protection::{is_over, judge, step, Change, Facts, Origin, Step, Verdict};

#[no_mangle]
pub extern "C" fn engf_protection_judge(change: u8, is_on: bool, origin: u8, facts: u8) -> u8 {
    let has = |bit: u8| facts & bit != 0;
    let known = Change::numbered(change, is_on).zip(Origin::numbered(origin));
    let verdict = known.map_or(Verdict::Locked, |(change, origin)| {
        judge(change, Facts { origin, is_locked: has(1), is_by_hand: has(2), enforces: has(4), manages_mode: has(8) })
    });
    verdict as u8
}

#[repr(C)]
pub struct RevertStep {
    pub deadline: f64,
    pub kind: u8,
}

#[no_mangle]
pub extern "C" fn engf_revert_step(waiting: u8, deadline: f64, risky: u8, is_guarded: bool, seconds: f64, now: f64) -> RevertStep {
    let (kind, deadline) = match step((waiting != 0).then_some((waiting, deadline)), risky, is_guarded, seconds, now) {
        Step::Stay => (0, 0.0),
        Step::Close => (1, 0.0),
        Step::Open(deadline) => (2, deadline),
        Step::Grow(deadline) => (3, deadline),
    };
    RevertStep { deadline, kind }
}

#[no_mangle]
pub extern "C" fn engf_revert_is_over(deadline: f64, now: f64) -> bool {
    is_over(deadline, now)
}
