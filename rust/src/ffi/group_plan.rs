
use super::{slice, slice_mut};
use crate::group_plan::{plan, Facts, Made, State, Wanted};

#[repr(C)]
#[derive(Clone, Copy)]
pub struct EngfPlanWanted {
    condition: u32,
    is_plain: bool,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct EngfPlanMade {
    condition: u32,
    state: u8,
    is_absent: bool,
    is_placed: bool,
}

#[no_mangle]
pub unsafe extern "C" fn engf_group_plan(
    wanted: *const EngfPlanWanted, wanted_count: usize, made: *const EngfPlanMade, made_count: usize, facts: u8, fates: *mut u8, ends: *mut u8,
) -> bool {
    let (wanted, made, fates, ends) = unsafe { (slice(wanted, wanted_count), slice(made, made_count), slice_mut(fates, wanted_count), slice_mut(ends, made_count)) };
    let wanted: Vec<Wanted> = wanted.iter().map(|one| Wanted { condition: one.condition, is_plain: one.is_plain }).collect();
    let made: Vec<Made> = made
        .iter()
        .map(|one| Made { condition: one.condition, state: State::numbered(one.state), is_absent: one.is_absent, is_placed: one.is_placed })
        .collect();
    let next = plan(&wanted, &made, Facts { lists_plain_rules: facts & 1 != 0, list_blocks: facts & 2 != 0, in_order: facts & 4 != 0 });
    fates.iter_mut().zip(next.wanted).for_each(|(out, fate)| *out = fate as u8);
    ends.iter_mut().zip(next.made).for_each(|(out, end)| *out = end as u8);
    next.lists_plain_rules
}
