
use super::guard::give;
use super::{slice, slice_mut};
use crate::managed::carried::carried;
use crate::managed::hold::{is_retried, is_sound, next, Next, Reading, RELEASE_SECONDS};
use crate::managed::policy_file::PolicyFile;
use crate::managed::answer;
use crate::wire::Writer;

#[no_mangle]
pub unsafe extern "C" fn engf_managed_read(json: *const u8, length: usize, out: *mut u8, capacity: usize) -> usize {
    let (json, out) = unsafe { (slice(json, length), slice_mut(out, capacity)) };
    give(&answer(json), out)
}

#[no_mangle]
pub unsafe extern "C" fn engf_managed_carried(rules: *const u8, length: usize, out: *mut u8, capacity: usize) -> usize {
    let (rules, out) = unsafe { (slice(rules, length), slice_mut(out, capacity)) };
    carried(rules).map_or(0, |(policy, left_out)| {
        let mut w = Writer::default();
        w.count(left_out);
        w.raw(&policy.write());
        give(&w.bytes, out)
    })
}

#[no_mangle]
pub unsafe extern "C" fn engf_policy_read(json: *const u8, length: usize, out: *mut u8, capacity: usize) -> usize {
    let (json, out) = unsafe { (slice(json, length), slice_mut(out, capacity)) };
    PolicyFile::read(json).map_or(0, |file| give(&file.write(), out))
}

#[no_mangle]
pub unsafe extern "C" fn engf_managed_next(is_held: bool, reading: u8, now: f64, missing_since: *mut f64) -> u8 {
    let Some(since) = (unsafe { missing_since.as_mut() }) else { return 0 };
    let reading = match reading {
        0 => Reading::Absent,
        1 => Reading::Valid,
        _ => Reading::Refused,
    };
    let (answer, missing) = match next(is_held, Some(*since).filter(|since| !since.is_nan()), reading, now) {
        Next::Keep => (0, f64::NAN),
        Next::Wait(since) => (1, since),
        Next::Release => (2, f64::NAN),
        Next::Take => (3, f64::NAN),
    };
    *since = missing;
    answer
}

#[no_mangle]
pub extern "C" fn engf_managed_is_retried(refused_at: f64, now: f64) -> bool {
    is_retried(refused_at, now)
}

#[no_mangle]
pub extern "C" fn engf_managed_release_seconds() -> f64 {
    RELEASE_SECONDS
}

#[no_mangle]
pub unsafe extern "C" fn engf_managed_right_is_sound(definition: *const u8, length: usize) -> bool {
    is_sound(unsafe { slice(definition, length) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_time_a_file_is_missing_is_kept_by_the_caller() {
        let mut since = f64::NAN;
        let mut next = |is_in_force, reading, now| unsafe { (engf_managed_next(is_in_force, reading, now, &raw mut since), since) };
        assert_eq!(next(true, 0, 10.0), (1, 10.0));
        assert_eq!(next(true, 0, 20.0), (1, 10.0));
        let (answer, missing) = next(true, 2, 21.0);
        assert!(answer == 0 && missing.is_nan(), "a file is there again, though a bad one");
        assert_eq!(next(true, 0, 22.0), (1, 22.0));
        assert_eq!(next(true, 0, 37.0).0, 2);
        assert_eq!((next(true, 1, 38.0).0, next(false, 0, 39.0).0, next(true, 9, 40.0).0), (3, 0, 0));
        assert_eq!(engf_managed_release_seconds(), 15.0);
        assert!(engf_managed_is_retried(0.0, 60.0) && !engf_managed_is_retried(0.0, 59.0));
        unsafe {
            assert_eq!(engf_managed_next(true, 0, 1.0, std::ptr::null_mut()), 0);
            assert!(!engf_managed_right_is_sound(std::ptr::null(), 0));
            assert_eq!((engf_managed_carried(std::ptr::null(), 0, std::ptr::null_mut(), 0), engf_policy_read(std::ptr::null(), 0, std::ptr::null_mut(), 0)), (0, 0));
        }
    }

    #[test]
    fn what_a_profile_cannot_carry_is_counted_first() {
        let answer = |rules: &[u8]| unsafe {
            let mut out = [0; 64];
            let length = engf_managed_carried(rules.as_ptr(), rules.len(), out.as_mut_ptr(), out.len());
            out.get(..length).map(<[u8]>::to_vec)
        };
        assert_eq!(answer(b"[1,2]"), Some(vec![2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
        assert_eq!(answer(b"{}"), Some(vec![]));
    }
}
