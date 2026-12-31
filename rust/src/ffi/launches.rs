
use super::slice;
use crate::launches::{question, LaunchPolicy, LaunchVerdict, Program, CDHASH_BYTES, SHA256_BYTES};

#[no_mangle]
pub unsafe extern "C" fn engf_launch_new(bytes: *const u8, length: usize) -> *mut LaunchPolicy {
    LaunchPolicy::read(unsafe { slice(bytes, length) }).map_or(std::ptr::null_mut(), |policy| Box::into_raw(Box::new(policy)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_launch_free(policy: *mut LaunchPolicy) {
    if !policy.is_null() {
        drop(unsafe { Box::from_raw(policy) });
    }
}

unsafe fn program<'a>(code_hash: *const u8, signing_id: (*const u8, usize), team_id: (*const u8, usize), is_platform: bool, is_valid: bool, is_proven: bool) -> Program<'a> {
    let (hash, id, team) = unsafe {
        (slice(code_hash, if code_hash.is_null() { 0 } else { CDHASH_BYTES }), slice(signing_id.0, signing_id.1), slice(team_id.0, team_id.1))
    };
    Program {
        code_hash: <[u8; CDHASH_BYTES]>::try_from(hash).ok().filter(|hash| hash.iter().any(|byte| *byte != 0)),
        signing_id: (!id.is_empty()).then_some(id),
        team_id: (!team.is_empty()).then_some(team),
        is_platform,
        is_valid,
        is_proven,
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_launch_decide(policy: *const LaunchPolicy, code_hash: *const u8, signing_id: *const u8, signing_id_length: usize,
                                            team_id: *const u8, team_id_length: usize, is_platform: bool, is_valid: bool, is_proven: bool) -> LaunchVerdict {
    let Some(policy) = (unsafe { policy.as_ref() }) else { return LaunchVerdict { denies: false, reason: crate::launches::reason::OFF } };
    policy.decide(&unsafe { program(code_hash, (signing_id, signing_id_length), (team_id, team_id_length), is_platform, is_valid, is_proven) })
}

#[no_mangle]
pub unsafe extern "C" fn engf_launch_question(policy: *const LaunchPolicy, code_hash: *const u8, signing_id: *const u8, signing_id_length: usize,
                                              team_id: *const u8, team_id_length: usize, is_platform: bool, is_valid: bool, is_proven: bool, has_script: bool) -> u8 {
    let Some(policy) = (unsafe { policy.as_ref() }) else { return question::NONE };
    policy.question(&unsafe { program(code_hash, (signing_id, signing_id_length), (team_id, team_id_length), is_platform, is_valid, is_proven) }, has_script)
}

#[no_mangle]
pub unsafe extern "C" fn engf_launch_allows_file(policy: *const LaunchPolicy, path: *const u8, length: usize, sha256: *const u8) -> bool {
    let (policy, path, hash) = unsafe { (policy.as_ref(), slice(path, length), slice(sha256, if sha256.is_null() { 0 } else { SHA256_BYTES })) };
    let (Some(policy), Ok(hash)) = (policy, <[u8; SHA256_BYTES]>::try_from(hash)) else { return false };
    policy.allows_file(path, &hash)
}

#[no_mangle]
pub unsafe extern "C" fn engf_launch_weakens(policy: *const LaunchPolicy, old: *const LaunchPolicy) -> bool {
    match unsafe { (policy.as_ref(), old.as_ref()) } {
        (Some(policy), Some(old)) => policy.weakens(old),
        _ => true,
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_launch_allows_stamp(policy: *const LaunchPolicy, path: *const u8, length: usize, stamp: *const u8,
                                                  stamp_length: usize) -> bool {
    let (policy, path, stamp) = unsafe { (policy.as_ref(), slice(path, length), slice(stamp, stamp_length)) };
    policy.is_some_and(|policy| policy.allows_stamp(path, stamp))
}
