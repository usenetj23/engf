
use crate::proof_reads::{outcome, Asked, Kind, Reads};

fn kind(is_notice: bool) -> Kind {
    if is_notice { Kind::Notice } else { Kind::Authorization }
}

#[no_mangle]
pub extern "C" fn engf_proof_reads_new(slow_after: f64) -> *mut Reads {
    Box::into_raw(Box::new(Reads::new(slow_after)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_proof_reads_free(reads: *mut Reads) {
    if !reads.is_null() {
        drop(unsafe { Box::from_raw(reads) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_proof_reads_ask(reads: *mut Reads, program: u64, volume: u64, is_notice: bool, now: f64) -> u8 {
    unsafe { reads.as_mut() }.map_or(Asked::Slow, |reads| reads.ask(program, volume, kind(is_notice), now)) as u8
}

#[no_mangle]
pub unsafe extern "C" fn engf_proof_reads_next(reads: *mut Reads, now: f64) -> u64 {
    unsafe { reads.as_mut() }.and_then(|reads| reads.next(now)).unwrap_or(0)
}

#[no_mangle]
pub unsafe extern "C" fn engf_proof_reads_given_up(reads: *mut Reads, now: f64) -> u64 {
    unsafe { reads.as_mut() }.and_then(|reads| reads.given_up(now)).unwrap_or(0)
}

#[no_mangle]
pub unsafe extern "C" fn engf_proof_reads_left(reads: *mut Reads, program: u64, is_notice: bool) -> bool {
    unsafe { reads.as_mut() }.is_some_and(|reads| reads.left(program, kind(is_notice)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_proof_reads_ended(reads: *mut Reads, program: u64, now: f64) {
    if let Some(reads) = unsafe { reads.as_mut() } {
        reads.ended(program, now);
    }
}

#[no_mangle]
pub extern "C" fn engf_proof_outcome(answer: u8, is_notice: bool) -> u8 {
    outcome(answer, kind(is_notice)) as u8
}
