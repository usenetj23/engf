
use super::slice;
use crate::pacing::{Bucket, Limiter};
use std::sync::Arc;

#[no_mangle]
pub extern "C" fn engf_bucket_new(rate: i64, burst_seconds: f64) -> Bucket {
    Bucket::new(rate, burst_seconds)
}

#[no_mangle]
pub unsafe extern "C" fn engf_bucket_set_rate(bucket: *mut Bucket, rate: i64, burst_seconds: f64) {
    if let Some(bucket) = unsafe { bucket.as_mut() } {
        bucket.set_rate(rate, burst_seconds);
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_bucket_reserve(bucket: *mut Bucket, bytes: i64, now: f64) -> f64 {
    unsafe { bucket.as_mut() }.map_or(0.0, |bucket| bucket.reserve(bytes, now))
}

#[no_mangle]
pub extern "C" fn engf_limiter_new() -> *mut Limiter {
    Arc::into_raw(Arc::<Limiter>::default()).cast_mut()
}

#[no_mangle]
pub unsafe extern "C" fn engf_limiter_free(limiter: *mut Limiter) {
    if !limiter.is_null() {
        drop(unsafe { Arc::from_raw(limiter) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_limiter_delay(limiter: *const Limiter, app: *const u8, length: usize, is_up: bool, is_datagram: bool, bytes: i64, rate: i64, now: f64) -> f64 {
    let (Some(limiter), app) = (unsafe { limiter.as_ref() }, unsafe { slice(app, length) }) else { return 0.0 };
    let rate = (rate > 0).then_some(rate);
    if is_datagram { limiter.datagram_delay(app, is_up, bytes, rate, now).unwrap_or(-1.0) } else { limiter.delay(app, is_up, bytes, rate, now) }
}
