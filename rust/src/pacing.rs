
use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

const BURST: f64 = 0.25;
const LONGEST_DATAGRAM_WAIT: f64 = 0.5;
const MOST_BUCKETS: usize = 4_096;
const LEAST_QUEUE: f64 = 16_384.0;
const LARGEST_QUEUE: f64 = 1_048_576.0;

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Bucket {
    pub rate: f64,
    pub burst: f64,
    tokens: f64,
    updated: f64,
    is_started: bool,
}

impl Bucket {
    pub fn new(rate: i64, burst_seconds: f64) -> Self {
        let (rate, burst) = Self::measures(rate, burst_seconds);
        Self { rate, burst, tokens: burst, updated: 0.0, is_started: false }
    }

    fn measures(rate: i64, burst_seconds: f64) -> (f64, f64) {
        let rate = rate.max(1) as f64;
        (rate, (rate * burst_seconds).max(1.0))
    }

    pub fn set_rate(&mut self, rate: i64, burst_seconds: f64) {
        (self.rate, self.burst) = Self::measures(rate, burst_seconds);
        self.tokens = self.tokens.min(self.burst);
    }

    pub fn reserve(&mut self, bytes: i64, now: f64) -> f64 {
        self.refill(now);
        self.tokens -= bytes.max(0) as f64;
        self.debt()
    }

    pub fn backlog(&mut self, now: f64) -> f64 {
        self.refill(now);
        self.debt()
    }

    fn debt(&self) -> f64 {
        if self.tokens >= 0.0 { 0.0 } else { -self.tokens / self.rate }
    }

    fn refill(&mut self, now: f64) {
        if !now.is_finite() {
            return;
        }
        if self.is_started && now > self.updated {
            self.tokens = (self.tokens + (now - self.updated) * self.rate).min(self.burst);
        }
        self.updated = if self.is_started { self.updated.max(now) } else { now };
        self.is_started = true;
    }

    fn is_full(&self, now: f64) -> bool {
        let mut later = *self;
        later.refill(now);
        later.tokens >= later.burst
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Allowance {
    pub capacity: i64,
    pub queued: i64,
}

impl Allowance {
    pub fn new(rate: i64) -> Self {
        Self { capacity: (rate as f64 * BURST).clamp(LEAST_QUEUE, LARGEST_QUEUE) as i64, queued: 0 }
    }

    pub fn admit(&mut self, bytes: i64) -> bool {
        let filled = self.queued.saturating_add(bytes.max(0));
        let fits = self.queued == 0 || filled <= self.capacity;
        if fits {
            self.queued = filled;
        }
        fits
    }

    pub fn release(&mut self, bytes: i64) {
        self.queued = self.queued.saturating_sub(bytes.max(0)).max(0);
    }
}

#[derive(Clone, Copy)]
struct Pair {
    all: Bucket,
    datagrams: Bucket,
    rate: i64,
}

impl Pair {
    fn new(rate: i64) -> Self {
        Self { all: Bucket::new(rate, BURST), datagrams: Bucket::new(Self::half(rate), BURST), rate }
    }

    fn half(rate: i64) -> i64 {
        rate.checked_div(2).unwrap_or(1).max(1)
    }
}

type Key = (Box<[u8]>, bool);

#[derive(Default)]
pub struct Limiter {
    pairs: Mutex<HashMap<Key, Pair>>,
}

impl Limiter {
    pub fn delay(&self, app: &[u8], is_up: bool, bytes: i64, rate: Option<i64>, now: f64) -> f64 {
        self.with(app, is_up, rate, now, |pair| pair.all.reserve(bytes, now)).unwrap_or(0.0)
    }

    pub fn datagram_delay(&self, app: &[u8], is_up: bool, bytes: i64, rate: Option<i64>, now: f64) -> Option<f64> {
        let wait = self.with(app, is_up, rate, now, |pair| {
            let (common, own) = (pair.all.backlog(now), pair.datagrams.backlog(now));
            if common.min(own) > LONGEST_DATAGRAM_WAIT {
                return None;
            }
            let wait = pair.all.reserve(bytes, now);
            Some(if common <= own { wait } else { wait.min(pair.datagrams.reserve(bytes, now)) })
        });
        wait.unwrap_or(Some(0.0))
    }

    fn with<T>(&self, app: &[u8], is_up: bool, rate: Option<i64>, now: f64, body: impl FnOnce(&mut Pair) -> T) -> Option<T> {
        let mut pairs = self.pairs.lock().unwrap_or_else(PoisonError::into_inner);
        let key = (app.into(), is_up);
        let Some(rate) = rate else {
            pairs.remove(&key);
            return None;
        };
        if pairs.len() >= MOST_BUCKETS && !pairs.contains_key(&key) {
            pairs.retain(|_, pair| !pair.all.is_full(now) || !pair.datagrams.is_full(now));
        }
        let pair = pairs.entry(key).or_insert_with(|| Pair::new(rate));
        if pair.rate != rate {
            pair.all.set_rate(rate, BURST);
            pair.datagrams.set_rate(Pair::half(rate), BURST);
            pair.rate = rate;
        }
        Some(body(pair))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sent(rate: i64, bytes: i64, seconds: f64) -> f64 {
        let (mut bucket, mut now, mut total) = (Bucket::new(rate, BURST), 0.0, 0.0);
        loop {
            now += bucket.reserve(bytes, now);
            if now > seconds {
                return total;
            }
            total += bytes as f64;
        }
    }

    #[test]
    fn the_rate_holds_for_any_size() {
        for rate in [1_i64, 100, 1_000_000, 1 << 36] {
            for bytes in [1.max(rate / 100), rate, rate.saturating_mul(10)] {
                let (rate_f, bytes_f) = (rate as f64, bytes as f64);
                let total = sent(rate, bytes, 60.0);
                assert!(total <= rate_f * 60.0 + (rate_f * BURST).max(1.0) + bytes_f, "{rate} {bytes}: {total}");
                assert!(total >= rate_f * 60.0 - bytes_f, "{rate} {bytes}: {total}");
            }
        }
    }

    #[test]
    fn a_clock_that_steps_gives_no_more_than_one_burst() {
        let mut bucket = Bucket::new(1_000, BURST);
        assert_eq!(bucket.reserve(1_250, 100.0), 1.0);
        assert_eq!(bucket.backlog(50.0), 1.0);
        assert_eq!(bucket.backlog(f64::NAN), 1.0);
        assert_eq!(bucket.backlog(f64::INFINITY), 1.0);
        assert_eq!(bucket.backlog(100.5), 0.5);
        assert_eq!(bucket.backlog(40_000.0), 0.0);
        assert_eq!(bucket.reserve(250, 40_000.0), 0.0);
        assert_eq!(bucket.reserve(1_000, 40_000.0), 1.0);
    }

    #[test]
    fn numbers_at_the_edge_stay_numbers() {
        for rate in [i64::MIN, -1, 0, 1, i64::MAX] {
            let mut bucket = Bucket::new(rate, BURST);
            for bytes in [i64::MIN, 0, 1, i64::MAX] {
                let wait = bucket.reserve(bytes, 1.0);
                assert!(wait.is_finite() && wait >= 0.0, "{rate} {bytes}");
            }
            let mut allowance = Allowance::new(rate);
            assert!(allowance.admit(i64::MAX) && !allowance.admit(i64::MAX));
            allowance.release(i64::MAX);
            assert_eq!(allowance.queued, 0);
        }
    }

    #[test]
    fn a_quarter_of_a_second_waits_and_the_rest_is_dropped() {
        let taken = |rate: i64, bytes: i64| {
            let mut queue = Allowance::new(rate);
            (0..2_000).filter(|_| queue.admit(bytes)).count()
        };
        assert_eq!(taken(400_000, 1_000), 100);
        assert_eq!((taken(1_000, 1_350), taken(i64::MAX, 1_350), taken(1, 65_507)), (12, 776, 1));
        let mut queue = Allowance::new(400_000);
        while queue.admit(1_000) {}
        queue.release(1_000);
        assert!(queue.admit(1_000) && !queue.admit(1_000));
    }

    #[test]
    fn many_threads_share_one_limit() {
        let limiter = Limiter::default();
        let longest = std::thread::scope(|scope| {
            let all: Vec<_> = (0..8).map(|_| scope.spawn(|| (0..1_000).map(|_| limiter.delay(b"a", true, 1_000, Some(1_000_000), 5.0)).fold(0.0, f64::max))).collect();
            all.into_iter().map(|one| one.join().unwrap()).fold(0.0, f64::max)
        });
        assert!((longest - 7.75).abs() < 1e-6, "{longest}");
        assert_eq!(limiter.delay(b"a", false, 1_000, Some(1_000_000), 5.0), 0.0);
        assert_eq!(limiter.delay(b"b", true, 1_000, Some(1_000_000), 5.0), 0.0);
    }

    #[test]
    fn datagrams_wait_little_and_get_half() {
        let limiter = Limiter::default();
        assert!(limiter.delay(b"a", true, 10_000_000, Some(1_000_000), 0.0) > 9.0);
        let mut taken = 0;
        while limiter.datagram_delay(b"a", true, 1_250, Some(1_000_000), 0.0).is_some_and(|wait| wait < 0.51) {
            taken += 1_250;
        }
        assert!((370_000..=380_000).contains(&taken), "{taken}");
        assert_eq!(limiter.datagram_delay(b"a", true, 1_250, None, 0.0), Some(0.0));
        let limiter = Limiter::default();
        assert_eq!(limiter.datagram_delay(b"b", true, 250, Some(1_000), 0.0), Some(0.0));
        limiter.delay(b"b", true, 10_000, Some(1_000), 0.0);
        assert_eq!(limiter.datagram_delay(b"b", true, 125, Some(1_000), 0.0), Some(0.0));
    }

    #[test]
    fn a_new_rate_keeps_the_debt_and_cuts_the_rest() {
        let mut bucket = Bucket::new(1_000, BURST);
        bucket.set_rate(100, BURST);
        assert_eq!(bucket.reserve(125, 0.0), 1.0);
        let limiter = Limiter::default();
        assert_eq!(limiter.delay(b"a", true, 1_250, Some(1_000), 0.0), 1.0);
        assert_eq!(limiter.delay(b"a", true, 0, Some(100), 0.0), 10.0);
    }

    #[test]
    fn buckets_nobody_owes_to_make_room_and_a_debt_stays() {
        let limiter = Limiter::default();
        limiter.delay(b"debtor", true, 1_000_000, Some(1_000), 0.0);
        for n in 0..10_000_u32 {
            limiter.delay(&n.to_le_bytes(), true, 1, Some(1_000), f64::from(n));
        }
        assert!(limiter.pairs.lock().unwrap().len() <= MOST_BUCKETS + 1);
        let owes = Limiter::default();
        owes.delay(b"debtor", true, 1_000_000, Some(1_000), 0.0);
        for n in 0..10_000_u32 {
            owes.delay(&n.to_le_bytes(), true, 1, Some(1_000), f64::from(n) / 100.0);
        }
        assert!(owes.delay(b"debtor", true, 0, Some(1_000), 100.0) > 800.0);
    }
}
