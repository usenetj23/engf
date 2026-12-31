
use crate::dns::{age, is_answer, summary};
use std::collections::HashMap;

pub const LONGEST_REPLY: usize = 4096;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Limits {
    pub entries: usize,
    pub bytes: usize,
    pub lifetime: f64,
    pub negative_lifetime: f64,
}

struct Entry {
    reply: Vec<u8>,
    places: Vec<usize>,
    stored: f64,
    expires: f64,
    server: u32,
    used: u64,
}

pub struct Cache {
    limits: Limits,
    entries: HashMap<Box<[u8]>, Entry>,
    bytes: usize,
    tick: u64,
    generation: u64,
}

impl Cache {
    pub fn new(limits: Limits) -> Self {
        Self { limits, entries: HashMap::new(), bytes: 0, tick: 0, generation: 0 }
    }

    pub fn count(&self) -> usize {
        self.entries.len()
    }

    pub fn byte_count(&self) -> usize {
        self.bytes
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.bytes = 0;
        self.generation = self.generation.wrapping_add(1);
    }

    fn next_tick(&mut self) -> u64 {
        self.tick = self.tick.wrapping_add(1);
        self.tick
    }

    fn remove(&mut self, key: &[u8]) {
        if let Some(old) = self.entries.remove(key) {
            self.bytes = self.bytes.saturating_sub(old.reply.len());
        }
    }

    pub fn find(&mut self, key: &[u8], id: [u8; 2], now: f64) -> Option<(Vec<u8>, u32)> {
        let used = self.next_tick();
        let entry = self.entries.get_mut(key)?;
        if entry.expires <= now {
            self.remove(key);
            return None;
        }
        entry.used = used;
        let mut reply = entry.reply.clone();
        reply.iter_mut().zip(id).for_each(|(byte, id)| *byte = id);
        age(&mut reply, &entry.places, seconds(now - entry.stored), seconds((entry.expires - now).ceil()).max(1));
        Some((reply, entry.server))
    }

    pub fn keep(&mut self, key: &[u8], question: &[u8], reply: &[u8], server: u32, generation: u64, now: f64) -> bool {
        if generation != self.generation || reply.len() > LONGEST_REPLY || !is_answer(reply, question) {
            return false;
        }
        let Some((found, places)) = summary(reply) else { return false };
        let (has_lifetime, lifetime, most) = match found.code {
            0 if found.answers > 0 => (found.has_ttl, found.ttl, self.limits.lifetime),
            0 | 3 => (found.has_negative_ttl, found.negative_ttl, self.limits.negative_lifetime),
            _ => return false,
        };
        if !has_lifetime || lifetime == 0 {
            return false;
        }
        let expires = now + f64::from(lifetime).min(most);
        self.remove(key);
        self.bytes = self.bytes.saturating_add(reply.len());
        let used = self.next_tick();
        self.entries.insert(key.into(), Entry { reply: reply.to_vec(), places, stored: now, expires, server, used });
        self.trim();
        true
    }

    fn trim(&mut self) {
        if self.entries.len() <= self.limits.entries && self.bytes <= self.limits.bytes {
            return;
        }
        let goal = |most: usize| most.saturating_mul(9) / 10;
        let (entries, bytes) = (goal(self.limits.entries), goal(self.limits.bytes));
        let mut keys: Vec<(u64, Box<[u8]>)> = self.entries.iter().map(|(key, entry)| (entry.used, key.clone())).collect();
        keys.sort_unstable();
        for (_, key) in keys {
            if self.entries.len() <= entries && self.bytes <= bytes {
                break;
            }
            self.remove(&key);
        }
    }
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn seconds(value: f64) -> u32 {
    value as u32
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Start {
    since: f64,
    server: u32,
    failures: u32,
}

const MOST_FAILURES: u32 = 5;

impl Start {
    fn wait(self, base: f64) -> f64 {
        base * f64::from(1_u32 << self.failures.min(MOST_FAILURES).saturating_sub(1))
    }

    pub fn server(self, base: f64, now: f64) -> u32 {
        if self.server != 0 && now - self.since < self.wait(base) { self.server } else { 0 }
    }

    pub fn answered(&mut self, server: u32, tried_first: bool, now: f64) {
        if server == 0 {
            (self.server, self.failures) = (0, 0);
        } else if self.server != server || tried_first {
            let failures = if tried_first { self.failures.saturating_add(1).min(MOST_FAILURES) } else { self.failures };
            *self = Start { since: now, server, failures };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: Limits = Limits { entries: 10, bytes: 1000, lifetime: 3600.0, negative_lifetime: 900.0 };

    fn question(name: u8) -> Vec<u8> {
        vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, name, 0, 0, 1, 0, 1]
    }

    fn reply(name: u8, code: u8, lifetime: u32) -> Vec<u8> {
        let mut r = question(name);
        (r[2], r[3], r[7]) = (0x81, 0x80 | code, 1);
        r.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1]);
        r.extend_from_slice(&lifetime.to_be_bytes());
        r.extend_from_slice(&[0, 4, 1, 2, 3, 4]);
        r
    }

    fn keep(cache: &mut Cache, name: u8, reply: &[u8], now: f64) -> bool {
        let generation = cache.generation();
        cache.keep(&[name], &question(name), reply, u32::from(name), generation, now)
    }

    fn lifetime(reply: &[u8]) -> u32 {
        u32::from_be_bytes(reply[25..29].try_into().unwrap())
    }

    #[test]
    fn a_kept_reply_ages_and_ends() {
        let mut cache = Cache::new(LIMITS);
        assert!(keep(&mut cache, b'a', &reply(b'a', 0, 300), 1000.0));
        let (found, server) = cache.find(b"a", [7, 9], 1100.0).unwrap();
        assert_eq!((&found[..2], lifetime(&found), server), (&[7, 9][..], 200, u32::from(b'a')));
        assert!(cache.find(b"b", [0, 0], 1100.0).is_none());
        assert!(cache.find(b"a", [0, 0], 1300.0).is_none());
        assert_eq!((cache.count(), cache.byte_count()), (0, 0));
    }

    #[test]
    fn a_lifetime_is_bounded() {
        let mut cache = Cache::new(LIMITS);
        keep(&mut cache, b'a', &reply(b'a', 0, 86_400), 0.0);
        assert_eq!(lifetime(&cache.find(b"a", [0, 0], 3599.5).unwrap().0), 1);
        assert!(cache.find(b"a", [0, 0], 3600.0).is_none());
    }

    fn negative(name: u8, code: u8, lifetime: u32) -> Vec<u8> {
        let mut r = question(name);
        (r[2], r[3], r[9]) = (0x81, 0x80 | code, 1);
        r.extend_from_slice(&[0xc0, 12, 0, 6, 0, 1]);
        r.extend_from_slice(&lifetime.to_be_bytes());
        r.extend_from_slice(&[0, 22, 0, 0]);
        r.extend_from_slice(&[0; 16]);
        r.extend_from_slice(&lifetime.to_be_bytes());
        r
    }

    #[test]
    fn a_negative_answer_has_a_bound_of_its_own_and_a_failure_is_not_kept() {
        for code in [0, 3] {
            let mut cache = Cache::new(LIMITS);
            assert!(keep(&mut cache, b'a', &negative(b'a', code, 86_400), 0.0));
            assert_eq!(lifetime(&cache.find(b"a", [0, 0], 899.5).unwrap().0), 1);
            assert!(cache.find(b"a", [0, 0], 900.0).is_none());
        }
        for code in [1, 2, 4, 5] {
            assert!(!keep(&mut Cache::new(LIMITS), b'a', &negative(b'a', code, 300), 0.0), "{code}");
        }
    }

    #[test]
    fn what_is_not_worth_it_is_not_kept() {
        let mut cache = Cache::new(LIMITS);
        assert!(!keep(&mut cache, b'a', &reply(b'a', 0, 0), 0.0));
        assert!(!keep(&mut cache, b'a', &reply(b'a', 2, 300), 0.0));
        assert!(!keep(&mut cache, b'a', &reply(b'a', 3, 300), 0.0));
        assert!(!keep(&mut cache, b'a', &reply(b'b', 0, 300), 0.0));
        let mut cut = reply(b'a', 0, 300);
        cut[2] |= 2;
        assert!(!keep(&mut cache, b'a', &cut, 0.0));
        let mut long = reply(b'a', 0, 300);
        long.resize(LONGEST_REPLY + 1, 0);
        assert!(!keep(&mut cache, b'a', &long, 0.0));
        let earlier = cache.generation();
        cache.clear();
        assert!(!cache.keep(b"a", &question(b'a'), &reply(b'a', 0, 300), 0, earlier, 0.0));
        assert_eq!(cache.count(), 0);
    }

    #[test]
    fn the_least_recently_used_go_first() {
        let mut cache = Cache::new(LIMITS);
        for name in 0..10 {
            keep(&mut cache, name, &reply(name, 0, 300), 0.0);
        }
        cache.find(&[0], [0, 0], 1.0);
        keep(&mut cache, 10, &reply(10, 0, 300), 1.0);
        assert_eq!((cache.count(), cache.byte_count()), (9, 9 * reply(0, 0, 1).len()));
        assert!(cache.find(&[0], [0, 0], 2.0).is_some() && cache.find(&[1], [0, 0], 2.0).is_none() && cache.find(&[2], [0, 0], 2.0).is_none());
        let mut tight = Cache::new(Limits { bytes: 100, ..LIMITS });
        for name in 0..9 {
            keep(&mut tight, name, &reply(name, 0, 300), 0.0);
            assert!(tight.byte_count() <= 100 && tight.count() > 0);
        }
        keep(&mut tight, 8, &reply(8, 0, 300), 0.0);
        assert_eq!(tight.byte_count(), tight.count() * reply(8, 0, 300).len());
    }

    #[test]
    fn a_dead_first_server_is_tried_less_often_each_time() {
        let wait = |failures| Start { since: 0.0, server: 1, failures }.wait(60.0);
        assert_eq!([0, 1, 2, 3, 5, 50].map(wait), [60.0, 60.0, 120.0, 240.0, 960.0, 960.0]);
        let mut start = Start::default();
        assert_eq!(start.server(60.0, 0.0), 0);
        start.answered(1, true, 10.0);
        assert_eq!((start.server(60.0, 69.0), start.server(60.0, 70.0)), (1, 0));
        start.answered(1, false, 60.0);
        assert_eq!(start, Start { since: 10.0, server: 1, failures: 1 });
        start.answered(2, false, 65.0);
        assert_eq!(start, Start { since: 65.0, server: 2, failures: 1 });
        start.answered(2, true, 130.0);
        assert_eq!((start.server(60.0, 249.0), start.server(60.0, 250.0)), (2, 0));
        start.answered(0, true, 260.0);
        assert_eq!((start.server(60.0, 261.0), start.failures), (0, 0));
        assert_eq!(Start { since: 0.0, server: 1, failures: 0 }.server(0.0, 0.0), 0);
    }
}
