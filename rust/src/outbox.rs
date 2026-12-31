
use std::collections::{BTreeMap, HashMap};

pub type Key = Box<[u8]>;

pub struct Limits {
    pub waiting: usize,
    pub reverts: usize,
    pub programs: usize,
    pub interval: f64,
}

pub enum News {
    Plain,
    Again,
    Closed(Key),
    Traffic(Key, Bytes),
    Sample(Key, u64, Bytes),
    Fault(Key),
    Revert,
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Bytes {
    pub sent: u64,
    pub received: u64,
    pub at: f64,
}

impl Bytes {
    fn add(&mut self, more: Self) {
        self.sent = self.sent.saturating_add(more.sent);
        self.received = self.received.saturating_add(more.received);
        self.at = if more.at >= self.at { more.at } else { self.at };
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Form {
    AsItCame,
    Bytes(Bytes),
    ById(Bytes),
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Item {
    pub number: u64,
    pub form: Form,
}

enum Waiting {
    Plain,
    Closed(Key),
    Traffic(Bytes),
    Sample(Key, u64, Bytes),
}

enum Notice {
    Fault(Key),
    Revert,
}

#[derive(Default)]
struct Sums {
    numbers: HashMap<Key, u64>,
    sums: BTreeMap<u64, (Key, u64, Bytes)>,
}

impl Sums {
    fn add(&mut self, key: Key, description: u64, bytes: Bytes, number: u64) -> u64 {
        if let Some((_, last, sum)) = self.numbers.get(&key).and_then(|number| self.sums.get_mut(number)) {
            *last = description;
            sum.add(bytes);
            return self.numbers.get(&key).copied().unwrap_or(number);
        }
        self.numbers.insert(key.clone(), number);
        self.sums.insert(number, (key, description, bytes));
        number
    }

    fn remove(&mut self, key: &[u8]) -> Option<(u64, Bytes)> {
        let number = self.numbers.remove(key)?;
        self.sums.remove(&number).map(|(_, _, bytes)| (number, bytes))
    }

    fn take(&mut self) -> impl Iterator<Item = (u64, (Key, u64, Bytes))> {
        self.numbers.clear();
        std::mem::take(&mut self.sums).into_iter()
    }
}

fn is_over(old: &[u8], kind: &[u8]) -> bool {
    kind == b"keyLate" && [&b"keyUnavailable"[..], b"unusableSaved"].contains(&old)
}

pub struct Outbox {
    limits: Limits,
    last: u64,
    messages: Vec<(u64, Waiting)>,
    notices: Vec<(u64, Notice)>,
    traffic: Sums,
    samples: Sums,
    released: f64,
    told: HashMap<Key, u64>,
    dropped: Vec<u64>,
}

impl Outbox {
    pub fn new(limits: Limits) -> Self {
        Self { limits, last: 0, messages: Vec::new(), notices: Vec::new(), traffic: Sums::default(), samples: Sums::default(), released: 0.0, told: HashMap::new(), dropped: Vec::new() }
    }

    pub fn add(&mut self, news: News) -> u64 {
        self.last = self.last.wrapping_add(1);
        let mut number = self.last;
        match news {
            News::Again => {
                self.messages.push((number, Waiting::Plain));
                return number;
            }
            News::Plain => self.messages.push((number, Waiting::Plain)),
            News::Closed(key) => self.messages.push((number, Waiting::Closed(key))),
            News::Traffic(key, bytes) => {
                number = self.traffic.add(key, 0, bytes, number);
                self.limit_sums();
            }
            News::Sample(key, description, bytes) => {
                number = self.samples.add(key, description, bytes, number);
                self.limit_sums();
            }
            News::Fault(kind) => {
                self.drop_notices(|notice| matches!(notice, Notice::Fault(old) if *old == kind || is_over(old, &kind)), usize::MAX);
                self.notices.push((number, Notice::Fault(kind)));
            }
            News::Revert => {
                self.notices.push((number, Notice::Revert));
                let is_revert = |notice: &Notice| matches!(notice, Notice::Revert);
                let count = self.notices.iter().filter(|(_, notice)| is_revert(notice)).count();
                self.drop_notices(is_revert, count.saturating_sub(self.limits.reverts));
            }
        }
        self.limit();
        number
    }

    fn drop_notices(&mut self, matches: impl Fn(&Notice) -> bool, mut most: usize) {
        let dropped = &mut self.dropped;
        self.notices.retain(|(number, notice)| {
            let goes = most > 0 && matches(notice);
            if goes {
                most = most.saturating_sub(1);
                dropped.push(*number);
            }
            !goes
        });
    }

    fn limit_sums(&mut self) {
        if self.traffic.sums.len().saturating_add(self.samples.sums.len()) >= self.limits.waiting {
            self.merge(true);
        }
    }

    fn limit(&mut self) {
        let Limits { waiting, .. } = self.limits;
        if self.messages.len() >= waiting {
            let kept = waiting.saturating_mul(3) / 4;
            let surplus = self.messages.len().saturating_sub(kept);
            self.dropped.extend(self.messages.drain(..surplus).map(|(number, _)| number));
        }
    }

    fn merge(&mut self, all: bool) {
        if !self.traffic.sums.is_empty() && self.messages.iter().any(|(_, message)| matches!(message, Waiting::Closed(key) if self.traffic.numbers.contains_key(key))) {
            let mut merged = Vec::with_capacity(self.messages.len().saturating_add(16));
            for (number, message) in std::mem::take(&mut self.messages) {
                if let Waiting::Closed(key) = &message {
                    merged.extend(self.traffic.remove(key).map(|(number, bytes)| (number, Waiting::Traffic(bytes))));
                }
                merged.push((number, message));
            }
            self.messages = merged;
        }
        if all {
            self.messages.extend(self.traffic.take().map(|(number, (_, _, bytes))| (number, Waiting::Traffic(bytes))));
            self.messages.extend(self.samples.take().map(|(number, (key, description, bytes))| (number, Waiting::Sample(key, description, bytes))));
        }
    }

    pub fn release(&mut self, now: f64) {
        self.merge(true);
        self.limit();
        self.released = now;
    }

    pub fn take(&mut self, now: f64) -> Vec<Item> {
        let all = now - self.released >= self.limits.interval;
        if all {
            self.released = now;
        }
        self.merge(all);
        let mut items: Vec<Item> = self.notices.drain(..).map(|(number, _)| Item { number, form: Form::AsItCame }).collect();
        items.reserve(self.messages.len());
        for (number, message) in std::mem::take(&mut self.messages) {
            let form = match message {
                Waiting::Plain | Waiting::Closed(_) => Form::AsItCame,
                Waiting::Traffic(bytes) => Form::Bytes(bytes),
                Waiting::Sample(key, description, bytes) if self.told.get(&key) == Some(&description) => Form::ById(bytes),
                Waiting::Sample(key, description, bytes) => {
                    if self.told.contains_key(&key) || self.told.len() < self.limits.programs {
                        self.told.insert(key, description);
                    }
                    Form::Bytes(bytes)
                }
            };
            items.push(Item { number, form });
        }
        items
    }

    pub fn waits(&self) -> bool {
        !self.traffic.sums.is_empty() || !self.samples.sums.is_empty()
    }

    pub fn new_app(&mut self) {
        self.told.clear();
    }

    pub fn dropped(&mut self) -> Vec<u64> {
        std::mem::take(&mut self.dropped)
    }
}

#[cfg(test)]
mod tests;
