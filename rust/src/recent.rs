
use crate::wire::Text;
use std::collections::HashMap;

pub struct Recent {
    last: HashMap<Text, f64>,
    interval: f64,
    capacity: usize,
}

impl Recent {
    pub fn new(interval: f64, capacity: usize) -> Self {
        Self { last: HashMap::new(), interval, capacity: capacity.max(1) }
    }

    pub fn is_due(&mut self, key: &[u8], now: f64) -> bool {
        let interval = self.interval;
        if self.last.get(key).is_some_and(|last| now - last < interval) {
            return false;
        }
        if self.last.len() >= self.capacity {
            self.last.retain(|_, last| now - *last < interval);
            if self.last.len() >= self.capacity {
                self.last.clear();
            }
        }
        self.last.insert(key.into(), now);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn once_in_the_interval_and_never_past_the_capacity() {
        let mut recent = Recent::new(60.0, 2);
        assert!(recent.is_due(b"a", 0.0) && !recent.is_due(b"a", 59.0) && recent.is_due(b"a", 60.0));
        assert!(recent.is_due(b"b", 60.0) && recent.is_due(b"c", 60.0));
        assert_eq!(recent.last.len(), 1);
    }
}
