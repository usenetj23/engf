
use crate::blocked::is_name;
use std::hash::{BuildHasher, RandomState};

const EMPTY: u32 = u32::MAX;
const FEWEST_SLOTS: usize = 16;

#[derive(Default)]
pub struct Suffixes {
    bytes: Vec<u8>,
    ends: Vec<u32>,
    values: Vec<u16>,
    slots: Vec<u32>,
    hasher: RandomState,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Added {
    New,
    Known,
    Refused,
}

impl Suffixes {
    pub fn len(&self) -> usize {
        self.ends.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ends.is_empty()
    }

    fn name(&self, index: u32) -> &[u8] {
        let index = index as usize;
        let start = index.checked_sub(1).and_then(|before| self.ends.get(before)).map_or(0, |end| *end as usize);
        self.ends.get(index).and_then(|end| self.bytes.get(start..*end as usize)).unwrap_or(&[])
    }

    fn slot(&self, name: &[u8]) -> Option<usize> {
        let mask = self.slots.len().checked_sub(1)?;
        #[allow(clippy::cast_possible_truncation)]
        let mut at = self.hasher.hash_one(name) as usize & mask;
        for _ in 0..self.slots.len() {
            let index = *self.slots.get(at)?;
            if index == EMPTY || self.name(index) == name {
                return Some(at);
            }
            at = at.wrapping_add(1) & mask;
        }
        None
    }

    fn put(&mut self, at: Option<usize>, index: u32) {
        if let Some(slot) = at.and_then(|at| self.slots.get_mut(at)) {
            *slot = index;
        }
    }

    fn grow(&mut self) {
        let slots = self.slots.len();
        if self.len() < slots.saturating_sub(slots / 8) {
            return;
        }
        self.slots = vec![EMPTY; slots.saturating_mul(2).max(FEWEST_SLOTS)];
        for index in (0u32..).take(self.len()) {
            let at = self.slot(self.name(index));
            self.put(at, index);
        }
    }

    pub fn add(&mut self, name: &[u8], value: u16) -> Added {
        if !name.contains(&b'.') || !is_name(name) {
            return Added::Refused;
        }
        self.grow();
        let at = self.slot(name);
        if at.and_then(|at| self.slots.get(at)) != Some(&EMPTY) {
            return Added::Known;
        }
        let (Ok(index), Ok(end)) = (u32::try_from(self.len()), u32::try_from(self.bytes.len().saturating_add(name.len()))) else {
            return Added::Refused;
        };
        self.bytes.extend_from_slice(name);
        self.ends.push(end);
        self.values.push(value);
        self.put(at, index);
        Added::New
    }

    pub fn shrink(&mut self) {
        self.bytes.shrink_to_fit();
        self.ends.shrink_to_fit();
        self.values.shrink_to_fit();
    }

    pub fn find(&self, host: &[u8]) -> Option<(usize, u16)> {
        let parents = host.iter().enumerate().filter(|(_, byte)| **byte == b'.').filter_map(|(at, _)| host.get(at.saturating_add(1)..));
        std::iter::once(host).chain(parents).find_map(|name| {
            let index = *self.slots.get(self.slot(name)?)?;
            self.values.get(index as usize).map(|value| (name.len(), *value))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_longest_name_wins_and_the_first_value_stays() {
        let mut suffixes = Suffixes::default();
        assert_eq!(suffixes.find(b"a.example"), None);
        assert_eq!(suffixes.add(b"b.example", 1), Added::New);
        assert_eq!(suffixes.add(b"a.b.example", 2), Added::New);
        assert_eq!(suffixes.add(b"b.example", 3), Added::Known);
        for (host, found) in [("b.example", Some((9, 1))), ("x.b.example", Some((9, 1))), ("x.a.b.example", Some((11, 2))), ("xb.example", None),
                              ("example", None), ("", None), ("b.example.", None), ("..", None)] {
            assert_eq!(suffixes.find(host.as_bytes()), found, "{host}");
        }
    }

    #[test]
    fn refuses_what_is_no_name() {
        let mut suffixes = Suffixes::default();
        for text in ["", "local", "ADS.example", "a b.example", "-a.example", "a..example", "a.example.", "ż.example"] {
            assert_eq!(suffixes.add(text.as_bytes(), 0), Added::Refused, "{text}");
        }
        assert!(suffixes.is_empty());
    }

    #[test]
    fn many_names_are_all_found() {
        let mut suffixes = Suffixes::default();
        for i in 0..20_000u32 {
            assert_eq!(suffixes.add(format!("h{i}.example").as_bytes(), (i % 500) as u16), Added::New);
        }
        suffixes.shrink();
        assert_eq!(suffixes.len(), 20_000);
        for i in 0..20_000u32 {
            assert_eq!(suffixes.find(format!("x.h{i}.example").as_bytes()).map(|f| f.1), Some((i % 500) as u16));
        }
        assert_eq!(suffixes.find(b"h20000.example"), None);
    }
}
