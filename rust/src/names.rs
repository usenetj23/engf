
use crate::wire::{Reader, Writer};

const END: u8 = 0;

#[derive(Clone, Default, PartialEq)]
pub struct Names {
    bytes: Vec<u8>,
    ends: Vec<u32>,
    kinds: Vec<u8>,
}

impl Names {
    pub fn len(&self) -> usize {
        self.ends.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ends.is_empty()
    }

    pub fn reserve(&mut self, count: usize, bytes: usize) {
        self.ends.reserve(count);
        self.kinds.reserve(count);
        self.bytes.reserve(bytes.saturating_add(count));
    }

    pub fn add(&mut self, text: &[u8], kind: u8) {
        let former = self.bytes.len();
        self.bytes.extend(text.iter().filter(|b| **b != END));
        let Ok(end) = u32::try_from(self.bytes.len()) else {
            self.bytes.truncate(former);
            return;
        };
        self.ends.push(end);
        self.kinds.push(kind);
        self.bytes.push(END);
    }

    fn start(&self, index: usize) -> usize {
        index.checked_sub(1).and_then(|before| self.ends.get(before)).map_or(0, |end| (*end as usize).saturating_add(1))
    }

    pub fn get(&self, index: usize) -> Option<(&[u8], u8)> {
        let text = self.bytes.get(self.start(index)..*self.ends.get(index)? as usize)?;
        Some((text, *self.kinds.get(index)?))
    }

    pub fn write(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.count(self.len());
        for (text, kind) in (0..self.len()).filter_map(|index| self.get(index)) {
            w.u8(kind);
            w.bytes(text);
        }
        w.bytes
    }

    pub fn fill(&mut self, written: &[u8]) {
        let mut r = Reader::new(written);
        for _ in 0..r.u32().unwrap_or(0) {
            let (Some(kind), Some(text)) = (r.u8(), r.bytes()) else { break };
            self.add(text, kind);
        }
        self.shrink();
    }

    pub fn shrink(&mut self) {
        self.bytes.shrink_to_fit();
        self.ends.shrink_to_fit();
        self.kinds.shrink_to_fit();
    }

    pub fn of_kind(&self, kind: u8) -> impl Iterator<Item = u32> + '_ {
        self.kinds.iter().enumerate().filter(move |(_, k)| **k == kind).filter_map(|(i, _)| u32::try_from(i).ok())
    }

    pub fn select(&self, needle: &[u8]) -> Vec<u32> {
        let all = || (0..self.len()).filter_map(|i| u32::try_from(i).ok());
        let Some((first, rest)) = needle.split_first() else { return all().collect() };
        if needle.contains(&END) {
            return Vec::new();
        }
        let mut found = Vec::new();
        let mut from = 0;
        while let Some(at) = self.bytes.get(from..).and_then(|b| b.iter().position(|b| b == first)).and_then(|p| from.checked_add(p)) {
            let next = at.saturating_add(1);
            if self.bytes.get(next..).is_some_and(|b| b.starts_with(rest)) {
                let index = self.ends.partition_point(|end| *end as usize <= at);
                found.extend(u32::try_from(index).ok());
                from = self.ends.get(index).map_or(self.bytes.len(), |end| (*end as usize).saturating_add(1));
            } else {
                from = next;
            }
        }
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(texts: &[&str]) -> Names {
        let mut names = Names::default();
        for (kind, text) in texts.iter().enumerate() {
            names.add(text.as_bytes(), kind as u8);
        }
        names
    }

    #[test]
    fn gives_texts_back_with_their_kind() {
        let names = names(&["ads.example", "", "żółw.example"]);
        assert_eq!(names.len(), 3);
        assert_eq!(names.get(0), Some(("ads.example".as_bytes(), 0)));
        assert_eq!(names.get(1), Some((&[][..], 1)));
        assert_eq!(names.get(2), Some(("żółw.example".as_bytes(), 2)));
        assert_eq!(names.get(3), None);
    }

    #[test]
    fn finds_each_text_once_wherever_the_match_is() {
        let names = names(&["ads.ads.ads", "tracker.com", "bads", "x", "ad", "ads"]);
        assert_eq!(names.select(b"ads"), [0, 2, 5]);
        assert_eq!(names.select(b""), [0, 1, 2, 3, 4, 5]);
        assert_eq!(names.select(b"aads"), [0u32; 0]);
        assert_eq!(names.select(b"m"), [1]);
        assert_eq!(names.select(b"x"), [3]);
    }

    #[test]
    fn a_match_never_spans_two_texts() {
        let names = names(&["ab", "cd"]);
        assert!(names.select(b"bc").is_empty());
        assert!(names.select(b"b\0c").is_empty());
    }

    #[test]
    fn agrees_with_looking_at_each_text() {
        let texts: Vec<String> = (0..3_000u32).map(|i| format!("h{}.{}.example", i.wrapping_mul(7919) % 997, i % 13)).collect();
        let names = names(&texts.iter().map(String::as_str).collect::<Vec<_>>());
        for needle in ["h1", "7.", ".12.", "example", "h99", "zz", "e"] {
            let plain: Vec<u32> = texts.iter().enumerate().filter(|(_, t)| t.contains(needle)).map(|(i, _)| i as u32).collect();
            assert_eq!(names.select(needle.as_bytes()), plain, "{needle}");
        }
    }
}
