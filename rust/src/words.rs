
use std::collections::HashMap;

#[derive(Default)]
pub struct Words {
    words: Vec<Box<[u8]>>,
    beginning: HashMap<u8, Vec<u32>>,
    begins: [u64; 4],
}

impl Words {
    pub fn add(&mut self, word: &[u8]) {
        let word = word.to_ascii_lowercase().into_boxed_slice();
        let number = u32::try_from(self.words.len()).unwrap_or(u32::MAX);
        if let Some(first) = word.first() {
            self.beginning.entry(*first).or_default().push(number);
            if let Some(bits) = self.begins.get_mut(usize::from(*first >> 6)) {
                *bits |= 1 << (*first & 63);
            }
        }
        self.words.push(word);
    }

    pub fn is_in(&self, text: &[u8]) -> bool {
        text.iter().enumerate().any(|(at, byte)| {
            let byte = byte.to_ascii_lowercase();
            self.begins.get(usize::from(byte >> 6)).is_some_and(|bits| bits >> (byte & 63) & 1 == 1)
                && self.beginning.get(&byte).is_some_and(|numbers| numbers.iter().any(|number| {
                    let word = self.words.get(*number as usize);
                    word.is_some_and(|word| text.get(at..at.saturating_add(word.len())).is_some_and(|part| part.eq_ignore_ascii_case(word)))
                }))
        })
    }
}

#[derive(Default)]
pub struct Domains {
    numbers: HashMap<Box<[u8]>, u32>,
}

impl Domains {
    pub fn add(&mut self, domain: &[u8], number: u32) {
        let known = self.numbers.entry(domain.to_ascii_lowercase().into_boxed_slice()).or_insert(number);
        *known = number.min(*known);
    }

    pub fn find(&self, host: &[u8]) -> Option<u32> {
        let lower;
        let host = if host.iter().any(u8::is_ascii_uppercase) {
            lower = host.to_ascii_lowercase();
            &lower
        } else {
            host
        };
        let parents = host.iter().enumerate().filter(|(_, byte)| **byte == b'.').filter_map(|(at, _)| host.get(at.saturating_add(1)..));
        std::iter::once(host).chain(parents).filter_map(|domain| self.numbers.get(domain).copied()).min()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_are_found_anywhere_in_either_case() {
        let mut words = Words::default();
        for word in ["segment.", "Meta", "", "ta-x"] {
            words.add(word.as_bytes());
        }
        for (text, found) in [("cdn.segment.io", true), ("segment", false), ("METADATA", true), ("a.beta-x", true), ("met", false), ("", false), ("żmeta", true)] {
            assert_eq!(words.is_in(text.as_bytes()), found, "{text}");
        }
        assert!(!Words::default().is_in(b"anything"));
    }

    #[test]
    fn a_domain_covers_itself_and_what_is_under_it() {
        let mut domains = Domains::default();
        for (number, domain) in (0..).zip(["b.example", "example", "x.ai", "b.example"]) {
            domains.add(domain.as_bytes(), number);
        }
        for (host, found) in [("b.example", Some(0)), ("a.B.Example", Some(0)), ("c.example", Some(1)), ("ab.example", Some(1)), ("max.ai", None),
                              ("api.x.ai", Some(2)), ("x.ai.", None), ("", None), ("..", None)] {
            assert_eq!(domains.find(host.as_bytes()), found, "{host}");
        }
    }
}
