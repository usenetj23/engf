
use crate::names::Names;
use crate::oui_makers::MAKERS;
use std::collections::HashMap;

pub const LONGEST_TEXT: usize = 41;
const WIDTHS: [usize; 3] = [9, 7, 6];

#[derive(Default)]
pub struct Registry {
    blocks: Vec<u64>,
    owners: Vec<u32>,
    makers: Names,
}

fn block(digits: usize, value: u64) -> u64 {
    (digits as u64) << 36 | value
}

fn number(mut digits: impl Iterator<Item = char>) -> Option<u64> {
    digits.try_fold(0, |value: u64, digit| {
        if digit.is_ascii_lowercase() { None } else { digit.to_digit(16).map(|d| value << 4 | u64::from(d)) }
    })
}

impl Registry {
    pub fn new(text: &str) -> Self {
        let mut positions: HashMap<&str, u32> = HashMap::new();
        let mut makers: Vec<&str> = Vec::new();
        let mut lines: Vec<(u64, u32)> = Vec::new();
        for line in text.lines() {
            let Some((prefix, maker)) = line.trim_start_matches('\t').split_once('\t').filter(|(_, maker)| !maker.is_empty()) else { continue };
            let Some(value) = number(prefix.chars()).filter(|_| WIDTHS.contains(&prefix.len())) else { continue };
            let Ok(next) = u32::try_from(makers.len()) else { break };
            let position = *positions.entry(maker).or_insert_with(|| {
                makers.push(maker);
                next
            });
            lines.push((block(prefix.len(), value), position));
        }
        lines.sort_by_key(|(block, _)| *block);
        lines.dedup_by(|later, kept| {
            let same = later.0 == kept.0;
            if same {
                kept.1 = later.1;
            }
            same
        });
        let mut names = Names::default();
        names.reserve(makers.len(), makers.iter().map(|maker| maker.len()).sum());
        for maker in makers {
            names.add(maker.as_bytes(), 0);
        }
        Self { blocks: lines.iter().map(|l| l.0).collect(), owners: lines.iter().map(|l| l.1).collect(), makers: names }
    }

    fn maker(&self, mac: &Mac) -> Option<&[u8]> {
        WIDTHS.iter().find_map(|width| {
            let at = self.blocks.binary_search(&block(*width, mac.prefix(*width)?)).ok()?;
            self.makers.get(*self.owners.get(at)? as usize).map(|(maker, _)| maker)
        })
    }
}

pub struct Mac([char; 12]);

impl Mac {
    pub fn read(text: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(text).ok()?.trim_matches(is_space);
        let text = text.strip_prefix("0x").unwrap_or(text);
        let mut digits = ['0'; 12];
        if !text.contains(SEPARATORS) {
            fill(&mut digits, text)?;
            return Some(Self(digits));
        }
        let mut octets = text.split(SEPARATORS);
        for pair in digits.as_chunks_mut::<2>().0 {
            let octet = octets.next()?;
            let pair = if octet.chars().nth(1).is_none() { pair.get_mut(1..)? } else { pair };
            fill(pair, octet)?;
        }
        octets.next().is_none().then_some(Self(digits))
    }

    fn prefix(&self, width: usize) -> Option<u64> {
        number(self.0.iter().copied().take(width))
    }

    pub fn write(&self, out: &mut [u8]) -> Option<usize> {
        let mut at = 0usize;
        for (index, digit) in self.0.iter().enumerate() {
            if index > 0 && index & 1 == 0 {
                *out.get_mut(at)? = b':';
                at = at.saturating_add(1);
            }
            let room = out.get_mut(at..)?.get_mut(..digit.len_utf8())?;
            at = at.saturating_add(digit.encode_utf8(room).len());
        }
        Some(at)
    }

    pub fn is_local(&self) -> bool {
        self.prefix(2).is_some_and(|first| first & 2 != 0)
    }

    pub fn maker<'a>(&self, registry: Option<&'a Registry>) -> Option<&'a [u8]> {
        let built_in = self.prefix(6).and_then(|prefix| MAKERS.iter().find(|(_, known)| known.iter().any(|k| u64::from(*k) == prefix)));
        built_in.map(|(maker, _)| maker.as_bytes()).or_else(|| registry?.maker(self))
    }
}

const SEPARATORS: [char; 2] = [':', '-'];

fn fill(places: &mut [char], text: &str) -> Option<()> {
    let mut digits = text.chars();
    for place in places {
        *place = match digits.next()? {
            c if c.is_ascii_hexdigit() => c.to_ascii_uppercase(),
            c @ ('０'..='９' | 'Ａ'..='Ｆ') => c,
            c @ 'ａ'..='ｆ' => c.to_uppercase().next()?,
            _ => return None,
        };
    }
    digits.next().is_none().then_some(())
}

fn is_space(c: char) -> bool {
    matches!(c, '\t' | ' ' | '\u{a0}' | '\u{1680}' | '\u{2000}'..='\u{200b}' | '\u{202f}' | '\u{205f}' | '\u{3000}')
}

pub fn built_in_count() -> usize {
    MAKERS.iter().map(|(_, known)| known.len()).sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(mac: &str) -> Option<String> {
        let mut out = [0; LONGEST_TEXT];
        let length = Mac::read(mac.as_bytes())?.write(&mut out)?;
        Some(String::from_utf8(out[..length].to_vec()).unwrap())
    }

    #[test]
    fn reads_the_ways_an_address_is_written() {
        for mac in ["a4:c1:38:0:b:0c", " A4-C1-38-00-0B-0C\t", "0xa4c138000b0c", "a4:c1-38:00-0b:0c"] {
            assert_eq!(text(mac).as_deref(), Some("A4:C1:38:00:0B:0C"), "{mac}");
        }
        for mac in ["", ":", "a4:c1:38:0:b", "a4:c1:38:0:b:c:", "a4:c1:38::b:c", "a4:c1:380:0:b:c", "a4c138000b0", "a4c138000b0c0", "fe80::1", "gg:0:0:0:0:0", "a4:c1:38:0:b:c\n"] {
            assert_eq!(text(mac), None, "{mac}");
        }
        assert_eq!(text("ＡＡ:ａ:０0:1:1:1").as_deref(), Some("ＡＡ:0Ａ:０0:01:01:01"));
        assert_eq!(text("ＡＡＡＡＡＡＡＡＡＡＡＡ").map(|t| t.len()), Some(LONGEST_TEXT));
        assert_eq!(Mac::read(b"1:2:3:4:5:6").unwrap().write(&mut [0; 16]), None);
    }

    #[test]
    fn the_narrowest_block_names_the_maker() {
        let registry = Registry::new("FCFCFC\tFormer\nFCFCFC\tWide\nFCFCFC1\tMiddle\n\tFCFCFC123\tNarrow\nfcfcfd\tLower\nFCFCFE\t\nFCFC\tShort\nA4C138\tOther\n");
        let maker = |mac: &str| Mac::read(mac.as_bytes()).and_then(|mac| mac.maker(Some(&registry))).map(String::from_utf8_lossy);
        for (mac, expected) in [("fcfcfc123456", Some("Narrow")), ("fcfcfc190000", Some("Middle")), ("fcfcfc990000", Some("Wide")), ("fcfcfd000000", None), ("fcfcfe000000", None),
                                ("a4c138000000", Some("Apple"))] {
            assert_eq!(maker(mac).as_deref(), expected, "{mac}");
        }
        assert_eq!(registry.blocks.len(), 4);
    }

    #[test]
    fn every_built_in_prefix_stands_once() {
        let all: std::collections::HashSet<u32> = MAKERS.iter().flat_map(|(_, known)| known.iter().copied()).collect();
        assert_eq!(all.len(), built_in_count());
        assert!(all.iter().all(|prefix| *prefix < 1 << 24));
    }
}
