
use crate::address::Ip;
use crate::wire::Writer;
use std::collections::BTreeSet;

pub const MAXIMUM_BYTES: usize = 1_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Part {
    Address,
    Name,
    Comment,
    Invalid,
}

struct Token<'a> {
    text: &'a str,
    place: usize,
    part: Part,
}

fn units(text: &str) -> usize {
    text.chars().map(char::len_utf16).sum()
}

fn lines(text: &str) -> impl Iterator<Item = (usize, &str)> {
    let mut rest = Some(text);
    let mut place = 0_usize;
    std::iter::from_fn(move || {
        let now = rest?;
        let start = place;
        let is_end = |c: char| matches!(c, '\n'..='\r' | '\u{85}' | '\u{2028}' | '\u{2029}');
        let Some((line, after)) = now.find(is_end).and_then(|at| now.split_at_checked(at)) else {
            rest = None;
            return Some((start, now));
        };
        let left = after.strip_prefix("\r\n").or_else(|| after.strip_prefix(is_end)).unwrap_or_default();
        place = place.saturating_add(units(line)).saturating_add(if after.starts_with("\r\n") { 2 } else { 1 });
        rest = Some(left);
        Some((start, line))
    })
}

fn address(text: &str) -> Option<Ip> {
    Ip::read(text.split('%').find(|part| !part.is_empty()).unwrap_or(text))
}

fn is_name(text: &str) -> bool {
    let is_label = |label: &str| !label.is_empty() && label.len() <= 63 && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    text.len() <= 253 && text.split('.').all(is_label)
}

fn tokens(start: usize, line: &str) -> Vec<Token<'_>> {
    let (code, comment) = line.find('#').and_then(|at| line.split_at_checked(at)).map_or((line, None), |(code, comment)| (code, Some(comment)));
    let mut found = Vec::new();
    let mut place = start;
    for text in code.split([' ', '\t']) {
        if !text.is_empty() {
            let is_right = if found.is_empty() { address(text).map(|_| Part::Address) } else { is_name(text).then_some(Part::Name) };
            found.push(Token { text, place, part: is_right.unwrap_or(Part::Invalid) });
        }
        place = place.saturating_add(units(text)).saturating_add(1);
    }
    if let Some(text) = comment {
        found.push(Token { text, place: start.saturating_add(units(code)), part: Part::Comment });
    }
    found
}

pub fn write_parts(text: &str) -> Vec<u8> {
    let mut w = Writer::default();
    let found: Vec<Token> = lines(text).flat_map(|(start, line)| tokens(start, line)).collect();
    w.list(&found, |w, token| {
        w.count(token.place);
        w.count(units(token.text));
        w.u8(match token.part {
            Part::Address => 0,
            Part::Name => 1,
            Part::Comment => 2,
            Part::Invalid => 3,
        });
    });
    w.bytes
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Problem {
    TooLarge = 0,
    HoldsNull = 1,
    NoAddress = 2,
    NoName = 3,
    BadName = 4,
}

#[derive(Debug, Default, PartialEq)]
pub struct Report<'a> {
    pub lines: Vec<(usize, &'a str, Vec<&'a str>)>,
    pub problems: Vec<(usize, Problem, &'a str)>,
    pub mixed: Vec<String>,
}

impl<'a> Report<'a> {
    pub fn read(text: &'a str) -> Self {
        let mut report = Report::default();
        if text.len() > MAXIMUM_BYTES {
            report.problems.push((0, Problem::TooLarge, ""));
        }
        if text.contains('\0') {
            report.problems.push((0, Problem::HoldsNull, ""));
        }
        if !report.problems.is_empty() {
            return report;
        }
        let (mut public, mut has_local) = (BTreeSet::new(), false);
        for ((start, line), number) in lines(text).zip(1_usize..) {
            let found = tokens(start, line);
            let mut words = found.iter().filter(|token| token.part != Part::Comment);
            let Some(first) = words.next() else { continue };
            let Some(ip) = address(first.text) else {
                report.problems.push((number, Problem::NoAddress, first.text));
                continue;
            };
            if ip.is_local_network() {
                has_local = true;
            } else {
                public.insert(ip.write());
            }
            let names: Vec<&Token> = words.collect();
            if names.is_empty() {
                report.problems.push((number, Problem::NoName, first.text));
            }
            report.problems.extend(names.iter().filter(|name| name.part == Part::Invalid).map(|name| (number, Problem::BadName, name.text)));
            report.lines.push((number, first.text, names.iter().map(|name| name.text).collect()));
        }
        if has_local {
            report.mixed = public.into_iter().collect();
        }
        report
    }

    pub fn write(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.list(&self.lines, |w, (number, address, names)| {
            w.count(*number);
            w.text(address);
            w.texts(names);
        });
        w.list(&self.problems, |w, (number, problem, text)| {
            w.count(*number);
            w.u8(*problem as u8);
            w.text(text);
        });
        w.texts(&self.mixed);
        w.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_has_an_address_and_names() {
        let report = Report::read("# x\n127.0.0.1 localhost a_b  # c\r\n\r\nfe80::1%lo0\tlocal\n");
        assert_eq!(report.lines, [(2, "127.0.0.1", vec!["localhost", "a_b"]), (4, "fe80::1%lo0", vec!["local"])]);
        assert!(report.problems.is_empty() && report.mixed.is_empty());
    }

    #[test]
    fn what_is_wrong_is_named_with_its_line() {
        let report = Report::read("nowhere a\n1.1.1.1\n10.0.0.1 ok bad! a..b");
        assert_eq!(report.problems, [(1, Problem::NoAddress, "nowhere"), (2, Problem::NoName, "1.1.1.1"), (3, Problem::BadName, "bad!"), (3, Problem::BadName, "a..b")]);
        assert_eq!((report.lines.len(), report.mixed), (2, vec!["1.1.1.1".to_owned()]));
        let name = |length: usize| Report::read(&format!("10.0.0.1 {}", "a".repeat(length))).problems.len();
        assert_eq!((name(63), name(64)), (0, 1));
        assert_eq!(Report::read("a\0").problems, [(0, Problem::HoldsNull, "")]);
        let long = "#".repeat(MAXIMUM_BYTES + 1);
        assert_eq!(Report::read(&long).problems, [(0, Problem::TooLarge, "")]);
        assert!(Report::read(&long[1..]).problems.is_empty());
    }

    #[test]
    fn parts_are_counted_as_a_text_view_does() {
        let parts = |text| lines(text).flat_map(|(start, line)| tokens(start, line)).map(|t| (t.place, units(t.text), t.part)).collect::<Vec<_>>();
        assert_eq!(parts("# \u{1f600}\r\n1.1.1.1 \u{e9} b#c"), [(0, 4, Part::Comment), (6, 7, Part::Address), (14, 1, Part::Invalid), (16, 1, Part::Name), (17, 2, Part::Comment)]);
        assert_eq!(parts("\n\n x"), [(3, 1, Part::Invalid)]);
        assert!(parts("").is_empty());
    }
}
