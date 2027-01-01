
use crate::json::Value;
use crate::wire::Writer;
use std::collections::HashMap;

const MAXIMUM_DEPTH: usize = 6;

const MAXIMUM_WORK: usize = 4_000_000;

const MAXIMUM_VALUES: usize = 1_000_000;

const KINDS: [&str; 9] = ["@", "lld", "llu", "lu", "ld", "d", "u", "lf", "f"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    module: u8,
    name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Slot {
    place: usize,
    is_number: bool,
}

#[derive(Debug, PartialEq, Eq)]
struct Form {
    key: Key,
    first: String,
    values: Vec<(Slot, String)>,
    weight: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Shown<'a> {
    Text(&'a str),
    Name(&'a str),
    Number(i64),
    Form(&'a Key, Vec<Shown<'a>>),
    Lines(Vec<Shown<'a>>),
    Sentences(Vec<Shown<'a>>),
    Stopped(Box<Shown<'a>>),
}

#[derive(Default)]
pub struct StoredTexts {
    forms: Vec<Form>,
    whole: HashMap<String, Key>,
}

struct Work {
    left: usize,
}

impl Work {
    fn take(&mut self, amount: usize) -> bool {
        self.left = self.left.saturating_sub(amount);
        self.left > 0
    }
}

impl StoredTexts {
    pub fn new(files: &[&[u8]]) -> Self {
        let mut texts = Self::default();
        for (module, file) in (0u8..).zip(files) {
            let Some(Value::Object(members)) = Value::read_up_to(MAXIMUM_VALUES, file) else { continue };
            for (name, forms) in members {
                for text in forms.list().iter().filter_map(Value::text) {
                    texts.add(text, Key { module, name: name.clone() });
                }
            }
        }
        texts.forms.sort_by(|a, b| b.weight.cmp(&a.weight).then_with(|| a.key.name.cmp(&b.key.name)));
        texts
    }

    fn add(&mut self, text: &str, key: Key) {
        let Some(form) = Form::new(text, key) else { return };
        if form.values.is_empty() {
            self.whole.insert(form.first, form.key);
        } else {
            self.forms.push(form);
        }
    }

    pub fn shown<'a>(&'a self, text: &'a str, by_lines: bool) -> Option<Shown<'a>> {
        let mut work = Work { left: MAXIMUM_WORK };
        let shown = self.split(text, by_lines, &mut work);
        shown.filter(|_| work.left > 0)
    }

    fn split<'a>(&'a self, text: &'a str, by_lines: bool, work: &mut Work) -> Option<Shown<'a>> {
        if let Some(found) = self.read(text, 0, work) {
            return Some(found);
        }
        if by_lines && has_lines(text) {
            let lines: Vec<_> = text.split('\n').map(|line| self.split(line, true, work).unwrap_or(Shown::Text(line))).collect();
            if lines.iter().any(|line| !matches!(line, Shown::Text(_))) {
                return Some(Shown::Lines(lines));
            }
        }
        if !text.contains(". ") {
            return None;
        }
        let mut sentences = Vec::new();
        let mut rest = text;
        while let Some((sentence, after)) = rest.split_once(". ") {
            let stopped = rest.get(..sentence.len().saturating_add(1)).and_then(|stopped| self.read(stopped, 0, work));
            sentences.push(match stopped {
                Some(found) => Shown::Stopped(Box::new(found)),
                None => self.read(sentence, 0, work).unwrap_or(Shown::Text(sentence)),
            });
            rest = after;
        }
        sentences.push(self.split(rest, true, work).unwrap_or(Shown::Text(rest)));
        sentences.iter().any(|sentence| !matches!(sentence, Shown::Text(_))).then_some(Shown::Sentences(sentences))
    }

    fn read<'a>(&'a self, text: &'a str, depth: usize, work: &mut Work) -> Option<Shown<'a>> {
        if let Some(key) = self.whole.get(text) {
            return Some(Shown::Form(key, Vec::new()));
        }
        if !work.take(self.forms.len()) {
            return None;
        }
        self.forms.iter().find_map(|form| {
            let values = form.values_in(text, work)?;
            let numbers = form.values.iter().zip(&values).filter(|((slot, _), _)| slot.is_number);
            let numbers = numbers.map(|((slot, _), value)| Some((slot.place, Shown::Number(number(value)?)))).collect::<Option<Vec<_>>>()?;
            let texts = form.values.iter().zip(&values).filter(|((slot, _), _)| !slot.is_number).map(|((slot, _), value)| {
                let inner = if depth < MAXIMUM_DEPTH {
                    self.read(value, depth.saturating_add(1), work).unwrap_or(Shown::Name(value))
                } else {
                    Shown::Text(value)
                };
                (slot.place, inner)
            });
            let mut arguments: Vec<_> = texts.chain(numbers).collect();
            arguments.sort_by_key(|(place, _)| *place);
            Some(Shown::Form(&form.key, arguments.into_iter().map(|(_, value)| value).collect()))
        })
    }
}

fn has_lines(text: &str) -> bool {
    text.split_inclusive('\n').any(|line| line.ends_with('\n') && !line.ends_with("\r\n"))
}

fn number(text: &str) -> Option<i64> {
    text.replace(',', "").parse().ok()
}

fn specifier(text: &str) -> Option<(Option<usize>, bool, usize)> {
    let digits = |text: &str| text.bytes().take_while(u8::is_ascii_digit).count();
    let mut rest = text;
    let mut place = None;
    if let Some((number, after)) = rest.split_at_checked(digits(rest)).filter(|(number, _)| !number.is_empty()) {
        if let Some(after) = after.strip_prefix('$') {
            place = Some(number.parse::<usize>().ok()?.checked_sub(1)?);
            rest = after;
        }
    }
    if let Some(precision) = rest.strip_prefix('.') {
        rest = precision.get(digits(precision)..).filter(|after| after.len() < precision.len())?;
    }
    let kind = KINDS.iter().find(|kind| rest.starts_with(**kind))?;
    let length = text.len().saturating_sub(rest.len()).saturating_add(kind.len());
    Some((place, *kind != "@", length))
}

impl Form {
    fn new(text: &str, key: Key) -> Option<Self> {
        let mut form = Self { key, first: String::new(), values: Vec::new(), weight: 0 };
        let mut rest = text;
        while let Some((before, after)) = rest.split_once('%') {
            form.push(before, true);
            if let Some(after) = after.strip_prefix('%') {
                form.push("%", false);
                rest = after;
            } else if let Some((place, is_number, length)) = specifier(after) {
                let place = place.unwrap_or(form.values.len());
                form.values.push((Slot { place, is_number }, String::new()));
                rest = after.get(length..)?;
            } else {
                form.push("%", true);
                rest = after;
            }
        }
        form.push(rest, true);
        let mut places: Vec<usize> = form.values.iter().map(|(slot, _)| slot.place).collect();
        places.sort_unstable();
        places.iter().copied().eq(0..places.len()).then_some(form)
    }

    fn push(&mut self, text: &str, counts: bool) {
        self.values.last_mut().map_or(&mut self.first, |(_, literal)| literal).push_str(text);
        if counts {
            self.weight = self.weight.saturating_add(text.chars().count());
        }
    }

    fn values_in<'a>(&self, text: &'a str, work: &mut Work) -> Option<Vec<&'a str>> {
        let ends = ends(text);
        let (_, last) = self.values.last()?;
        if !text.starts_with(self.first.as_str()) || !ends.iter().any(|end| text.get(..*end).is_some_and(|t| t.ends_with(last.as_str()))) {
            return None;
        }
        let mut search = Search { text, ends, failed: vec![usize::MAX; self.values.len()], found: Vec::new(), work };
        search.matches(&self.values, self.first.len()).then(|| {
            search.found.reverse();
            search.found
        })
    }
}

fn ends(text: &str) -> [usize; 2] {
    let is_break = |c: char| matches!(c, '\n'..='\r' | '\u{85}' | '\u{2028}' | '\u{2029}');
    let body = text.strip_suffix("\r\n").or_else(|| text.strip_suffix(is_break)).unwrap_or(text);
    [body.len(), text.len()]
}

struct Search<'a, 'w> {
    text: &'a str,
    ends: [usize; 2],
    failed: Vec<usize>,
    found: Vec<&'a str>,
    work: &'w mut Work,
}

impl Search<'_, '_> {
    fn matches(&mut self, values: &[(Slot, String)], start: usize) -> bool {
        let Some(((slot, literal), rest)) = values.split_first() else { return self.ends.contains(&start) };
        if slot.is_number {
            return self.matches_number(literal, rest, start);
        }
        if self.failed.get(rest.len()).is_some_and(|failed| start >= *failed) {
            return false;
        }
        let mut from = start;
        while let Some(end) = self.next(literal, rest.is_empty(), from) {
            if !self.work.take(end.saturating_sub(from).saturating_add(1)) {
                return false;
            }
            if self.fits(rest, start, end, literal) {
                return true;
            }
            let step = self.text.get(end..).and_then(|after| after.chars().next()).map_or(1, char::len_utf8);
            from = end.saturating_add(step);
        }
        self.work.take(self.text.len().saturating_sub(from));
        if let Some(failed) = self.failed.get_mut(rest.len()) {
            *failed = start;
        }
        false
    }

    fn next(&self, literal: &str, is_last: bool, from: usize) -> Option<usize> {
        if literal.is_empty() && is_last {
            return self.ends.into_iter().find(|end| *end >= from);
        }
        self.text.get(from..)?.find(literal).map(|at| from.saturating_add(at))
    }

    fn matches_number(&mut self, literal: &str, rest: &[(Slot, String)], start: usize) -> bool {
        let Some(text) = self.text.get(start..) else { return false };
        let sign = usize::from(text.starts_with('-'));
        let run = text.bytes().skip(sign).take_while(|b| matches!(b, b'0'..=b'9' | b',' | b'.')).count();
        if !self.work.take(run.saturating_add(1)) {
            return false;
        }
        let first = start.saturating_add(sign);
        (first..first.saturating_add(run)).rev().any(|last| {
            self.text.as_bytes().get(last).is_some_and(u8::is_ascii_digit) && self.fits(rest, start, last.saturating_add(1), literal)
        })
    }

    fn fits(&mut self, rest: &[(Slot, String)], start: usize, end: usize, literal: &str) -> bool {
        let follows = self.text.get(end..).is_some_and(|after| after.starts_with(literal));
        if !follows || !self.matches(rest, end.saturating_add(literal.len())) {
            return false;
        }
        self.found.push(self.text.get(start..end).unwrap_or_default());
        true
    }
}

impl Shown<'_> {
    pub fn write(&self, out: &mut Writer) {
        let mut parts = |kind: u8, parts: &[Shown]| {
            out.raw(&[kind]);
            out.count(parts.len());
            parts.iter().for_each(|part| part.write(out));
        };
        match self {
            Shown::Lines(lines) => parts(4, lines),
            Shown::Sentences(sentences) => parts(5, sentences),
            Shown::Text(text) => {
                out.raw(&[0]);
                out.bytes(text.as_bytes());
            }
            Shown::Name(text) => {
                out.raw(&[1]);
                out.bytes(text.as_bytes());
            }
            Shown::Number(number) => {
                out.raw(&[2]);
                out.raw(&number.to_le_bytes());
            }
            Shown::Form(key, arguments) => {
                out.raw(&[3, key.module]);
                out.bytes(key.name.as_bytes());
                out.count(arguments.len());
                arguments.iter().for_each(|argument| argument.write(out));
            }
            Shown::Stopped(sentence) => {
                out.raw(&[6]);
                sentence.write(out);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = r#"{"%lld rules":["%lld rule","%lld rules"],"%@ made %lld calls":["%@ made %lld calls"],"%@ to %@":["%2$@ to %1$@"],
        "Fixed at 100%%.":["Fixed at 100%%."],"Allow %@":["Allow %@"],"%@ on port %@":["%@ on port %@"],"Seen.":["Seen."],
        "%@, %lld%%, %@":["%@, %lld%%, %@"],"Took %lld. %@":["Took %lld. %@"],"Broken %3$@":["Broken %3$@"],"Allow %@ always":["Allow %@ always"]}"#;

    fn texts() -> StoredTexts {
        StoredTexts::new(&[b"not json", FILE.as_bytes()])
    }

    fn written(shown: &Shown) -> String {
        let all = |parts: &[Shown], between: &str| parts.iter().map(written).collect::<Vec<_>>().join(between);
        match shown {
            Shown::Text(text) => format!("={text:?}"),
            Shown::Name(text) => format!("{text:?}"),
            Shown::Number(number) => number.to_string(),
            Shown::Form(key, arguments) => format!("{}[{}]", key.name, all(arguments, "; ")),
            Shown::Lines(lines) => all(lines, " | "),
            Shown::Sentences(sentences) => all(sentences, " / "),
            Shown::Stopped(sentence) => format!("{}!", written(sentence)),
        }
    }

    fn shown(text: &str) -> String {
        texts().shown(text, true).map_or_else(String::new, |shown| written(&shown))
    }

    #[test]
    fn values_are_read_back() {
        assert_eq!(shown("1 rule"), "%lld rules[1]");
        assert_eq!(shown("-1,234 rules"), "%lld rules[-1234]");
        assert_eq!(shown("a b made 7 calls"), "%@ made %lld calls[\"a b\"; 7]");
        assert_eq!(shown("a to b"), "%@ to %@[\"b\"; \"a\"]", "the places in the format");
        assert_eq!(shown("Fixed at 100%."), "Fixed at 100%%.[]");
        assert_eq!(shown("a, 5%, b"), "%@, %lld%%, %@[\"a\"; 5; \"b\"]");
        assert_eq!(shown("Took 5. a"), "Took %lld. %@[5; \"a\"]", "a number gives back the full stop");
        assert_eq!(shown("Allow żółw 🐢\nb"), "Allow %@[\"żółw 🐢\\nb\"]");
        for unknown in ["", "rules", "x rules", "1.5 rules", "99999999999999999999 rules", "- rules", "Broken a", "Nothing"] {
            assert_eq!(shown(unknown), "", "{unknown}");
        }
    }

    #[test]
    fn a_value_is_as_short_as_it_can_be() {
        assert_eq!(shown("a to b to c"), "%@ to %@[%@ to %@[\"c\"; \"b\"]; \"a\"]");
        assert_eq!(shown("a made b made 5 calls"), "%@ made %lld calls[\"a made b\"; 5]");
    }

    #[test]
    fn the_form_with_more_words_comes_first() {
        assert_eq!(shown("Allow a always"), "Allow %@ always[\"a\"]");
    }

    #[test]
    fn a_text_inside_a_text_is_read_to_a_limit() {
        assert_eq!(shown("Allow 3 rules"), "Allow %@[%lld rules[3]]");
        let deep = format!("{}3 rules", "Allow ".repeat(7));
        assert_eq!(shown(&deep), format!("{}=\"3 rules\"{}", "Allow %@[".repeat(7), "]".repeat(7)));
    }

    #[test]
    fn lines_and_sentences_are_read_one_by_one() {
        assert_eq!(shown("3 rules\nnotes"), "%lld rules[3] | =\"notes\"");
        assert_eq!(shown("Seen. x. 3 rules"), "Seen.[]! / =\"x\" / %lld rules[3]");
        assert_eq!(shown("3 rules. x"), "%lld rules[3] / =\"x\"");
        assert_eq!(shown("x\ny. Seen."), "=\"x\" | =\"y\" / Seen.[]");
        assert_eq!(texts().shown("x\n3 rules", false), None);
        assert_eq!(shown("x\r\n3 rules"), "", "CR LF alone does not split");
        assert_eq!(shown("x\r\n3 rules\n"), "=\"x\\r\" | %lld rules[3] | =\"\"");
        assert_eq!(shown("x. y\nz"), "");
    }

    #[test]
    fn a_line_break_at_the_end_does_not_hide_a_text() {
        for end in ["\n", "\r\n", "\r", "\u{b}", "\u{2028}"] {
            assert_eq!(shown(&format!("3 rules{end}")), "%lld rules[3]");
            assert_eq!(shown(&format!("Allow a{end}")), "Allow %@[\"a\"]");
        }
        assert_eq!(shown("Allow a\n\n"), "Allow %@[\"a\\n\"]");
    }

    #[test]
    fn specifiers_are_read_as_a_format_has_them() {
        assert_eq!(specifier("@ x"), Some((None, false, 1)));
        assert_eq!(specifier("2$lld"), Some((Some(1), true, 5)));
        assert_eq!(specifier(".1f"), Some((None, true, 3)));
        for none in ["", " of", "2@", "0$@", ".f", "x"] {
            assert_eq!(specifier(none), None, "{none}");
        }
        assert_eq!(StoredTexts::new(&[br#"{"a":["50% of %@"]}"#]).shown("50% of x", true).map(|s| written(&s)), Some("a[\"x\"]".into()));
    }

    #[test]
    fn a_text_made_to_be_slow_is_given_up() {
        let begun = std::time::Instant::now();
        for piece in [" to ", " on port ", " made 1", "Allow ", "3 rule\n", "x. ", "1.", "1, 5%", "\n"] {
            let _ = texts().shown(&piece.repeat(200_000), true);
            let _ = texts().shown(&format!("{}!", piece.repeat(200_000)), true);
        }
        assert_eq!(shown(&"3 rules\n".repeat(1_000_000)), "");
        assert!(begun.elapsed().as_secs() < 180, "{:?}", begun.elapsed());
    }

    #[test]
    fn is_written_for_swift() {
        let mut out = Writer::default();
        texts().shown("Allow b\n-2 rules. ", true).unwrap().write(&mut out);
        assert_eq!(out.bytes.first(), Some(&3));
        let texts = texts();
        let mut out = Writer::default();
        texts.shown("2 rules\nx", true).unwrap().write(&mut out);
        let mut expected = vec![4, 2, 0, 0, 0, 3, 1, 10, 0, 0, 0];
        expected.extend_from_slice(b"%lld rules");
        expected.extend_from_slice(&[1, 0, 0, 0, 2, 2, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, b'x']);
        assert_eq!(out.bytes, expected);
    }
}
