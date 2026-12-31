
use crate::blocked::Address;
use crate::wire::{Reader, Text};

const OPEN: u8 = 0xC0;
const CLOSE: u8 = 0xC1;

const FIELDS: [&str; 16] = [
    "app", "host", "ip", "port", "proto", "country", "city", "verdict", "rule", "list", "dir", "network", "interface", "state", "user",
    "service",
];
pub(crate) const APP: usize = 0;
pub(crate) const HOST: usize = 1;
pub(crate) const IP: usize = 2;
pub(crate) const PORT: usize = 3;
pub(crate) const PROTO: usize = 4;
pub(crate) const COUNTRY: usize = 5;
pub(crate) const VERDICT: usize = 7;
pub(crate) const RULE: usize = 8;
pub(crate) const LIST: usize = 9;
pub(crate) const DIR: usize = 10;
pub(crate) const NETWORK: usize = 11;
pub(crate) const INTERFACE: usize = 12;
const STATE: usize = 13;
pub(crate) const USER: usize = 14;
pub(crate) const SERVICE: usize = 15;
pub const WORD: u8 = 16;
pub(crate) const FACTS: usize = 17;


pub(crate) fn first(text: &[u8]) -> Option<(&[u8], &[u8])> {
    let length = match *text.first()? {
        OPEN => text.iter().position(|b| *b == CLOSE).map_or(text.len(), |end| end.saturating_add(1)),
        0xC2..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF4 => 4,
        _ => 1,
    };
    text.split_at_checked(length.min(text.len()))
}

fn add_plain(text: &[u8], out: &mut Vec<u8>) {
    let mut rest = text;
    while let Some((character, after)) = first(rest) {
        match character {
            [OPEN, digits @ .., CLOSE] => {
                out.extend(digits.chunks(3).map(|byte| byte.iter().fold(0u8, |value, digit| (value << 3) | (digit & 7))));
            }
            _ => out.extend(character),
        }
        rest = after;
    }
}

fn scalar(character: &[u8]) -> Option<char> {
    let mut plain = Vec::with_capacity(character.len());
    add_plain(character, &mut plain);
    std::str::from_utf8(&plain).ok()?.chars().next()
}

fn is_space(character: &[u8]) -> bool {
    match character {
        [byte] => char::from(*byte).is_whitespace(),
        _ => scalar(character).is_some_and(char::is_whitespace),
    }
}


struct Token<'a> {
    raw: &'a [u8],
    value: Vec<u8>,
    start: usize,
    is_open: bool,
}

#[derive(Debug, PartialEq)]
pub struct Term {
    pub field: u8,
    pub value: Vec<u8>,
    pub is_negated: bool,
    is_quoted: bool,
    pub opens: bool,
}

fn scan(input: &[u8]) -> Vec<Token<'_>> {
    let place = |rest: &[u8]| input.len().saturating_sub(rest.len());
    let (mut tokens, mut rest) = (Vec::new(), input);
    loop {
        while let Some((_, after)) = first(rest).filter(|(c, _)| is_space(c)) {
            rest = after;
        }
        if rest.is_empty() {
            return tokens;
        }
        let start = place(rest);
        let (mut value, mut quote) = (Vec::new(), None);
        while let Some((c, after)) = first(rest) {
            let raw = input.get(start..place(rest)).unwrap_or_default();
            match quote {
                Some(open) if c == open => quote = None,
                Some(open) => {
                    if let Some((escaped, after)) = first(after).filter(|(next, _)| c == b"\\" && (*next == open || *next == b"\\")) {
                        value.extend(escaped);
                        rest = after;
                        continue;
                    }
                    value.extend(c);
                }
                None if is_space(c) => break,
                None if (c == b"\"" || c == b"'") && (raw.is_empty() || raw == b"-" || raw == b"!" || raw.ends_with(b":") || raw.ends_with(b":!")) => quote = Some(c),
                None => value.extend(c),
            }
            rest = after;
        }
        tokens.push(Token { raw: input.get(start..place(rest)).unwrap_or_default(), value, start, is_open: quote.is_some() });
    }
}

fn is_quote(byte: &u8) -> bool {
    matches!(byte, b'"' | b'\'')
}

fn is_excluding(text: &[u8]) -> bool {
    matches!(text.first(), Some(b'-' | b'!'))
}

fn is_network(value: &[u8]) -> bool {
    value.eq_ignore_ascii_case(b"lan") || value.eq_ignore_ascii_case(b"wan")
}

fn after_colon(text: &[u8]) -> &[u8] {
    text.iter().position(|b| *b == b':').and_then(|colon| text.get(colon.checked_add(1)?..)).unwrap_or_default()
}

fn field(raw: &[u8]) -> Option<u8> {
    let name = raw.get(..raw.iter().position(|b| *b == b':')?)?;
    (0..).zip(FIELDS).find(|(_, known)| name.eq_ignore_ascii_case(known.as_bytes())).map(|(number, _)| number)
}

fn terms(tokens: Vec<Token>) -> Vec<Term> {
    let (mut found, mut tokens) = (Vec::new(), tokens.into_iter().peekable());
    while let Some(token) = tokens.next() {
        let (mut raw, mut value) = (token.raw, token.value.as_slice());
        let mut is_negated = is_excluding(raw) && is_excluding(value) && value.len() > 1;
        if is_negated {
            (raw, value) = (raw.get(1..).unwrap_or_default(), value.get(1..).unwrap_or_default());
        }
        if let Some(field) = field(raw) {
            let mut value = after_colon(value).to_vec();
            if after_colon(raw).starts_with(b"!") {
                is_negated = !is_negated;
                value.remove(0);
                if value.is_empty() {
                    continue;
                }
            }
            if value.is_empty() {
                value = tokens.next_if(|next| !is_excluding(next.raw)).map(|next| next.value).unwrap_or_default();
            }
            if !value.is_empty() {
                let is_network = usize::from(field) == INTERFACE && is_network(&value);
                found.push(Term { field: if is_network { NETWORK as u8 } else { field }, value, is_negated, is_quoted: false, opens: false });
            }
        } else if value != b"-" && value != b"!" {
            let is_quoted = !value.is_empty() && raw.first().is_some_and(is_quote);
            let field = if !is_quoted && is_network(value) { NETWORK as u8 } else { WORD };
            found.push(Term { field, value: value.to_vec(), is_negated, is_quoted, opens: false });
        }
    }
    found
}

pub fn parse(input: &[u8]) -> Vec<Term> {
    let (mut opens, mut negates_next) = (true, false);
    let mut found = Vec::new();
    for term in terms(scan(input)) {
        let is_operator = term.field == WORD && !term.is_negated && !term.is_quoted;
        match term.value.as_slice() {
            b"OR" if is_operator => (opens, negates_next) = (true, false),
            b"AND" if is_operator => {}
            b"NOT" if is_operator => negates_next = !negates_next,
            _ => {
                found.push(Term { is_negated: term.is_negated != negates_next, opens, ..term });
                (opens, negates_next) = (false, false);
            }
        }
    }
    for term in &mut found {
        let mut plain = Vec::with_capacity(term.value.len());
        add_plain(&term.value, &mut plain);
        term.value = plain;
    }
    found
}

pub fn last(input: &[u8]) -> Option<(usize, bool)> {
    let token = scan(input).pop()?;
    let mut before = Vec::with_capacity(token.start);
    add_plain(input.get(..token.start)?, &mut before);
    Some((before.len(), token.is_open))
}


struct Condition {
    field: usize,
    is_negated: bool,
    value: Text,
    range: Option<(Address, u32)>,
}

pub struct Search {
    alternatives: Vec<Vec<Condition>>,
    is_needed: [bool; FACTS],
}

#[derive(Default)]
pub(crate) struct Facts<'a> {
    pub(crate) address: Option<Address>,
    pub(crate) texts: [Vec<&'a [u8]>; FACTS],
}

impl Search {
    pub fn read(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes);
        let mut is_needed = [false; FACTS];
        let alternatives = r.list(|r| r.list(|r| {
            let field = usize::from(r.u8()?);
            *is_needed.get_mut(field)? = true;
            let (is_negated, value) = (r.bool()?, r.text()?);
            let range = r.optional(|r| {
                let (address, prefix) = (Address::from_bytes(r.bytes()?)?, u32::from(r.u8()?));
                Some((address.masked(prefix)?, prefix))
            })?;
            Some(Condition { field, is_negated, value, range })
        }))?;
        r.is_empty().then_some(Self { alternatives, is_needed })
    }

    pub fn matches(&self, connection: &[u8]) -> Option<bool> {
        let mut r = Reader::new(connection);
        let mut facts = Facts { address: Address::from_bytes(r.bytes()?), texts: Default::default() };
        for (texts, _) in facts.texts.iter_mut().zip(self.is_needed).filter(|(_, is_needed)| *is_needed) {
            *texts = r.list(Reader::bytes)?;
        }
        let matches = self.matches_facts(&facts);
        r.is_empty().then_some(matches)
    }

    pub(crate) fn needs(&self, fact: usize) -> bool {
        self.is_needed.get(fact).copied().unwrap_or(false)
    }

    pub(crate) fn matches_facts(&self, facts: &Facts) -> bool {
        self.alternatives.iter().any(|terms| terms.iter().all(|term| term.matches(facts) != term.is_negated))
    }
}

impl Condition {
    fn matches(&self, facts: &Facts) -> bool {
        let Some(texts) = facts.texts.get(self.field) else { return false };
        match (self.field, self.range) {
            (IP, Some((network, prefix))) => facts.address.and_then(|a| a.masked(prefix)) == Some(network),
            (HOST, _) => texts.iter().any(|host| is_host(host, &self.value)),
            (NETWORK | STATE | USER, _) => texts.iter().any(|text| text.starts_with(&self.value)),
            (PORT | PROTO | VERDICT | DIR, _) => texts.iter().any(|text| **text == *self.value),
            (COUNTRY, _) => matches!(texts.as_slice(), [code, names @ ..] if names.iter().any(|name| self.is_country(code, name))),
            _ => texts.iter().any(|text| contains(text, &self.value)),
        }
    }

    fn is_country(&self, code: &[u8], name: &[u8]) -> bool {
        if std::iter::successors(first(&self.value), |(_, rest)| first(rest)).take(3).count() == 2 {
            return *code == *self.value;
        }
        let (mut rest, mut is_in_word) = (name, false);
        while let Some((character, after)) = first(rest) {
            if !is_in_word && rest.starts_with(&self.value) {
                return true;
            }
            is_in_word = scalar(character).is_some_and(char::is_alphabetic);
            rest = after;
        }
        false
    }
}

pub(crate) fn contains(text: &[u8], part: &[u8]) -> bool {
    !part.is_empty() && text.windows(part.len()).any(|window| window == part)
}

pub(crate) fn is_host(host: &[u8], wanted: &[u8]) -> bool {
    let starts = std::iter::once(host).chain(host.iter().enumerate().filter(|(_, b)| **b == b'.').filter_map(|(dot, _)| host.get(dot.checked_add(1)?..)));
    !wanted.is_empty() && starts.into_iter().any(|end| end.strip_prefix(wanted).is_some_and(|rest| !rest.contains(&b'.')))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(text: &str) -> Vec<String> {
        parse(text.as_bytes()).iter().map(|t| {
            let field = FIELDS.get(usize::from(t.field)).map_or(String::new(), |f| format!("{f}:"));
            format!("{}{}{field}{}", if t.opens { "|" } else { "" }, if t.is_negated { "-" } else { "" }, String::from_utf8_lossy(&t.value))
        }).collect()
    }

    fn joined(text: &str) -> Vec<u8> {
        let digits = text.bytes().flat_map(|b| [b >> 6, (b >> 3) & 7, b & 7]).map(|d| 0xF8 | d);
        std::iter::once(OPEN).chain(digits).chain([CLOSE]).collect()
    }

    #[test]
    fn reads_fields_quotes_and_operators() {
        assert_eq!(parsed("app:\"Google Chrome\" -HOST:a.b mystery:x"), ["|app:Google Chrome", "-host:a.b", "mystery:x"]);
        assert_eq!(parsed("a AND b OR NOT port:443 OR OR"), ["|a", "b", "|-port:443"]);
        assert_eq!(parsed("\"OR\" '-x' -\"y z\" - app:"), ["|OR", "-x", "-y z"]);
        assert_eq!(parsed(r#"app: "a \" \\ b"#), [r#"|app:a " \ b"#]);
    }

    #[test]
    fn excludes_with_an_exclamation_mark_and_knows_the_networks() {
        assert_eq!(parsed("!lan -WAN interface:!lan network:!lan"), ["|-network:lan", "-network:WAN", "-network:lan", "-network:lan"]);
        assert_eq!(parsed("!app:x app:!\"a b\" ! app:! !!x"), ["|-app:x", "-app:a b", "-!x"]);
        assert_eq!(parsed("\"lan\" \"!lan\" island interface:en0 app:\"!x\""), ["|lan", "!lan", "island", "interface:en0", "app:!x"]);
    }

    #[test]
    fn keeps_characters_whole() {
        let family = joined("a\u{30a}\u{301}");
        assert_eq!(first(&[family.as_slice(), b"x"].concat()), Some((family.as_slice(), &b"x"[..])));
        assert!(!contains(&family, b"a") && contains(&family, &family));
        assert_eq!(parse(&family).first().map(|t| t.value.clone()), Some("a\u{30a}\u{301}".into()));
        assert_eq!(last(&[&family, &b" x:'y "[..]].concat()), Some((6, true)));
    }

    #[test]
    fn hosts_match_by_labels() {
        for (host, wanted, expected) in [("a.b.com", "b.com", true), ("a.b.com", "b.c", true), ("ab.com", "b.com", false), ("b.com.net", "b.com", false), ("b.com", "", false)] {
            assert_eq!(is_host(host.as_bytes(), wanted.as_bytes()), expected, "{host} {wanted}");
        }
    }

    #[test]
    fn survives_any_bytes() {
        let mut state = 7u64;
        for _ in 0..20_000 {
            let bytes: Vec<u8> = (0..24).map(|_| {
                state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                let random = (state >> 40) as u8;
                if random & 3 == 0 { [0, 1, 2, b'"', b'\\', b':', OPEN, CLOSE, 0xF0, b' ', b'-'][usize::from(random >> 2) % 11] } else { random }
            }).collect();
            let (_, _, search) = (parse(&bytes), last(&bytes), Search::read(&bytes));
            let _ = search.and_then(|s| s.matches(&bytes));
        }
    }
}
