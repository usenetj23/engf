
use super::{Action, Addresses, Content, Direction, Ports, Signature, State, Transport};
use crate::blocked::Address;
use crate::ffi::inspect::address_bytes;

const MOST: i64 = 65_535;

const HOME: [&[u8]; 11] = [b"10.0.0.0/8", b"172.16.0.0/12", b"192.168.0.0/16", b"169.254.0.0/16", b"127.0.0.0/8", b"224.0.0.0/4",
                           b"255.255.255.255/32", b"fc00::/7", b"fe80::/10", b"::1/128", b"ff00::/8"];

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Problem {
    NotARule = 1,
    Header = 2,
    Action = 3,
    Protocol = 4,
    Direction = 5,
    NestedList = 6,
    Address = 7,
    Port = 8,
    OpenOption = 9,
    NoNumber = 10,
    NoContent = 11,
    OutOfRange = 12,
    BothDirections = 13,
    NotQuoted = 14,
    OddHex = 15,
    BadHex = 16,
    EmptyContent = 17,
    Value = 18,
    Option = 19,
    BothStates = 20,
}

#[derive(PartialEq, Eq, Debug)]
pub struct Refused {
    pub problem: Problem,
    pub what: Vec<u8>,
    pub value: Vec<u8>,
}

impl Refused {
    fn new(problem: Problem) -> Self {
        Self { problem, what: Vec::new(), value: Vec::new() }
    }

    fn about(problem: Problem, what: &[u8]) -> Self {
        Self { what: what.to_vec(), ..Self::new(problem) }
    }
}

#[derive(PartialEq, Eq, Debug)]
pub struct Info {
    pub action: Action,
    pub transport: Transport,
    pub direction: Direction,
    pub state: State,
    pub ignores_flow: bool,
    pub sid: i64,
    pub priority: i64,
    pub message: Vec<u8>,
    pub class: Vec<u8>,
}

#[derive(Clone, Copy)]
pub struct Characters<'a> {
    bytes: &'a [u8],
    starts: &'a [u8],
}

fn is(character: &[u8], byte: u8) -> bool {
    character == [byte] || byte == b';' && character == "\u{37e}".as_bytes()
}

impl<'a> Characters<'a> {
    pub fn new(bytes: &'a [u8], starts: &'a [u8]) -> Self {
        Self { bytes, starts }
    }

    fn part(self, from: usize, to: usize) -> Self {
        Self { bytes: self.bytes.get(from..to).unwrap_or_default(), starts: self.starts.get(from..to).unwrap_or_default() }
    }

    fn end(self, at: usize) -> usize {
        let next = at.saturating_add(1);
        if self.starts.is_empty() {
            return next.min(self.bytes.len());
        }
        self.starts.iter().skip(next).position(|start| *start != 0).map_or(self.bytes.len(), |more| next.saturating_add(more))
    }

    fn iter(self) -> impl Iterator<Item = (usize, &'a [u8])> {
        let mut at = 0;
        std::iter::from_fn(move || {
            let (start, end) = (at, self.end(at));
            at = end;
            self.bytes.get(start..end).filter(|character| !character.is_empty()).map(|character| (start, character))
        })
    }

    fn find(self, byte: u8) -> Option<usize> {
        self.iter().find(|(_, character)| is(character, byte)).map(|(at, _)| at)
    }

    fn without_first(self, byte: u8) -> Option<Self> {
        let end = self.end(0);
        is(self.bytes.get(..end)?, byte).then(|| self.part(end, self.bytes.len()))
    }

    fn without_last(self, byte: u8) -> Option<Self> {
        let last = self.bytes.len().checked_sub(1)?;
        let at = if self.starts.is_empty() { last } else { self.starts.iter().rposition(|start| *start != 0).unwrap_or(0) };
        is(self.bytes.get(at..)?, byte).then(|| self.part(0, at))
    }

    fn between(self, first: u8, last: u8) -> Option<Self> {
        self.without_first(first)?.without_last(last)
    }

    fn split_once(self, byte: u8) -> Option<(Self, Self)> {
        let at = self.find(byte)?;
        Some((self.part(0, at), self.part(self.end(at), self.bytes.len())))
    }

    fn split(self, byte: u8) -> impl Iterator<Item = Self> {
        let mut rest = Some(self);
        std::iter::from_fn(move || {
            let text = rest?;
            let (part, after) = text.split_once(byte).map_or((text, None), |(part, after)| (part, Some(after)));
            rest = after;
            Some(part)
        })
    }

    fn trimmed(self) -> Self {
        let is_space = |c: char| matches!(c, '\t' | ' ' | '\u{a0}' | '\u{1680}' | '\u{2000}'..='\u{200b}' | '\u{202f}' | '\u{205f}' | '\u{3000}');
        let Ok(text) = std::str::from_utf8(self.bytes) else { return self };
        let from = text.len().saturating_sub(text.trim_start_matches(is_space).len());
        self.part(from, text.trim_end_matches(is_space).len().max(from))
    }
}

fn number(bytes: &[u8]) -> Option<i64> {
    std::str::from_utf8(bytes).ok()?.parse().ok()
}

pub fn parse(line: Characters) -> Result<(Signature, Info), Refused> {
    let (Some((header, _)), Some(_)) = (line.split_once(b'('), line.without_last(b')')) else { return Err(Refused::new(Problem::NotARule)) };
    let words = words(header);
    let [action, protocol, source, source_ports, arrow, destination, destination_ports] = words.as_slice() else {
        return Err(Refused::new(Problem::Header));
    };
    let action = match action.bytes.as_slice() {
        b"alert" => Action::Alert,
        b"drop" => Action::Drop,
        b"reject" => Action::Reject,
        b"pass" => Action::Pass,
        other => return Err(Refused::about(Problem::Action, other)),
    };
    let transport = match protocol.bytes.as_slice() {
        b"tcp" => Transport::Tcp,
        b"udp" => Transport::Udp,
        b"icmp" => Transport::Icmp,
        b"ip" => Transport::Other,
        other => return Err(Refused::about(Problem::Protocol, other)),
    };
    let is_both_ways = match arrow.bytes.as_slice() {
        b"->" => false,
        b"<>" => true,
        other => return Err(Refused::about(Problem::Direction, other)),
    };
    let mut signature = Signature {
        action, transport, is_both_ways, sid: 0, priority: 0,
        source: addresses(source.text())?,
        source_ports: ports(source_ports.text())?,
        destination: addresses(destination.text())?,
        destination_ports: ports(destination_ports.text())?,
        contents: Vec::new(), size: None, icmp_type: None, icmp_code: None, direction: Direction::Unknown, state: State::Unknown,
        exact_pairs: Vec::new(), caseless_pairs: Vec::new(),
    };
    let mut info = Info { action, transport, direction: Direction::Unknown, state: State::Unknown, ignores_flow: false, sid: 0, priority: 3, message: Vec::new(), class: Vec::new() };
    let body = line.split_once(b'(').and_then(|(_, rest)| rest.without_last(b')')).unwrap_or(line.part(0, 0));
    for (name, value) in options(body)? {
        apply(name.bytes, value, &mut signature, &mut info)?;
    }
    (signature.sid, signature.priority, signature.direction, signature.state) = (info.sid, info.priority, info.direction, info.state);
    signature.contents.shrink_to_fit();
    signature.prepare();
    Ok((signature, info))
}

#[derive(Default)]
struct Word {
    bytes: Vec<u8>,
    starts: Vec<u8>,
}

impl Word {
    fn text(&self) -> Characters<'_> {
        Characters::new(&self.bytes, &self.starts)
    }

    fn push(&mut self, character: &[u8]) {
        self.bytes.extend_from_slice(character);
        self.starts.extend(character.iter().enumerate().map(|(at, _)| u8::from(at == 0)));
    }
}

fn words(header: Characters) -> Vec<Word> {
    let mut words = Vec::new();
    let mut word = Word::default();
    let mut depth: i64 = 0;
    for (_, character) in header.iter() {
        match character {
            b"[" => depth = depth.saturating_add(1),
            b"]" => depth = depth.saturating_sub(1),
            _ => {}
        }
        if !matches!(character, b" " | b"\t") {
            word.push(character);
        } else if depth == 0 && !word.bytes.is_empty() {
            words.push(std::mem::take(&mut word));
        }
    }
    if !word.bytes.is_empty() {
        words.push(word);
    }
    words
}

fn items(text: Characters<'_>) -> Result<Vec<(Characters<'_>, bool)>, Refused> {
    let (body, is_negated) = text.without_first(b'!').map_or((text, false), |rest| (rest, true));
    let body = body.between(b'[', b']').unwrap_or(body);
    if body.find(b'[').is_some() {
        return Err(Refused::new(Problem::NestedList));
    }
    Ok(body.split(b',').filter(|part| !part.bytes.is_empty()).map(|part| {
        let item = part.trimmed();
        item.without_first(b'!').map_or((item, is_negated), |rest| (rest, !is_negated))
    }).collect())
}

fn network(text: Characters) -> Option<(Address, u32)> {
    let (address, prefix) = text.split_once(b'/').map_or((text, None), |(address, prefix)| (address, Some(prefix)));
    let bytes = address_bytes(address.trimmed().bytes)?;
    let address = Address::from_bytes(match bytes.as_slice() {
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, v4 @ ..] => v4,
        all => all,
    })?;
    let widest = if address.masked(33).is_some() { 128 } else { 32 };
    let prefix = prefix.map_or(Some(widest), |prefix| u32::try_from(number(prefix.bytes)?).ok())?;
    Some((address.masked(prefix)?, prefix))
}

fn addresses(text: Characters) -> Result<Addresses, Refused> {
    let mut addresses = Addresses::default();
    for (item, is_negated) in items(text)? {
        let is_external = item.bytes == b"$EXTERNAL_NET";
        let side = if is_negated != is_external { &mut addresses.excluded } else { &mut addresses.included };
        match item.bytes {
            b"any" => {}
            b"$HOME_NET" | b"$EXTERNAL_NET" => side.extend(HOME.iter().filter_map(|text| network(Characters::new(text, &[])))),
            _ => side.push(network(item).ok_or_else(|| Refused::about(Problem::Address, item.bytes))?),
        }
    }
    Ok(addresses)
}

fn ports(text: Characters) -> Result<Ports, Refused> {
    let mut ports = Ports::default();
    for (item, is_negated) in items(text)?.into_iter().filter(|(item, _)| item.bytes != b"any") {
        let port = |text: Characters, open: Option<u16>| match text.bytes {
            b"" => open,
            digits => u16::try_from(number(digits)?).ok(),
        };
        let ends = match item.split_once(b':') {
            None => port(item, None).map(|port| (port, port)),
            Some((low, high)) => port(low, Some(0)).zip(port(high, Some(u16::MAX))),
        };
        let Some((low, high)) = ends.filter(|(low, high)| low <= high) else { return Err(Refused::about(Problem::Port, item.bytes)) };
        if is_negated { &mut ports.excluded } else { &mut ports.included }.push(low..=high);
    }
    Ok(ports)
}

fn options(body: Characters<'_>) -> Result<Vec<(Characters<'_>, Characters<'_>)>, Refused> {
    let mut options = Vec::new();
    let (mut from, mut is_quoted, mut is_escaped) = (0, false, false);
    for (at, character) in body.iter() {
        if is_escaped {
            is_escaped = false;
        } else if is(character, b'\\') {
            is_escaped = true;
        } else if is(character, b'"') {
            is_quoted = !is_quoted;
        } else if is(character, b';') && !is_quoted {
            let option = body.part(from, at);
            let (name, value) = option.split_once(b':').unwrap_or((option, option.part(0, 0)));
            let name = name.trimmed();
            if !name.bytes.is_empty() {
                options.push((name, value.trimmed()));
            }
            from = at.saturating_add(character.len());
        }
    }
    if is_quoted || !body.part(from, body.bytes.len()).trimmed().bytes.is_empty() {
        return Err(Refused::new(Problem::OpenOption));
    }
    Ok(options)
}

fn unquoted(value: Characters) -> Vec<u8> {
    let mut out = Vec::new();
    let mut is_escaped = false;
    for (_, character) in value.between(b'"', b'"').unwrap_or(value).iter() {
        if !is_escaped && is(character, b'\\') {
            is_escaped = true;
        } else {
            out.extend_from_slice(character);
            is_escaped = false;
        }
    }
    out
}

fn content(value: Characters) -> Result<Vec<u8>, Refused> {
    let text = value.between(b'"', b'"').ok_or_else(|| Refused::new(Problem::NotQuoted))?;
    let mut out = Vec::new();
    let (mut is_hex, mut high, mut is_escaped) = (false, None, false);
    for (_, character) in text.iter() {
        if is_escaped {
            out.extend_from_slice(character);
            is_escaped = false;
        } else if is(character, b'|') {
            if high.is_some() {
                return Err(Refused::new(Problem::OddHex));
            }
            is_hex = !is_hex;
        } else if is_hex {
            let digit = match character {
                b" " => continue,
                [digit @ b'0'..=b'9'] => digit.wrapping_sub(b'0'),
                [digit @ (b'a'..=b'f' | b'A'..=b'F')] => digit.to_ascii_lowercase().wrapping_sub(b'a').wrapping_add(10),
                _ => return Err(Refused::new(Problem::BadHex)),
            };
            match high.take() {
                None => high = Some(digit),
                Some(high) => out.push(high << 4 | digit),
            }
        } else if is(character, b'\\') {
            is_escaped = true;
        } else {
            out.extend_from_slice(character);
        }
    }
    if is_hex || out.is_empty() { Err(Refused::new(Problem::EmptyContent)) } else { Ok(out) }
}

fn size(value: &[u8]) -> Option<std::ops::RangeInclusive<usize>> {
    let size = |text: &[u8]| number(text).filter(|n| (0..=MOST).contains(n)).and_then(|n| usize::try_from(n).ok());
    if let Some(at) = value.windows(2).position(|two| two == b"<>") {
        if let (Some(low), Some(high)) = (value.get(..at).and_then(size), value.get(at.saturating_add(2)..).and_then(size)) {
            if low.saturating_add(1) < high {
                return Some(low.saturating_add(1)..=high.saturating_sub(1));
            }
        }
    }
    match value.split_first() {
        Some((b'>', rest)) if size(rest).is_some() => size(rest).map(|n| n.saturating_add(1)..=usize::MAX),
        Some((b'<', rest)) if size(rest).is_some_and(|n| n > 0) => size(rest).map(|n| 0..=n.saturating_sub(1)),
        _ => size(value).map(|n| n..=n),
    }
}

fn flow(value: Characters, before: (Direction, State, bool)) -> Result<(Direction, State, bool), Refused> {
    let (mut direction, mut state, mut ignores) = before;
    for keyword in value.split(b',') {
        let (named_direction, named_state) = match keyword.trimmed().bytes.to_ascii_lowercase().as_slice() {
            b"to_server" | b"from_client" => (Direction::ToServer, State::Unknown),
            b"to_client" | b"from_server" => (Direction::ToClient, State::Unknown),
            b"established" => (Direction::Unknown, State::Established),
            b"not_established" => (Direction::Unknown, State::NotEstablished),
            b"stateless" | b"" => continue,
            _ => {
                ignores = true;
                continue;
            }
        };
        if named_direction != Direction::Unknown {
            if direction != Direction::Unknown && direction != named_direction {
                return Err(Refused::new(Problem::BothDirections));
            }
            direction = named_direction;
        }
        if named_state != State::Unknown {
            if state != State::Unknown && state != named_state {
                return Err(Refused::new(Problem::BothStates));
            }
            state = named_state;
        }
    }
    Ok((direction, state, ignores))
}

fn apply(name: &[u8], value: Characters, signature: &mut Signature, info: &mut Info) -> Result<(), Refused> {
    let refused = |problem: Problem| Refused { problem, what: name.to_vec(), value: value.bytes.to_vec() };
    let any_number = || number(value.bytes).ok_or_else(|| refused(Problem::NoNumber));
    let small = || number(value.bytes).and_then(|n| u8::try_from(n).ok()).ok_or_else(|| refused(Problem::Value));
    match name {
        b"msg" => info.message = unquoted(value),
        b"sid" => info.sid = any_number()?,
        b"priority" => info.priority = any_number()?,
        b"classtype" => info.class = value.bytes.to_vec(),
        b"rev" | b"gid" | b"reference" | b"metadata" | b"target" | b"fast_pattern" => {}
        b"flow" => (info.direction, info.state, info.ignores_flow) = flow(value, (info.direction, info.state, info.ignores_flow))?,
        b"content" => {
            let (text, is_negated) = value.without_first(b'!').map_or((value, false), |rest| (rest, true));
            signature.contents.push(Content { bytes: content(text)?, is_negated, ..Content::default() });
        }
        b"nocase" | b"offset" | b"depth" | b"distance" | b"within" => {
            let last = signature.contents.last_mut().ok_or_else(|| refused(Problem::NoContent))?;
            if name == b"nocase" {
                last.ignores_case = true;
                last.bytes.make_ascii_lowercase();
                return Ok(());
            }
            let position = any_number()?;
            let least = if name == b"distance" { MOST.saturating_neg() } else { 0 };
            if !(least..=MOST).contains(&position) {
                return Err(refused(Problem::OutOfRange));
            }
            match name {
                b"offset" => last.offset = Some(position),
                b"depth" => last.depth = Some(position),
                b"distance" => last.distance = Some(position),
                _ => last.within = Some(position),
            }
        }
        b"dsize" => signature.size = Some(size(value.bytes).ok_or_else(|| refused(Problem::Value))?),
        b"itype" => signature.icmp_type = Some(small()?),
        b"icode" => signature.icmp_code = Some(small()?),
        _ => return Err(refused(Problem::Option)),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn problem(line: &str) -> Problem {
        parse(Characters::new(line.as_bytes(), &[])).unwrap_err().problem
    }

    #[test]
    fn reads_what_is_shown_of_a_rule() {
        let line = r#"drop udp $HOME_NET any <> [1.2.3.4, !5.6.0.0/16] [53,8000:] (msg:"a\;b\\ \"c\""; flow:established, To_Server; content:!"x|3a 3B|\|"; nocase; classtype:bad; priority:1; sid:-7;)"#;
        let (signature, info) = parse(Characters::new(line.as_bytes(), &[])).unwrap();
        assert_eq!(info, Info { action: Action::Drop, transport: Transport::Udp, direction: Direction::ToServer, state: State::Established, ignores_flow: false, sid: -7, priority: 1,
                                message: br#"a;b\ "c""#.to_vec(), class: b"bad".to_vec() });
        assert_eq!((signature.contents[0].bytes.as_slice(), signature.contents[0].is_negated), (&b"x:;|"[..], true));
        assert_eq!((signature.source.included.len(), signature.destination.excluded.len()), (11, 1));
        assert_eq!(signature.destination_ports.included, [53..=53, 8000..=65535]);
    }

    #[test]
    fn says_what_is_wrong() {
        for (line, expected) in [("", Problem::NotARule), ("()", Problem::Header), ("log tcp any any -> any any ()", Problem::Action),
                                 ("alert http any any -> any any ()", Problem::Protocol), ("alert tcp any any <- any any ()", Problem::Direction),
                                 ("alert tcp [1.1.1.1,[2.2.2.2]] any -> any any ()", Problem::NestedList), ("alert tcp 1.1.1.1/33 any -> any any ()", Problem::Address),
                                 ("alert tcp any 9:8 -> any any ()", Problem::Port), ("alert tcp any 1:2:3 -> any any ()", Problem::Port)] {
            assert_eq!(problem(line), expected, "{line}");
        }
        for (options, expected) in [("sid:1", Problem::OpenOption), ("sid:x;", Problem::NoNumber), ("offset:x;", Problem::NoContent), ("content:\"a\"; depth:-1;", Problem::OutOfRange),
                                    ("flow:to_server,to_client;", Problem::BothDirections), ("flow:established,not_established;", Problem::BothStates), ("content:a;", Problem::NotQuoted), ("content:\"|a|\";", Problem::OddHex),
                                    ("content:\"|g|\";", Problem::BadHex), ("content:\"\";", Problem::EmptyContent), ("dsize:5<>6;", Problem::Value),
                                    ("itype:256;", Problem::Value), ("pcre:\"/a/\";", Problem::Option)] {
            assert_eq!(problem(&format!("alert tcp any any -> any any ({options})")), expected, "{options}");
        }
    }

    #[test]
    fn flow_keywords_that_are_left_out_are_reported() {
        let info = |options: &str| parse(Characters::new(format!("alert tcp any any -> any any ({options})").as_bytes(), &[])).unwrap().1;
        assert_eq!((info("flow:stateless;").state, info("flow:stateless;").ignores_flow), (State::Unknown, false));
        assert_eq!((info("flow:Not_Established;").state, info("flow:to_client, only_stream;").ignores_flow), (State::NotEstablished, true));
        assert_eq!(info("flow:established, from_server;").direction, Direction::ToClient);
        let both = info("flow:only_stream; flow:established; flow:to_server;");
        assert_eq!((both.direction, both.state, both.ignores_flow), (Direction::ToServer, State::Established, true));
        assert_eq!(problem("alert tcp any any -> any any (flow:established; flow:not_established;)"), Problem::BothStates);
        assert_eq!(problem("alert tcp any any -> any any (flow:to_server; flow:to_client;)"), Problem::BothDirections);
    }

    #[test]
    fn a_character_is_what_swift_takes_for_one() {
        let text = "a;\u{301}b;";
        let starts = [1, 1, 0, 0, 1, 1];
        assert_eq!(Characters::new(text.as_bytes(), &starts).find(b';'), Some(5));
        let space = "\u{a0}x\u{200b}".as_bytes();
        assert_eq!(Characters::new(space, &[1, 0, 1, 1, 0, 0]).trimmed().bytes, b"x");
    }
}
