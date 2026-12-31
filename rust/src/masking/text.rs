
use super::pieces::Span;

type Quote = (char, usize);

pub struct Token {
    pub start: usize,
    pub end: usize,
    pub is_space: bool,
    pub quote: Option<Quote>,
    pub address: usize,
    inside: Option<usize>,
    next: Option<usize>,
    before: Option<usize>,
    is_closing: bool,
}

pub struct Text<'a> {
    pub given: &'a str,
    pub tokens: Vec<Token>,
}

#[derive(Clone, Copy)]
pub struct Value {
    pub content: Span,
    pub end: usize,
}

const STRUCTURE: [char; 9] = [',', ';', '}', ']', ')', '&', '|', '>', ':'];

impl<'a> Text<'a> {
    pub fn new(given: &'a str) -> Self {
        let mut text = Self { given, tokens: Vec::new() };
        text.split();
        text.pair();
        text
    }

    pub fn slice(&self, start: usize, end: usize) -> &'a str {
        self.given.get(start..end).unwrap_or("")
    }

    fn split(&mut self) {
        let mut letters = self.given.char_indices().peekable();
        let mut word = None;
        while let Some((at, letter)) = letters.next() {
            let mut end = at.saturating_add(letter.len_utf8());
            let mut backslashes = 0usize;
            let mut last = letter;
            if letter == '\\' {
                backslashes = 1;
                while let Some((_, next)) = letters.next_if(|(_, next)| *next == '\\') {
                    (backslashes, end) = (backslashes.saturating_add(1), end.saturating_add(next.len_utf8()));
                }
                if let Some((_, next)) = letters.next_if(|(_, next)| matches!(next, '"' | '\'' | ' ')) {
                    end = end.saturating_add(next.len_utf8());
                    last = next;
                }
            }
            let quote = matches!(last, '"' | '\'').then_some((last, backslashes));
            let is_space = letter.is_whitespace();
            if quote.is_none() && !is_space {
                word.get_or_insert(at);
                continue;
            }
            self.end_word(&mut word, at);
            match self.tokens.last_mut().filter(|token| is_space && token.is_space) {
                Some(space) => space.end = end,
                None => self.push(at, end, is_space, quote),
            }
        }
        self.end_word(&mut word, self.given.len());
    }

    fn end_word(&mut self, word: &mut Option<usize>, end: usize) {
        if let Some(start) = word.take() {
            self.push(start, end, false, None);
        }
    }

    fn push(&mut self, start: usize, end: usize, is_space: bool, quote: Option<Quote>) {
        let word = self.slice(start, end);
        let address = word.find("://").map_or(end, |place| {
            let before = word.get(..place).unwrap_or("");
            let scheme = before.len().saturating_sub(before.trim_end_matches(|c: char| c.is_ascii_alphanumeric() || "+.".contains(c)).len());
            start.saturating_add(place).saturating_sub(scheme)
        });
        self.tokens.push(Token { start, end, is_space, quote, address, inside: None, next: None, before: None, is_closing: false });
    }

    fn pair(&mut self) {
        let mut open: Vec<(Quote, usize)> = Vec::new();
        let mut last: Vec<(Quote, usize)> = Vec::new();
        for index in 0..self.tokens.len() {
            let mut link = None;
            let Some(token) = self.tokens.get_mut(index) else { return };
            if let Some(quote) = token.quote {
                if let Some(place) = open.iter().rposition(|(other, _)| *other == quote) {
                    token.is_closing = true;
                    open.truncate(place);
                }
                token.inside = open.last().map(|(_, at)| *at);
                match last.iter_mut().find(|(other, _)| *other == quote) {
                    Some((_, at)) => {
                        token.before = Some(*at);
                        link = Some(std::mem::replace(at, index));
                    }
                    None => last.push((quote, index)),
                }
                if !token.is_closing {
                    open.push((quote, index));
                }
            } else {
                token.inside = open.last().map(|(_, at)| *at);
            }
            if let Some(before) = link.and_then(|before| self.tokens.get_mut(before)) {
                before.next = Some(index);
            }
        }
    }

    pub fn after_space(&self, index: usize) -> Option<usize> {
        (index.saturating_add(1)..self.tokens.len()).find(|at| self.tokens.get(*at).is_some_and(|token| !token.is_space))
    }

    pub fn enclosing_end(&self, index: usize) -> Option<usize> {
        let quote = self.tokens.get(self.tokens.get(index)?.inside?)?;
        Some(quote.next.and_then(|next| self.tokens.get(next)).map_or(self.given.len(), |next| next.start))
    }

    pub fn begins_quote(&self, index: usize) -> bool {
        let before = (0..index).rev().find(|at| self.tokens.get(*at).is_some_and(|token| !token.is_space));
        before.is_some() && self.tokens.get(index).is_some_and(|token| token.inside == before)
    }

    pub fn ends_quote(&self, index: usize) -> bool {
        self.tokens.get(index).is_some_and(|token| token.is_closing) && self.is_end(index.saturating_add(1))
    }

    fn is_end(&self, index: usize) -> bool {
        self.tokens.get(index).is_none_or(|token| token.is_space || token.quote.is_some() || self.slice(token.start, token.end).starts_with(STRUCTURE))
    }

    pub fn name_before(&self, index: usize) -> (&'a str, bool) {
        let mut at = index;
        while let Some(token) = at.checked_sub(1).and_then(|before| self.tokens.get(before)) {
            at = at.saturating_sub(1);
            if token.is_space {
                continue;
            }
            if token.quote.is_some() {
                let start = token.before.and_then(|before| self.tokens.get(before)).map_or(0, |before| before.end);
                return (tail(self.slice(start, token.start)), true);
            }
            let word = tail(self.slice(token.start, token.end));
            return (word.rsplit(['=', ':', ',', ';', '{']).next().unwrap_or(word), false);
        }
        ("", false)
    }

    pub fn value(&self, index: usize, from: usize, is_json: bool) -> Value {
        let place = if self.tokens.get(index).is_some_and(|token| token.end <= from) { index.saturating_add(1) } else { index };
        let Some(token) = self.tokens.get(place) else { return Value { content: (from, from), end: from } };
        if token.quote.is_some() && from == token.start {
            let Some(close) = token.next else { return Value { content: (token.end, self.given.len()), end: self.given.len() } };
            if self.is_end(close.saturating_add(1)) {
                let close = self.tokens.get(close).map_or((from, from), |close| (close.start, close.end));
                return Value { content: (token.end, close.0), end: close.1 };
            }
        } else if let Some(end) = self.group(from) {
            let is_over = self.given.get(end.1..).is_none_or(|rest| rest.starts_with(STRUCTURE));
            let end = if is_over { end.1 } else { self.run(end.0, end.1, false) };
            return Value { content: (from, end), end };
        }
        let end = self.run(place, from, is_json);
        let content = self.slice(from, end).trim_end_matches(';').len();
        Value { content: (from, from.saturating_add(content)), end }
    }

    fn run(&self, index: usize, from: usize, is_json: bool) -> usize {
        let (mut at, mut end) = (index, from);
        while let Some(token) = self.tokens.get(at) {
            if token.end <= from {
                at = at.saturating_add(1);
                continue;
            }
            if token.is_space || (token.quote.is_some() && at != index && self.ends_quote(at)) {
                return end;
            }
            if token.quote.is_some() {
                let Some(close) = token.next else { return self.given.len() };
                at = close;
                end = self.tokens.get(close).map_or(end, |close| close.end);
            } else {
                if let Some(stop) = self.slice(from.max(token.start), token.end).find([',', '}', ']']).filter(|_| is_json) {
                    return from.max(token.start).saturating_add(stop);
                }
                end = token.end;
            }
            at = at.saturating_add(1);
        }
        end
    }

    fn group(&self, from: usize) -> Option<(usize, usize)> {
        let rest = self.given.get(from..)?;
        let is_group = rest.starts_with("$(") || rest.starts_with(['{', '[', '`']);
        if !is_group {
            return None;
        }
        let mut depth = 0usize;
        let mut end = self.given.len();
        for (at, letter) in rest.char_indices() {
            match letter {
                '`' if rest.starts_with('`') && at > 0 => depth = 0,
                '`' if rest.starts_with('`') => depth = 1,
                '(' | '{' | '[' => depth = depth.saturating_add(1),
                ')' | '}' | ']' => depth = depth.saturating_sub(1),
                _ => continue,
            }
            if depth == 0 {
                end = from.saturating_add(at).saturating_add(1);
                break;
            }
        }
        Some((self.tokens.partition_point(|token| token.end <= end), end))
    }
}

fn tail(text: &str) -> &str {
    let start = (text.len().saturating_sub(200)..=text.len()).find(|at| text.is_char_boundary(*at)).unwrap_or(0);
    text.get(start..).unwrap_or("")
}
