
mod address;
mod exceptions;
pub mod names;
mod pieces;
mod text;

use exceptions::{holds_key, is_scheme, is_tag, names_a_place, Place};
use names::{is_reference, is_version, kind, Name};
use pieces::Span;
use text::{Text, Value};

const MASK: &str = "***";
const MAXIMUM_ROUNDS: usize = 6;
const MAXIMUM_NAME: usize = 64;

const USER_OPTIONS: [&str; 6] = ["-u", "--user", "--proxy-user", "--userpwd", "--userpass", "--login"];
const PASSWORD_PROGRAMS: [&str; 7] = ["mysql", "mysqld", "mysqldump", "mysqladmin", "mariadb", "mariadb-dump", "sshpass"];
const CONNECTION_NAMES: [&str; 8] = ["server", "data source", "host", "database", "accountname", "endpoint", "uid", "user id"];
const MAXIMUM_CONNECTION: usize = 4096;
const SWITCHES: [&str; 6] = ["--no-", "--allow-", "--skip-", "--disable-", "--enable-", "--require-"];
const PACKAGE_SOURCES: [&str; 10] = ["npm", "jsr", "github", "gitlab", "bitbucket", "git", "file", "workspace", "docker", "image"];

pub fn arguments(given: &[&str]) -> Vec<String> {
    settled(given, false)
}

pub fn line(given: &str) -> String {
    settled(&[given], true).pop().unwrap_or_default()
}

pub fn address(given: &str) -> String {
    let masked = settled(&[given], false).pop().unwrap_or_default();
    if given.is_empty() || masked.contains("://") { masked } else { MASK.to_owned() }
}

pub fn name(given: &str) -> String {
    let is_plain = !given.is_empty() && given.len() <= MAXIMUM_NAME && given.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b));
    let mut is_key = false;
    if is_plain {
        pieces::pieces(given, 0, |_| is_key = true);
    }
    if is_plain && !is_key { given.to_owned() } else { MASK.to_owned() }
}

fn settled(given: &[&str], is_line: bool) -> Vec<String> {
    let mut texts: Vec<String> = given.iter().map(|text| (*text).to_owned()).collect();
    for _ in 0..MAXIMUM_ROUNDS {
        let next = Masker::new(is_line).masked(&texts);
        if next == texts {
            return texts;
        }
        texts = next;
    }
    texts.iter().map(|_| MASK.to_owned()).collect()
}

struct Pending {
    form: Form,
    parts: Vec<(usize, Span)>,
    text: String,
    left: usize,
}

impl Pending {
    fn new(form: Form) -> Self {
        Self { form, parts: Vec::new(), text: String::new(), left: usize::MAX }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Form {
    One(Name),
    Several(Name),
    User,
}

struct Masker {
    is_line: bool,
    spans: Vec<Vec<Span>>,
    pending: Option<Pending>,
    takes_password: bool,
    is_command: bool,
    names_place: Option<Place>,
    named: Option<Name>,
}

impl Masker {
    fn new(is_line: bool) -> Self {
        Self { is_line, spans: Vec::new(), pending: None, takes_password: false, is_command: false, names_place: None, named: None }
    }

    fn masked(mut self, texts: &[String]) -> Vec<String> {
        for text in texts {
            self.spans.push(Vec::new());
            if self.is_line || !(self.whole(text) || self.after_sign(text)) {
                self.walk(text);
            }
            self.is_command = text.starts_with('-') && !text.starts_with("--") && text.ends_with('c');
            self.named = Some(kind(text)).filter(|kind| !matches!(kind, Name::Plain | Name::About | Name::Folder) && is_header_name(text));
        }
        self.close();
        texts.iter().zip(self.spans).map(|(text, spans)| replaced(text, spans)).collect()
    }

    fn mask(&mut self, span: Span) {
        if let Some(spans) = self.spans.last_mut().filter(|_| span.0 < span.1) {
            spans.push(span);
        }
    }

    fn close(&mut self) {
        let Some(Pending { form: Form::One(name) | Form::Several(name), parts, text, .. }) = self.pending.take() else { return };
        if !parts.is_empty() && holds_key(name, &text) {
            for (at, span) in parts {
                if let Some(spans) = self.spans.get_mut(at) {
                    spans.push(span);
                }
            }
        }
    }

    fn add_part(&mut self, content: &str, span: Span) {
        let here = self.spans.len().saturating_sub(1);
        let Some(pending) = &mut self.pending else { return };
        pending.parts.push((here, span));
        pending.text.push_str(content);
        pending.text.push(' ');
        pending.left = pending.left.saturating_sub(1);
        if pending.left == 0 {
            self.close();
        }
    }

    fn whole(&mut self, text: &str) -> bool {
        let span = (0, text.len());
        match self.pending.as_ref().map(|pending| pending.form) {
            None => false,
            Some(Form::Several(_)) if !is_option(text) => {
                let group = self.pending.take();
                self.walk(text);
                self.close();
                self.pending = group;
                self.add_part(text, span);
                true
            }
            Some(_) => self.value(text, Value { content: span, end: text.len() }).is_some(),
        }
    }

    fn after_sign(&mut self, text: &str) -> bool {
        let Some((name, rest)) = self.named.take().zip(text.strip_prefix([':', '='])) else { return false };
        if rest.trim().is_empty() {
            self.pending = Some(Pending::new(Form::Several(name)));
        } else if holds_key(name, rest) {
            self.mask((1, text.len()));
        }
        true
    }

    fn value(&mut self, text: &str, value: Value) -> Option<usize> {
        let content = text.get(value.content.0..value.content.1).unwrap_or("");
        let form = self.pending.as_ref()?.form;
        if is_option(content) {
            self.close();
            return None;
        }
        match form {
            Form::User => {
                self.pending = None;
                self.password(content, value)
            }
            Form::Several(_) => {
                self.add_part(content, value.content);
                None
            }
            Form::One(name) if is_scheme(content) => {
                self.pending = Some(Pending { left: 2, ..Pending::new(Form::Several(name)) });
                self.add_part(content, value.content);
                Some(value.end)
            }
            Form::One(name) => {
                self.pending = None;
                if !holds_key(name, content) {
                    return None;
                }
                self.mask(value.content);
                Some(value.end)
            }
        }
    }

    fn password(&mut self, content: &str, value: Value) -> Option<usize> {
        let (user, password) = content.split_once(':').filter(|(_, password)| !password.starts_with("//"))?;
        let is_number = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
        if is_number(user) && is_number(password) || is_reference(content) {
            return None;
        }
        self.mask((value.content.0.saturating_add(user.len()).saturating_add(1), value.content.1));
        Some(value.end)
    }

    fn walk(&mut self, given: &str) {
        let text = Text::new(given);
        self.standalone(&text);
        let (mut at, mut index) = (0usize, 0usize);
        while let Some(token) = text.tokens.get(index) {
            at = at.max(token.start);
            if at >= token.end || token.is_space {
                index = index.saturating_add(1);
                continue;
            }
            let is_first = at == token.start && index.checked_sub(1).and_then(|before| text.tokens.get(before)).is_none_or(|before| before.is_space);
            if is_first && self.pending.is_some() {
                if let Some(end) = self.value(given, text.value(index, at, false)) {
                    at = end.max(at.saturating_add(1));
                    continue;
                }
            }
            if token.quote.is_some() {
                index = index.saturating_add(1);
                continue;
            }
            at = self.word(&text, index, at).max(at.saturating_add(1));
        }
    }

    fn word(&mut self, text: &Text, index: usize, at: usize) -> usize {
        let Some(token) = text.tokens.get(index) else { return text.given.len() };
        let mut start = at;
        let places = text.slice(at, token.address).char_indices().filter(|(_, c)| matches!(c, '=' | ':'));
        for (place, sign) in places.map(|(place, sign)| (place.saturating_add(at), sign)) {
            let (name, is_quoted) = if place == token.start { text.name_before(index) } else { (text.slice(start, place), false) };
            let after = place.saturating_add(1);
            let name_start = std::mem::replace(&mut start, after);
            if let Some(end) = self.named(text, index, Named { name, is_quoted, sign, name_start, after }) {
                return end;
            }
        }
        if start == at && at == token.start && token.address == token.end {
            if text.slice(token.start, token.end).eq_ignore_ascii_case("bearer") {
                return self.bearer(text, index).unwrap_or(token.end);
            }
            self.option(text, index);
        }
        token.end
    }

    fn named(&mut self, text: &Text, index: usize, named: Named) -> Option<usize> {
        let Named { name, is_quoted, sign, name_start, after } = named;
        let token = text.tokens.get(index)?;
        let next = text.tokens.get(index.saturating_add(1));
        let is_glued = after < token.end || next.is_some_and(|next| next.quote.is_some());
        if is_glued && (USER_OPTIONS.contains(&name) || (sign == ':' && name_start == token.start && name.len() > 2 && name.starts_with("-u"))) {
            let value = text.value(index, if USER_OPTIONS.contains(&name) { after } else { name_start.saturating_add(2) }, false);
            return self.password(text.slice(value.content.0, value.content.1), value);
        }
        let kind = kind(name.rsplit([',', ';', '&', '{', '(']).next().unwrap_or(name));
        if kind == Name::Plain {
            return None;
        }
        let is_header = !is_quoted && (sign == ':' || name.to_ascii_lowercase().ends_with("authorization"));
        let first = if is_glued { Some(index) } else { text.after_space(index) };
        let Some(first) = first else {
            self.pending = Some(Pending::new(if is_header { Form::Several(kind) } else { Form::One(kind) }));
            return Some(token.end);
        };
        let from = if is_glued { after } else { text.tokens.get(first).map_or(after, |token| token.start) };
        if is_header {
            let end = self.end_of_header(text, index, is_glued.then_some((first, from)));
            return self.mask_up_to(text, kind, (from, end), is_glued && sign == ':');
        }
        let is_quote = text.tokens.get(first).is_some_and(|token| token.quote.is_some());
        let is_alone = name_start == token.start && after.saturating_sub(1) == token.start;
        if !(is_glued || is_quoted || is_quote || is_alone) {
            return None;
        }
        let is_setting = sign == '=' && name_start == 0 && !self.is_command;
        let is_option_alone = !self.is_line && index == 0 && (text.given.starts_with('-') || is_setting) && is_glued;
        let value = if is_option_alone {
            Value { content: (from, text.given.len()), end: text.given.len() }
        } else {
            part_of_connection(text.given, text.slice(name_start, after), from).unwrap_or_else(|| text.value(first, from, is_quoted))
        };
        let content = text.slice(value.content.0, value.content.1);
        if is_scheme(content) && !is_quoted && !is_quote {
            self.pending = Some(Pending::new(Form::One(kind)));
            return self.value(text.given, value);
        }
        if (is_option(content) && !is_glued) || !holds_key(kind, content) {
            return None;
        }
        self.mask(value.content);
        Some(value.end)
    }

    fn end_of_header(&self, text: &Text, index: usize, glued: Option<(usize, usize)>) -> usize {
        let whole = text.given.len();
        if self.is_line {
            return whole;
        }
        if let Some(end) = text.enclosing_end(index) {
            return end;
        }
        if !self.is_command || index == 0 {
            return whole;
        }
        match glued {
            Some((first, from)) => text.value(first, from, false).end,
            None => text.tokens.iter().skip(index).find(|token| matches!(text.slice(token.start, token.end), "&&" | "||" | "|")).map_or(whole, |token| token.start),
        }
    }

    fn mask_up_to(&mut self, text: &Text, name: Name, (from, end): Span, may_be_tag: bool) -> Option<usize> {
        let value = text.slice(from, end);
        let start = from.saturating_add(value.len().saturating_sub(value.trim_start().len()));
        let value = value.trim();
        if (may_be_tag && is_tag(name, value)) || !holds_key(name, value) {
            return None;
        }
        self.mask((start, start.saturating_add(value.len())));
        Some(end)
    }

    fn bearer(&mut self, text: &Text, index: usize) -> Option<usize> {
        let Some(first) = text.after_space(index) else {
            self.pending = Some(Pending::new(Form::Several(Name::Key)));
            return None;
        };
        let quoted = text.enclosing_end(index).filter(|end| self.is_line && text.begins_quote(index) && *end < text.given.len());
        let from = text.tokens.get(first)?.start;
        let end = quoted.unwrap_or_else(|| self.end_of_header(text, index, None));
        if from < end { self.mask_up_to(text, Name::Key, (from, end), false) } else { None }
    }

    fn option(&mut self, text: &Text, index: usize) {
        let Some(token) = text.tokens.get(index) else { return };
        if text.tokens.get(index.saturating_add(1)).is_some_and(|next| !next.is_space && !text.ends_quote(index.saturating_add(1))) {
            return;
        }
        let word = text.slice(token.start, token.end);
        let form = if !word.starts_with('-') || SWITCHES.iter().any(|start| word.starts_with(start)) {
            return;
        } else if USER_OPTIONS.contains(&word) {
            Form::User
        } else if self.takes_password && word.starts_with("-p") && !word.starts_with("--") {
            match word.len() {
                2 => Form::One(Name::Password),
                _ => return self.mask((token.start.saturating_add(2), token.end)),
            }
        } else {
            match kind(word) {
                Name::Plain => return,
                name => Form::One(name),
            }
        };
        self.pending = Some(Pending::new(form));
    }

    fn standalone(&mut self, text: &Text) {
        let mut found = Vec::new();
        private_keys(text.given, &mut found);
        for token in text.tokens.iter().filter(|token| !token.is_space && token.quote.is_none()) {
            let word = text.slice(token.start, token.address);
            self.takes_password |= PASSWORD_PROGRAMS.contains(&word.rsplit('/').next().unwrap_or(word));
            let (place, value) = word.split_once('=').map_or((self.names_place, word), |(name, value)| (names_a_place(name), value));
            if !place.is_some_and(|place| place.fits(value)) {
                pieces::pieces(word, token.start, |span| found.push(span));
            }
            self.names_place = names_a_place(word);
            if token.address < token.end {
                address::keys_in(text.slice(token.address, token.end), token.address, &mut found);
            } else if let Some((start, end)) = user_with_password(word) {
                found.push((start.saturating_add(token.start), end.saturating_add(token.start)));
            }
        }
        found.into_iter().for_each(|span| self.mask(span));
    }
}

struct Named<'a> {
    name: &'a str,
    is_quoted: bool,
    sign: char,
    name_start: usize,
    after: usize,
}

fn part_of_connection(text: &str, name: &str, from: usize) -> Option<Value> {
    if !name.contains(';') || text.len() > MAXIMUM_CONNECTION {
        return None;
    }
    let is_connection = text.split(';').filter_map(|part| part.split_once('=')).any(|(name, _)| CONNECTION_NAMES.iter().any(|known| name.trim().eq_ignore_ascii_case(known)));
    let rest = text.get(from..).filter(|rest| is_connection && !rest.starts_with(['"', '\'']))?;
    let end = from.saturating_add(rest.find([';', '"', '\'']).unwrap_or(rest.len()));
    Some(Value { content: (from, end), end })
}

fn is_header_name(text: &str) -> bool {
    text.starts_with(|c: char| c.is_ascii_alphabetic()) && text.len() <= MAXIMUM_NAME && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_option(text: &str) -> bool {
    let name = text.split_once('=').map_or(text, |(name, _)| name);
    let letters = name.strip_prefix("--").or_else(|| name.strip_prefix('-')).unwrap_or("");
    letters.starts_with(|c: char| c.is_ascii_alphabetic()) && letters.bytes().all(|b| b.is_ascii_alphabetic() || b == b'-')
}

fn user_with_password(word: &str) -> Option<Span> {
    let at = word.rfind('@')?;
    let start = word.find(['=', ':']).filter(|place| word.get(*place..).is_some_and(|rest| rest.starts_with('='))).map_or(0, |place| place.saturating_add(1));
    let (user, password) = word.get(start..at)?.split_once(':')?;
    let host = word.get(at..)?.strip_prefix('@')?;
    let is_address = host.split([':', '/']).next().is_some_and(|host| host.split('.').count() == 4);
    let is_package = PACKAGE_SOURCES.contains(&user) || user.contains('/') || host.starts_with("sha256:") || (is_version(host) && !is_address);
    let is_host = host.starts_with(|c: char| c.is_alphanumeric() || c == '[');
    let is_key = is_host && !is_package && !password.is_empty() && !is_reference(word.get(start..at)?);
    is_key.then_some((start, at))
}

fn private_keys(text: &str, found: &mut Vec<Span>) {
    let mut from = 0usize;
    while let Some(start) = text.get(from..).and_then(|rest| rest.find("-----BEGIN ")).map(|at| at.saturating_add(from)) {
        let rest = text.get(start..).unwrap_or("");
        let length = rest.find("-----END ").and_then(|end| {
            let after = end.saturating_add("-----END ".len());
            rest.get(after..)?.find("-----").map(|close| close.saturating_add(after).saturating_add(5))
        });
        from = length.map_or(text.len(), |length| length.saturating_add(start));
        found.push((start, from));
    }
}

fn replaced(text: &str, mut spans: Vec<Span>) -> String {
    spans.sort_unstable();
    let (mut out, mut done, mut masked) = (String::new(), 0usize, None);
    for (start, end) in spans {
        if masked.is_none_or(|last| start > last) {
            out.push_str(text.get(done..start).unwrap_or(""));
            out.push_str(MASK);
        }
        done = done.max(end);
        masked = Some(done);
    }
    out.push_str(text.get(done..).unwrap_or(""));
    out
}

#[cfg(test)]
mod tests;
