
use crate::address::{Ip, Range};
use crate::blocked::{plain_kind, CIDR, DOMAIN, HOST, IP};
use crate::dns::{is_space, is_valid_name, lowered, normalize};
use crate::names::Names;
use crate::plain::is_control;
use std::borrow::Cow;
use std::collections::HashSet;

pub const URL: u8 = 4;
const LONGEST_LINE: usize = 4_096;
const LONGEST_URL: usize = 2_048;
const HEADER_LINES: usize = 40;
const HOUR: f64 = 3_600.0;
const DAY: f64 = 86_400.0;

const HOSTS_TARGETS: [&str; 10] =
    ["0.0.0.0", "127.0.0.1", "255.255.255.255", "::", "::1", "fe80::1%lo0", "ff00::0", "ff02::1", "ff02::2", "ff02::3"];
const LOCAL_NAMES: [&str; 12] = [
    "0.0.0.0", "broadcasthost", "local", "localhost", "localhost.localdomain", "ip6-allhosts", "ip6-allnodes", "ip6-allrouters", "ip6-localhost",
    "ip6-localnet", "ip6-loopback", "ip6-mcastprefix",
];

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Report {
    pub rejected: u64,
    pub duplicates: u64,
    pub interval: f64,
    pub is_over_limit: bool,
    pub foreign_urls: u64,
}

enum Line<'a> {
    Nothing,
    Refused,
    Names(Vec<Cow<'a, str>>),
}

pub fn read(bytes: &[u8], maximum: usize, column: Option<usize>, names: &mut Names) -> Report {
    let text = String::from_utf8_lossy(bytes);
    let mut report = Report { interval: interval(&text).unwrap_or(0.0), ..Report::default() };
    let mut known = HashSet::new();
    for line in Lines(&text).filter(|line| !line.is_empty()) {
        if line.len() > LONGEST_LINE {
            report.rejected = report.rejected.saturating_add(1);
            continue;
        }
        let mut is_refused = false;
        match column.map_or_else(|| list_line(line), |column| feed_line(line, column)) {
            Line::Nothing => {}
            Line::Refused => is_refused = true,
            Line::Names(found) => {
                for name in found {
                    let Some((kind, text)) = own_entry(name).filter(|(kind, text)| *kind != URL || text.len() <= LONGEST_URL) else {
                        is_refused = true;
                        continue;
                    };
                    if known.contains(&text) {
                        report.duplicates = report.duplicates.saturating_add(1);
                    } else if names.len() >= maximum {
                        report.is_over_limit = true;
                        return report;
                    } else {
                        names.add(text.as_bytes(), kind);
                        report.foreign_urls = report.foreign_urls.saturating_add((kind == URL && !text.is_ascii()).into());
                        known.insert(text);
                    }
                }
            }
        }
        report.rejected = report.rejected.saturating_add(is_refused.into());
    }
    names.shrink();
    report
}

struct Lines<'a>(&'a str);

impl<'a> Iterator for Lines<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<&'a str> {
        if self.0.is_empty() {
            return None;
        }
        let is_break = |c| matches!(c, '\n'..='\r' | '\u{85}' | '\u{2028}' | '\u{2029}');
        let Some((line, rest)) = self.0.find(is_break).and_then(|at| self.0.split_at_checked(at)) else {
            return Some(std::mem::take(&mut self.0));
        };
        let mut after = rest.chars();
        if after.next() == Some('\r') && after.as_str().starts_with('\n') {
            after.next();
        }
        self.0 = after.as_str();
        Some(line)
    }
}

fn feed_line(line: &str, column: usize) -> Line<'_> {
    let Some(field) = line.split(',').nth(column) else { return Line::Refused };
    let value = field.trim_matches(is_space).trim_matches('"');
    if value.is_empty() || value.starts_with('#') {
        Line::Nothing
    } else if value.contains('.') || value.contains("://") {
        Line::Names(vec![value.into()])
    } else {
        Line::Refused
    }
}

fn list_line(line: &str) -> Line<'_> {
    let mut fields = line.split([' ', '\t']).filter(|field| !field.is_empty()).peekable();
    if fields.peek().is_some_and(|first| first.starts_with(['!', '['])) {
        return Line::Nothing;
    }
    let mut fields = fields.take_while(|field| !field.starts_with('#'));
    let Some(first) = fields.next() else { return Line::Nothing };
    let rest: Vec<&str> = fields.collect();
    if first.contains('#') || rest.iter().any(|field| field.contains('#')) {
        return Line::Refused;
    }
    if rest.is_empty() {
        return Line::Names(vec![adblock_domain(first).map_or(first.into(), |domain| format!("*.{domain}").into())]);
    }
    if !HOSTS_TARGETS.contains(&first) {
        return Line::Refused;
    }
    let names: Vec<_> = rest.into_iter().filter(|name| !LOCAL_NAMES.contains(&lowered(name).as_str())).map(Cow::from).collect();
    if names.is_empty() { Line::Nothing } else { Line::Names(names) }
}

fn adblock_domain(field: &str) -> Option<&str> {
    let domain = field.strip_prefix("||")?.strip_suffix('^')?;
    (!domain.is_empty() && !domain.contains(['/', '^', '$', '*', '|'])).then_some(domain)
}

fn own_entry(text: Cow<'_, str>) -> Option<(u8, Cow<'_, str>)> {
    match text {
        Cow::Borrowed(text) => entry(text),
        Cow::Owned(text) => entry(&text).map(|(kind, text)| (kind, Cow::Owned(text.into_owned()))),
    }
}

pub fn entry(text: &str) -> Option<(u8, Cow<'_, str>)> {
    if let Some(kind) = plain_kind(text.as_bytes()) {
        return Some((kind, text.into()));
    }
    let line = lowered(text.trim_matches(is_space));
    let has_scheme = |name| line.strip_prefix(name).is_some_and(|rest| rest.starts_with("://") || rest.starts_with("s://"));
    let (kind, text) = if has_scheme("http") || has_scheme("hxxp") {
        let url = if line.starts_with("hxxp") { line.replace("hxxp", "http") } else { line };
        (URL, has_host(&url).then_some(url)?)
    } else if line.contains('/') {
        range_entry(&Range::read(&line)?)
    } else if let Some(address) = Ip::read(&line) {
        (IP, address.write())
    } else if let Some(domain) = line.strip_prefix("*.") {
        (DOMAIN, (is_valid_name(domain) && domain.contains('.')).then(|| format!("*.{}", normalize(domain)))?)
    } else {
        (HOST, is_valid_name(&line).then(|| normalize(&line))?)
    };
    Some((kind, text.into()))
}

pub fn range_entry(range: &Range) -> (u8, String) {
    let is_single = range.network.bytes().len().checked_mul(8) == Some(range.prefix.into());
    let network = range.network.write();
    if is_single { (IP, network) } else { (CIDR, format!("{network}/{}", range.prefix)) }
}

fn has_host(url: &str) -> bool {
    let Some((host, port)) = host_and_port(url) else { return false };
    let is_written = |c: char| !is_space(c) && !is_control(c) && c != char::REPLACEMENT_CHARACTER;
    let plain: String = host.chars().map(|c| if c.is_ascii() { c } else { 'x' }).collect();
    port.bytes().all(|digit| digit.is_ascii_digit()) && host.chars().all(is_written) && is_valid_name(&normalize(&plain))
}

pub fn server(url: &str) -> Option<String> {
    host_and_port(url).map(|(host, _)| host)
}

fn host_and_port(url: &str) -> Option<(String, &str)> {
    let (_, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let server = authority.rsplit_once('@').map_or(authority, |(_, server)| server);
    let (host, port) = server.split_once(':').unwrap_or((server, ""));
    Some((unescaped(host)?, port))
}

fn unescaped(text: &str) -> Option<String> {
    let mut parts = text.split('%');
    let mut bytes = parts.next()?.as_bytes().to_vec();
    for part in parts {
        let (code, rest) = part.split_at_checked(2).filter(|(code, _)| code.bytes().all(|digit| digit.is_ascii_hexdigit()))?;
        bytes.push(u8::from_str_radix(code, 16).ok()?);
        bytes.extend(rest.as_bytes());
    }
    String::from_utf8(bytes).ok()
}

fn interval(text: &str) -> Option<f64> {
    let header = Lines(text).take(HEADER_LINES).map(|line| line.trim_matches(is_space)).filter(|line| !line.is_empty());
    for line in header {
        let comment = lowered(line.strip_prefix(['#', '!', '['])?);
        if let Some((_, hint)) = comment.split_once("expires:") {
            return duration(hint);
        }
    }
    None
}

fn duration(hint: &str) -> Option<f64> {
    let mut number = None;
    for word in hint.split(' ').filter(|word| !word.is_empty()).take(4) {
        if number.is_none() {
            number = word.parse::<f64>().ok().filter(|number| number.is_finite() && *number > 0.0);
            if number.is_some() {
                continue;
            }
        }
        let is_punctuation = |c: char| if c.is_ascii() { c.is_ascii_punctuation() && !"$+<=>^`|~".contains(c) } else { !c.is_alphanumeric() };
        let unit = match word.trim_matches(is_punctuation) {
            "minute" | "minutes" => 60.0,
            "hour" | "hours" => HOUR,
            "day" | "days" => DAY,
            "week" | "weeks" => 7.0 * DAY,
            _ => continue,
        };
        return number.map(|number| (number * unit).clamp(HOUR, 7.0 * DAY));
    }
    None
}

pub fn is_web_page(bytes: &[u8]) -> bool {
    let head = bytes.get(..512).unwrap_or(bytes);
    let head = String::from_utf8_lossy(head.strip_prefix(b"\xef\xbb\xbf").unwrap_or(head)).to_lowercase();
    let head = head.trim_start();
    head.starts_with("<!doctype html") || head.starts_with("<html")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(text: &str, maximum: usize, column: Option<usize>) -> (Vec<String>, Report) {
        let mut names = Names::default();
        let report = read(text.as_bytes(), maximum, column, &mut names);
        let entries = (0..names.len()).filter_map(|i| names.get(i)).map(|(text, kind)| format!("{kind} {}", String::from_utf8_lossy(text)));
        (entries.collect(), report)
    }

    #[test]
    fn every_format_of_a_line() {
        let text = "[Adblock Plus 2.0]\n! note\r\n||Ads.example^\n||a.example^$third-party\n@@||b.example^\nshop.example##.ad\n\
            0.0.0.0 localhost one.example TWO.example # both\n127.0.0.1 localhost\n10.0.0.1 no.example\nplain.example\n*.wild.example.\n\
            10.1.2.3/8\n10.1.2.3/32\n::FFFF\n||a|b.example^\n||c.example|^\nHXXPS://bad.example/A?b\nhttp://\n  # comment\nplain.example\u{2028}żółw.example";
        let (entries, report) = list(text, 100, None);
        let expected = [
            "1 *.ads.example", "0 one.example", "0 two.example", "0 plain.example", "1 *.wild.example", "3 10.0.0.0/8", "2 10.1.2.3", "2 ::ffff",
            "4 https://bad.example/a?b",
        ];
        assert_eq!(entries, expected);
        assert_eq!(report, Report { rejected: 8, duplicates: 1, ..Report::default() });
    }

    #[test]
    fn a_feed_gives_one_column() {
        let (entries, report) = list("id,domain\n1, \"evil.example\" \n2\n3,#x\n4,http://a.example:80/", 9, Some(1));
        assert_eq!((entries, report.rejected), (vec!["0 evil.example".into(), "4 http://a.example:80/".into()], 2));
    }

    #[test]
    fn limits() {
        assert!(!list("a.example\nb.example\na.example", 2, None).1.is_over_limit);
        let (entries, report) = list("a.example\na.example\nb.example", 1, None);
        assert_eq!((entries.len(), report.duplicates, report.is_over_limit), (1, 1, true));
        let url = |length: usize| format!("http://a.example/{}", "x".repeat(length));
        assert_eq!(list(&url(2_031), 9, None).0.len(), 1);
        assert_eq!(list(&url(2_032), 9, None).1.rejected, 1);
        assert_eq!(list(&format!("0.0.0.0 a.example{}", " ".repeat(4_080)), 9, None).1.rejected, 1);
    }

    #[test]
    fn the_server_of_a_url() {
        for url in ["http://a.example", "http://u:p@v@a.example:/x", "http://a.example:99999?x@y", "http://%61.example#", "http://żółw.example/", "http://1/"] {
            assert!(has_host(url), "{url}");
        }
        for url in ["http://", "http://a b/", "http://a:8x/", "http://a:1:2/", "http://[::1]/", "http://-a/", "http://a..b/", "http://%zz.example/", "http://a\\b/"] {
            assert!(!has_host(url), "{url}");
        }
    }

    #[test]
    fn the_header_names_an_interval() {
        let hours = |text: &str| interval(text).map(|seconds| seconds / HOUR);
        for (text, expected) in [
            ("# Title: X\n# Expires: 8 hours\na.example", Some(8.0)), ("[Adblock]\r\n\r\n! EXPIRES: 4 days (update frequency)", Some(96.0)),
            ("# Expires: 5 minutes", Some(1.0)), ("# Expires: 30 days", Some(168.0)), ("a.example\n# Expires: 8 hours", None),
            ("# Expires: nan hours", None), ("# Expires: -3 days", None), ("# Expires: hours 3", None), ("# Expires: in about 2.5 hours,", Some(2.5)),
        ] {
            assert_eq!(hours(text), expected, "{text}");
        }
        assert_eq!(hours(&format!("{}# Expires: 8 hours", "#\r\n".repeat(39))), Some(8.0));
        assert_eq!(hours(&format!("{}# Expires: 8 hours", "#\r\n".repeat(40))), None);
    }

    #[test]
    fn a_web_page_is_no_list() {
        assert!(is_web_page(b"\xef\xbb\xbf \n<!DOCTYPE HTML>") && is_web_page(b"<html lang=x>"));
        assert!(!is_web_page(b"a.example <html>") && !is_web_page(b"") && !is_web_page(&[b" ".repeat(512), b"<html>".to_vec()].concat()));
    }
}
