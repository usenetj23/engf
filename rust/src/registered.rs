
use std::collections::HashMap;

const TWO_LABEL_SUFFIXES: &[&str] = &[
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp", "ne.jp", "com.br", "com.cn",
    "com.hk", "com.sg", "com.tw", "co.in", "co.kr", "co.za", "com.mx", "com.vn",
];

const COUNTRY_SECOND_LEVELS: &[&str] = &[
    "co", "com", "net", "org", "gov", "edu", "ac", "mil", "or", "ne", "go", "gob", "nom", "sch", "info", "biz", "web",
    "int", "ltd", "plc", "me",
];

const SHARED: &[&str] = &[
    "github.io", "githubusercontent.com", "gitlab.io", "pages.dev", "workers.dev", "r2.dev", "web.app",
    "firebaseapp.com", "appspot.com", "run.app", "cloudfunctions.net", "netlify.app", "vercel.app", "herokuapp.com",
    "onrender.com", "fly.dev", "amazonaws.com", "cloudfront.net", "elasticbeanstalk.com", "awsapprunner.com",
    "azurewebsites.net", "azureedge.net", "windows.net", "cloudapp.net", "azure.com", "trafficmanager.net",
    "digitaloceanspaces.com", "ondigitalocean.app", "backblazeb2.com", "wasabisys.com", "blogspot.com",
    "wordpress.com", "tumblr.com", "wixsite.com", "weebly.com", "myshopify.com", "glitch.me", "repl.co", "replit.dev",
    "ngrok.io", "ngrok.app", "ngrok-free.app", "trycloudflare.com", "duckdns.org", "dyndns.org", "no-ip.org",
    "ddns.net", "hopto.org", "akamaihd.net", "akamaized.net", "fastly.net", "edgesuite.net", "edgekey.net",
    "b-cdn.net", "supabase.co", "translate.goog", "googleusercontent.com",
];

const EXACT: u8 = 1;
const WILDCARD: u8 = 2;
const EXCEPTION: u8 = 4;

#[derive(Default)]
pub struct PublicSuffixes {
    rules: HashMap<Box<[u8]>, u8>,
    count: usize,
}

fn last(host: &[u8], count: usize) -> &[u8] {
    let dot = host.iter().enumerate().rev().filter(|(_, byte)| **byte == b'.').nth(count.saturating_sub(1));
    dot.and_then(|(at, _)| host.get(at.saturating_add(1)..)).unwrap_or(host)
}

fn is_one_of(list: &[&str], name: &[u8]) -> bool {
    list.iter().any(|known| known.as_bytes() == name)
}

fn approximate(host: &[u8], labels: usize) -> &[u8] {
    if labels <= 2 {
        return host;
    }
    for count in [3, 2] {
        if is_one_of(SHARED, last(host, count)) {
            let below = count.saturating_add(1);
            return if labels > below { host } else { last(host, below) };
        }
    }
    let two = last(host, 2);
    let mut parts = two.split(|byte| *byte == b'.');
    let (second, top) = (parts.next().unwrap_or(&[]), parts.next().unwrap_or(&[]));
    let is_country = top.len() == 2 && is_one_of(COUNTRY_SECOND_LEVELS, second);
    if is_country || is_one_of(TWO_LABEL_SUFFIXES, two) { last(host, 3) } else { two }
}

impl PublicSuffixes {
    pub fn count(&self) -> usize {
        self.count
    }

    pub fn add(&mut self, line: &[u8]) -> bool {
        let Some(rule) = line.split(u8::is_ascii_whitespace).find(|part| !part.is_empty()).filter(|rule| !rule.starts_with(b"//")) else { return true };
        if !rule.is_ascii() {
            return false;
        }
        let (name, kind) = if let Some(name) = rule.strip_prefix(b"!") {
            (name, EXCEPTION)
        } else if let Some(name) = rule.strip_prefix(b"*.") {
            (name, WILDCARD)
        } else {
            (rule, EXACT)
        };
        if !name.is_empty() && !name.contains(&b'*') {
            let kinds = self.rules.entry(name.to_ascii_lowercase().into_boxed_slice()).or_insert(0);
            self.count = self.count.saturating_add(usize::from(*kinds & kind == 0));
            *kinds |= kind;
        }
        true
    }

    fn suffix(&self, host: &[u8], labels: usize) -> usize {
        for count in (1..=labels).rev() {
            let kinds = self.rules.get(last(host, count)).copied().unwrap_or(0);
            if kinds & EXCEPTION != 0 {
                return count.saturating_sub(1);
            }
            let is_under_wildcard = || count > 1 && self.rules.get(last(host, count.saturating_sub(1))).is_some_and(|kinds| kinds & WILDCARD != 0);
            if kinds & EXACT != 0 || is_under_wildcard() {
                return count;
            }
        }
        1
    }

    pub fn listed<'a>(&self, host: &'a [u8]) -> &'a [u8] {
        let labels = host.split(|byte| *byte == b'.').count();
        if host.split(|byte| *byte == b'.').any(<[u8]>::is_empty) { host } else { last(host, self.suffix(host, labels).saturating_add(1)) }
    }

    pub fn base<'a>(&self, host: &'a [u8]) -> &'a [u8] {
        let is_address = host.contains(&b':')
            || host.iter().all(|byte| byte.is_ascii_digit() || *byte == b'.') && std::str::from_utf8(host).is_ok_and(|text| text.parse::<std::net::Ipv4Addr>().is_ok());
        let labels = host.split(|byte| *byte == b'.').count();
        if is_address || host.split(|byte| *byte == b'.').any(<[u8]>::is_empty) {
            return host;
        }
        let approximate = approximate(host, labels);
        if self.rules.is_empty() {
            return approximate;
        }
        let listed = self.listed(host);
        if listed.len() > approximate.len() { listed } else { approximate }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(name: &[u8]) -> &str {
        std::str::from_utf8(name).unwrap_or("?")
    }

    #[test]
    fn follows_the_rules_of_the_list() {
        let mut list = PublicSuffixes::default();
        for line in ["// com", "com", "  ", "co.uk  a comment", "*.ck", "!www.ck", "GitHub.io", "a.*.b", "com"] {
            assert!(list.add(line.as_bytes()));
        }
        assert!(!list.add("公司.cn".as_bytes()));
        assert_eq!(list.count(), 5);
        for (host, found) in [("a.b.x.com", "x.com"), ("com", "com"), ("www.bbc.co.uk", "bbc.co.uk"), ("co.uk", "co.uk"), ("a.shop.any.ck", "shop.any.ck"),
                              ("a.www.ck", "www.ck"), ("cdn.user.github.io", "user.github.io"), ("a.b.unlisted", "b.unlisted"), ("a..com", "a..com"), ("", "")] {
            assert_eq!(text(list.listed(host.as_bytes())), found, "{host}");
        }
    }

    #[test]
    fn knows_the_most_common_without_a_list() {
        let none = PublicSuffixes::default();
        for (host, found) in [("a.b.example.com", "example.com"), ("a.b.example.co.uk", "example.co.uk"), ("x.gov.pl", "x.gov.pl"), ("1.2.3.4", "1.2.3.4"), ("1.2.3.4.5", "4.5"),
                              ("a.user.github.io", "a.user.github.io"), ("user.github.io", "user.github.io"), ("fe80::1", "fe80::1"), ("localhost", "localhost"), (".a.b.c", ".a.b.c")] {
            assert_eq!(text(none.base(host.as_bytes())), found, "{host}");
        }
    }
}
