
use super::Severity;
use crate::address::Ip;
use crate::wire::Reader;
use std::collections::{HashMap, VecDeque};

const LOGIN_WINDOW: f64 = 600.0;
const MANY_LOGINS: i64 = 5;
const MOST_ADDRESSES: usize = 256;
const MOST_FAILURES: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Kind {
    LaunchItem,
    RemoteLogin,
    ScreenSharing,
    Malware,
    GatekeeperOverride,
    SignatureInvalid,
    Permission,
    Profile,
}

const KINDS: [Kind; 8] = [
    Kind::LaunchItem, Kind::RemoteLogin, Kind::ScreenSharing, Kind::Malware, Kind::GatekeeperOverride, Kind::SignatureInvalid, Kind::Permission, Kind::Profile,
];

pub struct Notice<'a> {
    kind: Kind,
    is_managed: bool,
    may_insert_code: bool,
    succeeded: bool,
    address: Option<&'a [u8]>,
    failures: i64,
}

impl<'a> Notice<'a> {
    pub fn read(r: &mut Reader<'a>) -> Option<Self> {
        Some(Self {
            kind: *KINDS.get(usize::from(r.u8()?))?, is_managed: r.bool()?, may_insert_code: r.bool()?, succeeded: r.bool()?,
            address: r.optional(Reader::bytes)?, failures: r.i64()?,
        })
    }

    pub fn severity(&self) -> Severity {
        let info_when = |is_expected| if is_expected { Severity::Info } else { Severity::Warning };
        match self.kind {
            Kind::LaunchItem => info_when(self.is_managed && !self.may_insert_code),
            Kind::RemoteLogin | Kind::ScreenSharing if self.succeeded => info_when(self.is_from_nearby()),
            Kind::RemoteLogin | Kind::ScreenSharing => info_when(self.failures < MANY_LOGINS),
            Kind::Malware => Severity::Critical,
            Kind::GatekeeperOverride | Kind::SignatureInvalid => Severity::Warning,
            Kind::Permission => info_when(!self.is_managed),
            Kind::Profile => info_when(self.is_managed),
        }
    }

    fn is_from_nearby(&self) -> bool {
        let address = self.address.and_then(|bytes| std::str::from_utf8(bytes).ok()).and_then(Ip::read);
        address.is_some_and(|ip| ip.is_local_network())
    }
}

#[derive(Default)]
pub struct Logins(HashMap<String, VecDeque<(f64, i64)>>);

impl Logins {
    pub fn record(&mut self, address: &str, at: f64, count: i64) -> i64 {
        let start = at - LOGIN_WINDOW;
        let last = |failures: &VecDeque<(f64, i64)>| failures.back().map_or(f64::NEG_INFINITY, |failure| failure.0);
        if self.0.len() >= MOST_ADDRESSES && !self.0.contains_key(address) {
            let oldest = self.0.iter().min_by(|a, b| last(a.1).total_cmp(&last(b.1)).then(a.0.cmp(b.0))).map(|(name, _)| name.clone());
            oldest.map(|name| self.0.remove(&name));
        }
        let failures = self.0.entry(address.into()).or_default();
        failures.retain(|failure| failure.0 > start);
        failures.push_back((at, count));
        let sum = failures.iter().fold(0i64, |sum, failure| sum.saturating_add(failure.1));
        if failures.len() > MOST_FAILURES {
            failures.pop_front();
        }
        sum
    }
}

pub struct LaunchItem<'a> {
    pub path: &'a str,
    pub libraries: Option<&'a str>,
    pub is_unreadable: bool,
}

#[derive(Debug, PartialEq)]
pub struct Judged {
    pub is_new: bool,
    pub remember: Option<String>,
}

impl LaunchItem<'_> {
    pub fn judge(&self, known: Option<&str>) -> Judged {
        let mut now = self.path.to_owned();
        if let Some(libraries) = self.libraries {
            now.push_str("\nDYLD_INSERT_LIBRARIES=");
            now.push_str(libraries);
        } else if self.is_unreadable {
            now.push_str("\nenvironment unreadable");
        }
        if known == Some(now.as_str()) {
            return Judged { is_new: false, remember: None };
        }
        let is_plain = self.libraries.is_none() && !self.is_unreadable;
        let had_more = known.and_then(|known| known.strip_prefix(self.path)).is_some_and(|rest| rest.starts_with('\n'));
        Judged { is_new: !(is_plain && had_more), remember: Some(now) }
    }
}

pub struct OwnSignature<'a> {
    pub team: Option<&'a str>,
    pub is_app_valid: bool,
    pub filter: Option<(bool, Option<&'a str>)>,
    pub running_version: Option<&'a str>,
    pub expected_version: &'a str,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Problem {
    AppSignature,
    FilterSignature,
    Team,
    Version,
}

impl OwnSignature<'_> {
    pub fn problems(&self) -> Option<Vec<Problem>> {
        let team = self.team.filter(|team| !team.is_empty())?;
        let mut found = Vec::new();
        if !self.is_app_valid {
            found.push(Problem::AppSignature);
        }
        if let Some((is_valid, filter_team)) = self.filter {
            if !is_valid {
                found.push(Problem::FilterSignature);
            }
            if filter_team != Some(team) {
                found.push(Problem::Team);
            }
        }
        if self.running_version.is_some_and(|running| running != self.expected_version) {
            found.push(Problem::Version);
        }
        Some(found)
    }
}

pub fn is_version_only(problems: &[Problem]) -> bool {
    !problems.is_empty() && problems.iter().all(|problem| *problem == Problem::Version)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn notice(kind: Kind) -> Notice<'static> {
        Notice { kind, is_managed: false, may_insert_code: false, succeeded: true, address: None, failures: 0 }
    }

    #[test]
    fn severity_of_each_kind() {
        use Severity::{Critical, Info, Warning};
        let expected = [(Warning, Info), (Warning, Warning), (Warning, Warning), (Critical, Critical), (Warning, Warning), (Warning, Warning), (Info, Warning), (Warning, Info)];
        for (kind, severity) in KINDS.into_iter().zip(expected) {
            assert_eq!((notice(kind).severity(), Notice { is_managed: true, ..notice(kind) }.severity()), severity, "{kind:?}");
        }
        assert_eq!(Notice { is_managed: true, may_insert_code: true, ..notice(Kind::LaunchItem) }.severity(), Warning);
        for (address, severity) in [("192.168.1.4", Info), ("127.0.0.1", Info), ("::1", Info), ("fe80::1", Info), ("203.0.113.9", Warning), ("nas.lan", Warning)] {
            for kind in [Kind::RemoteLogin, Kind::ScreenSharing] {
                assert_eq!(Notice { address: Some(address.as_bytes()), ..notice(kind) }.severity(), severity, "{address}");
            }
        }
        for (failures, severity) in [(1, Info), (4, Info), (5, Warning)] {
            assert_eq!(Notice { succeeded: false, failures, address: Some(b"192.168.1.4"), ..notice(Kind::RemoteLogin) }.severity(), severity);
        }
    }

    #[test]
    fn failures_add_up_within_the_window() {
        let mut logins = Logins::default();
        assert_eq!((logins.record("a", 1_000.0, 4), logins.record("b", 1_000.0, 1), logins.record("a", 1_599.0, 1)), (4, 1, 5));
        assert_eq!((logins.record("a", 1_600.0, 1), logins.record("a", 1_600.5, i64::MAX)), (2, i64::MAX));
        for _ in 0..600 {
            logins.record("c", 5_000.0, 1);
        }
        assert_eq!((logins.record("c", 5_000.0, 1), logins.0.get("c").unwrap().len()), (257, 256));
    }

    #[test]
    fn many_addresses_do_not_make_one_that_goes_on_forgotten() {
        let mut logins = Logins::default();
        logins.record("old", 0.0, 1);
        logins.record("first", 900.0, 1);
        for number in 0..255 {
            logins.record(&number.to_string(), 1_000.0, 1);
        }
        assert!(logins.0.len() == 256 && !logins.0.contains_key("old") && logins.0.contains_key("first"));
        assert_eq!(logins.record("0", 1_001.0, 1), 2);
        assert!(logins.0.contains_key("first"), "a known one needs no room");
        logins.record("one more", 1_002.0, 1);
        assert!(logins.0.len() == 256 && !logins.0.contains_key("first") && logins.0.contains_key("0"));
    }

    #[test]
    fn a_launch_item_is_new_when_it_starts_something_else() {
        let judge = |path, libraries, is_unreadable, known| {
            let judged = LaunchItem { path, libraries, is_unreadable }.judge(known);
            (judged.is_new, judged.remember)
        };
        let some = |text: &str| Some(text.to_owned());
        assert_eq!(judge("/a", None, false, None), (true, some("/a")));
        assert_eq!(judge("/a", None, false, Some("/a")), (false, None));
        assert_eq!(judge("/b", None, false, Some("/a")), (true, some("/b")));
        let with = "/a\nDYLD_INSERT_LIBRARIES=/x";
        assert_eq!(judge("/a", Some("/x"), true, Some("/a")), (true, some(with)));
        assert_eq!(judge("/a", Some("/x"), false, Some(with)), (false, None));
        assert_eq!(judge("/a", Some("/y"), false, Some(with)).0, true);
        assert_eq!(judge("/a", None, true, Some(with)), (true, some("/a\nenvironment unreadable")));
        assert_eq!(judge("/a", None, false, Some(with)), (false, some("/a")));
        assert_eq!(judge("/", None, false, Some(with)).0, true, "another program whose path only begins alike");
    }

    #[test]
    fn own_signature() {
        use Problem::{AppSignature, FilterSignature, Team, Version};
        let good = || OwnSignature { team: Some("T"), is_app_valid: true, filter: Some((true, Some("T"))), running_version: Some("1"), expected_version: "1" };
        assert_eq!(good().problems(), Some(vec![]));
        assert_eq!(OwnSignature { filter: None, running_version: None, ..good() }.problems(), Some(vec![]));
        for team in [None, Some("")] {
            assert_eq!(OwnSignature { team, is_app_valid: false, ..good() }.problems(), None);
        }
        for team in [None, Some("U"), Some("")] {
            assert_eq!(OwnSignature { filter: Some((true, team)), ..good() }.problems(), Some(vec![Team]));
        }
        let all = OwnSignature { is_app_valid: false, filter: Some((false, None)), running_version: Some("2"), ..good() }.problems().unwrap();
        assert_eq!(all, [AppSignature, FilterSignature, Team, Version]);
        assert_eq!((is_version_only(&all), is_version_only(&[]), is_version_only(&[Version])), (false, false, true));
    }
}
