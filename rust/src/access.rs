
use crate::autostart::INTERPRETERS;
use crate::guarded::Place;
use crate::secrets::Store;
use crate::wire::{Reader, Text};
use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Mode {
    Off,
    Monitor,
    Enforce,
}

impl Mode {
    fn read(r: &mut Reader) -> Option<Self> {
        match r.u8()? {
            0 => Some(Self::Off),
            1 => Some(Self::Monitor),
            2 => Some(Self::Enforce),
            _ => None,
        }
    }
}

const RUN_OTHER_USERS_COMMANDS: [&[u8]; 7] = [
    b"/usr/sbin/cron",
    b"/usr/libexec/atrun",
    b"/usr/sbin/sshd",
    b"/usr/libexec/sshd-session",
    b"/usr/libexec/sshd-keygen-wrapper",
    b"/usr/libexec/tftpd",
    b"/System/Library/CoreServices/RemoteManagement/screensharingd.bundle/Contents/MacOS/screensharingd",
];

pub fn is_apple_daemon(path: &[u8], is_platform: bool, by_launchd: bool, as_root: bool) -> bool {
    is_platform && by_launchd && as_root && !path.windows(5).any(|part| part == b".app/") && !RUN_OTHER_USERS_COMMANDS.contains(&path)
}

pub fn is_general_tool(path: &[u8]) -> bool {
    const FETCH: [&[u8]; 24] = [
        b"curl", b"wget", b"git", b"git-remote-http", b"git-remote-https", b"ssh", b"scp", b"sftp", b"rsync", b"rclone", b"nc", b"ncat", b"socat",
        b"aria2c", b"ffmpeg", b"yt-dlp", b"npm", b"npx", b"uv", b"uvx", b"pip", b"bun", b"deno", b"lua",
    ];
    let name = unversioned_name(path);
    runs_scripts(path) || FETCH.iter().any(|known| known.eq_ignore_ascii_case(name))
}

fn unversioned_name(path: &[u8]) -> &[u8] {
    let mut name = path.rsplit(|byte| *byte == b'/').next().unwrap_or_default();
    while let Some((b'0'..=b'9' | b'.' | b'-', rest)) = name.split_last() {
        name = rest;
    }
    name
}

fn runs_scripts(path: &[u8]) -> bool {
    const MORE: [&[u8]; 9] = [b"python", b"tclsh", b"wish", b"expect", b"awk", b"openssl", b"swift", b"java", b"jsc"];
    let name = unversioned_name(path);
    INTERPRETERS.iter().map(|known| known.as_bytes()).chain(MORE).any(|known| known.eq_ignore_ascii_case(name))
}

pub fn is_named(id: &[u8], name: &[u8]) -> bool {
    id.strip_prefix(name).is_some_and(|rest| rest.is_empty() || rest.first() == Some(&b'.'))
}

pub struct Responsible<'a> {
    path: &'a [u8],
    signing_id: Option<&'a [u8]>,
    team_id: Option<&'a [u8]>,
    is_platform: bool,
    by_launchd: bool,
    as_root: bool,
}

pub enum Responsibility<'a> {
    Itself,
    Other(Responsible<'a>),
    Unknown,
}

pub struct Process<'a> {
    pub path: &'a [u8],
    pub signing_id: Option<&'a [u8]>,
    pub team_id: Option<&'a [u8]>,
    pub is_platform: bool,
    pub is_hardened: bool,
    pub by_launchd: bool,
    pub as_root: bool,
    pub path_is_exact: bool,
    pub responsibility: Responsibility<'a>,
}

impl<'a> Process<'a> {
    pub fn read(bytes: &'a [u8]) -> Option<Self> {
        let mut r = Reader::new(bytes);
        let process = Self::take(&mut r)?;
        r.is_empty().then_some(process)
    }

    fn take(r: &mut Reader<'a>) -> Option<Self> {
        Some(Self {
            path: r.bytes()?,
            signing_id: r.optional(Reader::bytes)?,
            team_id: r.optional(Reader::bytes)?,
            is_platform: r.bool()?,
            is_hardened: r.bool()?,
            by_launchd: r.bool()?,
            as_root: r.bool()?,
            path_is_exact: r.bool()?,
            responsibility: match r.u8()? {
                0 => Responsibility::Itself,
                1 => Responsibility::Other(Responsible {
                    path: r.bytes()?,
                    signing_id: r.optional(Reader::bytes)?,
                    team_id: r.optional(Reader::bytes)?,
                    is_platform: r.bool()?,
                    by_launchd: r.bool()?,
                    as_root: r.bool()?,
                }),
                2 => Responsibility::Unknown,
                _ => return None,
            },
        })
    }

    pub(crate) fn is_apple_daemon(&self) -> bool {
        self.path_is_exact && is_apple_daemon(self.path, self.is_platform, self.by_launchd, self.as_root)
    }
}

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct Rule {
    signing_id: Option<Text>,
    team_id: Option<Text>,
    path: Option<Text>,
    allow: bool,
}

impl Rule {
    fn read(r: &mut Reader) -> Option<Self> {
        Some(Self { signing_id: r.optional(Reader::text)?, team_id: r.optional(Reader::text)?, path: r.optional(Reader::text)?, allow: r.bool()? })
    }

    pub fn matches(&self, process: &Process) -> bool {
        if self.signing_id.is_none() && self.team_id.is_none() && self.path.is_none() {
            return false;
        }
        if self.path.as_deref().is_some_and(|path| !process.path_is_exact || path != process.path) {
            return false;
        }
        if self.team_id.is_some() && self.team_id.as_deref() != process.team_id {
            return false;
        }
        if self.signing_id.is_some() && (self.signing_id.as_deref() != process.signing_id || (self.team_id.is_none() && !process.is_platform)) {
            return false;
        }
        !(self.allow && self.team_id.is_some() && self.path.is_none() && !process.is_platform && !process.is_hardened)
    }
}

fn applies(rule: &Rule, rules: &[Rule], listed: &[Rule]) -> bool {
    let Some(here) = rules.iter().position(|other| other == rule) else { return false };
    let place = listed.iter().position(|other| other == rule).unwrap_or(0);
    let ahead: HashSet<&Rule> = listed.iter().take(place).collect();
    rules.iter().take(here).all(|other| other.allow == rule.allow || ahead.contains(other))
}

pub fn applies_in(bytes: &[u8]) -> bool {
    let mut r = Reader::new(bytes);
    let (Some(rule), Some(rules), Some(listed)) = (Rule::read(&mut r), r.list(Rule::read), r.list(Rule::read)) else { return false };
    r.is_empty() && applies(&rule, &rules, &listed)
}

pub fn matches_in(bytes: &[u8]) -> bool {
    let mut r = Reader::new(bytes);
    let (Some(rule), Some(process)) = (Rule::read(&mut r), Process::take(&mut r)) else { return false };
    r.is_empty() && rule.matches(&process)
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Verdict {
    pub denies: bool,
    pub would_deny: bool,
    pub is_notable: bool,
    pub reason: u8,
}

pub mod reason {
    pub const OFF: u8 = 0;
    pub const USER_RULE: u8 = 1;
    pub const OWN_PROGRAM: u8 = 2;
    pub const PLATFORM_BINARY: u8 = 3;
    pub const UNKNOWN_PROGRAM: u8 = 4;
    pub const UNTRUSTED_LAUNCHER: u8 = 5;
}

pub struct Policy {
    capture: Mode,
    files: Mode,
    secrets: Mode,
    asks_after_secret: bool,
    rules: Vec<Rule>,
    secret_rules: Vec<Rule>,
    encryption: Mode,
    encryption_rules: Vec<Rule>,
    own_team: Option<Text>,
    own_id: Text,
}

impl Policy {
    pub fn read(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes);
        let policy = Self {
            capture: Mode::read(&mut r)?,
            files: Mode::read(&mut r)?,
            secrets: Mode::read(&mut r)?,
            asks_after_secret: r.bool()?,
            rules: r.list(Rule::read)?,
            secret_rules: r.list(Rule::read)?,
            encryption: Mode::read(&mut r)?,
            encryption_rules: r.list(Rule::read)?,
            own_team: r.optional(Reader::text)?,
            own_id: r.text()?,
        };
        r.is_empty().then_some(policy)
    }

    fn is_own(&self, signing_id: Option<&[u8]>, team_id: Option<&[u8]>) -> bool {
        self.own_team.is_some() && self.own_team.as_deref() == team_id && signing_id.is_some_and(|id| is_named(id, &self.own_id))
    }

    pub fn capture(&self, process: &Process) -> Verdict {
        let enforces = self.capture == Mode::Enforce;
        let allowed = |reason| Verdict { denies: false, would_deny: false, is_notable: false, reason };
        let refused = |reason| Verdict { denies: enforces, would_deny: !enforces, is_notable: true, reason };
        if self.capture == Mode::Off {
            return allowed(reason::OFF);
        }
        if let Some(rule) = self.rules.iter().find(|rule| rule.matches(process)) {
            return if rule.allow { allowed(reason::USER_RULE) } else { refused(reason::USER_RULE) };
        }
        if self.is_own(process.signing_id, process.team_id) {
            return allowed(reason::OWN_PROGRAM);
        }
        if !process.is_platform {
            return refused(reason::UNKNOWN_PROGRAM);
        }
        match &process.responsibility {
            Responsibility::Other(other) if self.is_own(other.signing_id, other.team_id) => allowed(reason::OWN_PROGRAM),
            Responsibility::Other(other) if process.as_root && is_apple_daemon(other.path, other.is_platform, other.by_launchd, other.as_root) => {
                allowed(reason::PLATFORM_BINARY)
            }
            Responsibility::Itself if process.is_apple_daemon() => allowed(reason::PLATFORM_BINARY),
            _ => refused(reason::UNTRUSTED_LAUNCHER),
        }
    }

    pub fn is_own_program(&self, process: &Process) -> bool {
        process.is_hardened && self.is_own(process.signing_id, process.team_id)
    }

    pub fn may_change(&self, place: Place, process: &Process) -> bool {
        if self.is_own_program(process) {
            return true;
        }
        if process.is_apple_daemon() {
            return true;
        }
        if place != Place::App {
            return false;
        }
        (process.is_platform && process.signing_id == Some(b"com.apple.finder")) || self.is_updater(process)
    }

    fn is_updater(&self, process: &Process) -> bool {
        let Some(id) = process.signing_id else { return false };
        self.own_team.is_some()
            && self.own_team.as_deref() == process.team_id
            && process.is_hardened
            && (id == b"Autoupdate" || id.starts_with(b"Autoupdate-") || id.starts_with(b"org.sparkle-project."))
    }

    pub fn may_read(&self, store: &Store, process: &Process) -> bool {
        if let Some(rule) = self.secret_rules.iter().find(|rule| rule.matches(process)) {
            return rule.allow;
        }
        if store.is_owned_by(process) || (process.is_hardened && self.is_own(process.signing_id, process.team_id)) {
            return true;
        }
        if !process.is_platform || !process.by_launchd || !process.path_is_exact {
            return false;
        }
        process.is_apple_daemon()
            || process.signing_id.is_some_and(|id| id == b"com.apple.mdworker" || id == b"com.apple.mdworker_shared" || id.starts_with(b"com.apple.XProtect"))
    }

    pub fn may_encrypt(&self, process: &Process) -> bool {
        if let Some(rule) = self.encryption_rules.iter().find(|rule| rule.matches(process)) {
            return rule.allow;
        }
        self.is_own_program(process) || (process.is_platform && !runs_scripts(process.path))
    }

    pub fn weakens(&self, old: &Self) -> bool {
        self.capture < old.capture
            || self.files < old.files
            || self.secrets < old.secrets
            || (old.asks_after_secret && !self.asks_after_secret)
            || lets_more(&self.rules, &old.rules)
            || lets_more(&self.secret_rules, &old.secret_rules)
            || self.encryption < old.encryption
            || lets_more(&self.encryption_rules, &old.encryption_rules)
    }
}

fn lets_more(new: &[Rule], old: &[Rule]) -> bool {
    let (after, before) = (places(new), places(old));
    if new.iter().any(|rule| rule.allow && !before.contains_key(rule)) || old.iter().any(|rule| !rule.allow && !after.contains_key(rule)) {
        return true;
    }
    before.iter().filter(|(rule, _)| !rule.allow).any(|(deny, deny_before)| {
        before.iter().filter(|(rule, _)| rule.allow).any(|(allow, allow_before)| match (after.get(deny), after.get(allow)) {
            (Some(deny_after), Some(allow_after)) => deny_before < allow_before && allow_after < deny_after,
            _ => false,
        })
    })
}

fn places(rules: &[Rule]) -> HashMap<&Rule, usize> {
    let mut first = HashMap::new();
    for (place, rule) in rules.iter().enumerate() {
        first.entry(rule).or_insert(place);
    }
    first
}

#[cfg(test)]
mod tests {
    use super::*;

    fn process<'a>(path: &'a [u8], id: Option<&'a [u8]>, team: Option<&'a [u8]>) -> Process<'a> {
        Process {
            path, signing_id: id, team_id: team, is_platform: false, is_hardened: true, by_launchd: false, as_root: false, path_is_exact: true,
            responsibility: Responsibility::Unknown,
        }
    }

    fn policy(mode: Mode) -> Policy {
        Policy {
            capture: mode, files: mode, secrets: mode, asks_after_secret: false, rules: vec![], secret_rules: vec![], encryption: mode,
            encryption_rules: vec![], own_team: Some(b"TEAM"[..].into()), own_id: b"app.engf"[..].into(),
        }
    }

    fn path_rule(path: &[u8], allow: bool) -> Rule {
        Rule { signing_id: None, team_id: None, path: Some(path.into()), allow }
    }

    #[test]
    fn only_engf_itself_is_engf() {
        let enforce = policy(Mode::Enforce);
        assert_eq!(enforce.capture(&process(b"/a", Some(b"app.engf.filter"), Some(b"TEAM"))).reason, reason::OWN_PROGRAM);
        for (id, team) in [(&b"app.engfx"[..], Some(&b"TEAM"[..])), (b"app.engf", Some(b"OTHER")), (b"app.engf", None)] {
            assert!(enforce.capture(&process(b"/a", Some(id), team)).denies);
        }
        let unsigned = Policy { own_team: None, ..policy(Mode::Enforce) };
        assert!(unsigned.capture(&process(b"/a", Some(b"app.engf"), None)).denies);
    }

    #[test]
    fn who_may_encrypt_many_files() {
        let mut policy = policy(Mode::Enforce);
        let apple = |path| Process { is_platform: true, ..process(path, Some(b"com.apple.x"), None) };
        assert!(policy.may_encrypt(&apple(b"/usr/bin/zip")) && !policy.may_encrypt(&apple(b"/usr/bin/perl")));
        for path in [&b"/usr/bin/perl5.34"[..], b"/usr/bin/tclsh8.5", b"/usr/bin/expect", b"/Library/x/Python", b"/usr/bin/python3", b"/bin/sh"] {
            assert!(!policy.may_encrypt(&apple(path)));
        }
        assert!(policy.may_encrypt(&process(b"/a", Some(b"app.engf"), Some(b"TEAM"))));
        let vault = process(b"/Applications/Vault", Some(b"org.vault"), Some(b"VAULT"));
        assert!(!policy.may_encrypt(&vault));
        let before = self::policy(Mode::Enforce);
        policy.encryption_rules = vec![path_rule(b"/Applications/Vault", true)];
        assert!(policy.may_encrypt(&vault) && policy.weakens(&before) && !before.weakens(&policy));
        assert!(Policy { encryption: Mode::Monitor, ..self::policy(Mode::Enforce) }.weakens(&before));
    }

    #[test]
    fn daemons_that_run_commands_of_users_do_not_vouch() {
        assert!(is_apple_daemon(b"/usr/libexec/airportd", true, true, true));
        for path in RUN_OTHER_USERS_COMMANDS {
            assert!(!is_apple_daemon(path, true, true, true));
        }
        assert!(!is_apple_daemon(b"/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", true, true, true));
        assert!(!is_apple_daemon(b"/usr/libexec/airportd", true, true, false));
    }

    #[test]
    fn an_allow_moved_ahead_of_a_deny_lets_more_through() {
        let (allow, deny) = (path_rule(b"/a", true), path_rule(b"/a", false));
        assert!(lets_more(&[allow.clone(), deny.clone()], &[deny.clone(), allow.clone()]));
        assert!(!lets_more(&[deny.clone(), allow.clone()], &[allow.clone(), deny.clone()]));
        assert!(lets_more(&[], std::slice::from_ref(&deny)));
        assert!(!applies(&allow, &[deny.clone(), allow.clone()], &[allow.clone(), deny.clone()]));
        assert!(applies(&allow, &[deny.clone(), allow.clone()], &[deny, allow.clone()]));
    }

    #[test]
    fn a_broken_block_is_refused() {
        assert!(Policy::read(&[3, 0, 0, 0]).is_none());
        assert!(Process::read(&[0, 0, 0, 0]).is_none());
        assert!(!applies_in(&[1]) && !matches_in(&[1]));
    }

    #[test]
    fn general_tools_by_name() {
        for tool in ["/a/git", "/a/python3.12", "/a/Python", "/a/lua5.4", "/a/pip3", "/a/java", "/a/git-remote-https", "curl"] {
            assert!(is_general_tool(tool.as_bytes()), "{tool}");
        }
        for part in ["/a/Editor", "/a/git-helper", "/git/part", "/a/", "", "/a/3.12"] {
            assert!(!is_general_tool(part.as_bytes()), "{part}");
        }
    }
}
