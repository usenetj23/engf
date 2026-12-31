
use crate::access::is_named;
use crate::wire::{Reader, Text};
use std::collections::{HashMap, HashSet};

pub const CDHASH_BYTES: usize = 20;
pub type CodeHash = [u8; CDHASH_BYTES];

pub mod kind {
    pub const CODE_HASH: u8 = 0;
    pub const SIGNING_ID: u8 = 1;
    pub const TEAM: u8 = 2;
}

pub const SHA256_BYTES: usize = 32;
pub type FileHash = [u8; SHA256_BYTES];

pub mod question {
    pub const NONE: u8 = 0;
    pub const PROGRAM: u8 = 1;
    pub const SCRIPT: u8 = 2;
}

pub mod reason {
    pub const OFF: u8 = 0;
    pub const EXEMPT: u8 = 1;
    pub const NO_RULE: u8 = 2;
    pub const ALLOW_RULE: u8 = 3;
    pub const DENY_RULE: u8 = 4;
}

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
enum Key {
    Hash(CodeHash),
    Id(Text, Text),
    Team(Text),
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Rule {
    key: Key,
    allow: bool,
}

impl Rule {
    fn read(r: &mut Reader) -> Option<Option<Self>> {
        let kind = r.u8()?;
        let value = r.bytes()?;
        let team = r.optional(Reader::text)?;
        let allow = r.bool()?;
        let key = match kind {
            kind::CODE_HASH => code_hash(value).map(Key::Hash),
            kind::SIGNING_ID => team.filter(|team| !team.is_empty() && !value.is_empty()).map(|team| Key::Id(team, value.into())),
            kind::TEAM => (!value.is_empty()).then(|| Key::Team(value.into())),
            _ => return None,
        };
        Some(key.map(|key| Self { key, allow }))
    }
}

pub fn code_hash(text: &[u8]) -> Option<CodeHash> {
    hex::<CDHASH_BYTES>(text)
}

fn hex<const N: usize>(text: &[u8]) -> Option<[u8; N]> {
    if Some(text.len()) != N.checked_mul(2) {
        return None;
    }
    let mut hash = [0u8; N];
    let (pairs, _) = text.as_chunks::<2>();
    for (byte, pair) in hash.iter_mut().zip(pairs) {
        let digits = std::str::from_utf8(pair).ok()?;
        *byte = u8::from_str_radix(digits, 16).ok()?;
    }
    Some(hash)
}

pub struct Program<'a> {
    pub code_hash: Option<CodeHash>,
    pub signing_id: Option<&'a [u8]>,
    pub team_id: Option<&'a [u8]>,
    pub is_platform: bool,
    pub is_valid: bool,
    pub is_proven: bool,
}

impl Program<'_> {
    fn has_proven_name(&self) -> bool {
        self.is_platform || (self.is_valid && self.is_proven)
    }
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LaunchVerdict {
    pub denies: bool,
    pub reason: u8,
}

pub struct LaunchPolicy {
    blocks: bool,
    rules: HashMap<Key, bool>,
    asks: bool,
    allowed_programs: HashSet<CodeHash>,
    allowed_files: HashSet<(Text, FileHash)>,
    allowed_stamps: HashSet<(Text, Text)>,
    own_team: Option<Text>,
    own_id: Text,
}

enum Allowance {
    Program(CodeHash),
    File(Text, FileHash),
    Stamp(Text, Text),
}

impl Allowance {
    fn read(r: &mut Reader) -> Option<Option<Self>> {
        let kind = r.u8()?;
        let value = r.bytes()?;
        let hash = r.optional(Reader::bytes)?;
        Some(match kind {
            0 => code_hash(value).map(Self::Program),
            1 => hash.and_then(file_hash).filter(|_| value.first() == Some(&b'/')).map(|hash| Self::File(value.into(), hash)),
            2 => hash.filter(|stamp| !stamp.is_empty() && value.first() == Some(&b'/')).map(|stamp| Self::Stamp(value.into(), stamp.into())),
            _ => return None,
        })
    }
}

pub fn file_hash(text: &[u8]) -> Option<FileHash> {
    hex::<SHA256_BYTES>(text)
}

impl LaunchPolicy {
    pub fn read(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes);
        let blocks = r.bool()?;
        let listed = r.list(Rule::read)?;
        let asks = r.bool()?;
        let allowances = r.list(Allowance::read)?;
        let own_team = r.optional(Reader::text)?;
        let own_id = r.text()?;
        if !r.is_empty() {
            return None;
        }
        let mut rules = HashMap::new();
        for rule in listed.into_iter().flatten() {
            rules.entry(rule.key).or_insert(rule.allow);
        }
        let (mut allowed_programs, mut allowed_files, mut allowed_stamps) = (HashSet::new(), HashSet::new(), HashSet::new());
        for allowance in allowances.into_iter().flatten() {
            match allowance {
                Allowance::Program(hash) => allowed_programs.insert(hash),
                Allowance::File(path, hash) => allowed_files.insert((path, hash)),
                Allowance::Stamp(path, stamp) => allowed_stamps.insert((path, stamp)),
            };
        }
        Some(Self { blocks, rules, asks, allowed_programs, allowed_files, allowed_stamps, own_team, own_id })
    }

    fn is_own(&self, program: &Program) -> bool {
        program.has_proven_name()
            && self.own_team.is_some()
            && self.own_team.as_deref() == program.team_id
            && program.signing_id.is_some_and(|id| is_named(id, &self.own_id))
    }

    fn rule(&self, program: &Program) -> Option<bool> {
        let found = |key: Key, may_allow: bool| self.rules.get(&key).copied().filter(|allow| !allow || may_allow);
        if let Some(verdict) = program.code_hash.and_then(|hash| found(Key::Hash(hash), program.is_valid)) {
            return Some(verdict);
        }
        let team = program.team_id.filter(|team| !team.is_empty())?;
        if let Some(verdict) = program.signing_id.and_then(|id| found(Key::Id(team.into(), id.into()), program.has_proven_name())) {
            return Some(verdict);
        }
        found(Key::Team(team.into()), program.has_proven_name())
    }

    pub fn decide(&self, program: &Program) -> LaunchVerdict {
        let allowed = |reason| LaunchVerdict { denies: false, reason };
        if !self.blocks || self.rules.is_empty() {
            return allowed(reason::OFF);
        }
        if program.is_platform || self.is_own(program) {
            return allowed(reason::EXEMPT);
        }
        match self.rule(program) {
            Some(true) => allowed(reason::ALLOW_RULE),
            Some(false) => LaunchVerdict { denies: true, reason: reason::DENY_RULE },
            None => allowed(reason::NO_RULE),
        }
    }

    pub fn question(&self, program: &Program, has_script: bool) -> u8 {
        if !self.asks {
            return question::NONE;
        }
        if has_script {
            return question::SCRIPT;
        }
        let may_be_notarized = program.has_proven_name() && program.team_id.is_some_and(|team| !team.is_empty());
        if program.is_platform || self.is_own(program) || may_be_notarized || program.code_hash.is_some_and(|hash| self.allowed_programs.contains(&hash)) {
            return question::NONE;
        }
        question::PROGRAM
    }

    pub fn allows_file(&self, path: &[u8], hash: &FileHash) -> bool {
        self.allowed_files.contains(&(path.into(), *hash))
    }

    pub fn allows_stamp(&self, path: &[u8], stamp: &[u8]) -> bool {
        self.allowed_stamps.contains(&(path.into(), stamp.into()))
    }

    pub fn weakens(&self, old: &Self) -> bool {
        if (old.blocks && !self.blocks) || (old.asks && !self.asks) {
            return true;
        }
        if self.allowed_programs.iter().any(|hash| !old.allowed_programs.contains(hash)) || self.allowed_files.iter().any(|file| !old.allowed_files.contains(file))
            || self.allowed_stamps.iter().any(|file| !old.allowed_stamps.contains(file))
        {
            return true;
        }
        let denied_before = old.blocks && old.rules.iter().any(|(key, allow)| !allow && self.rules.get(key) != Some(&false));
        let new_exception = self.rules.iter().any(|(key, allow)| *allow && old.rules.get(key) != Some(&true));
        denied_before || new_exception
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::Writer;

    struct Listed<'a> {
        kind: u8,
        value: &'a [u8],
        team: Option<&'a [u8]>,
        allow: bool,
    }

    fn policy(blocks: bool, rules: &[Listed]) -> LaunchPolicy {
        let mut w = Writer::default();
        w.raw(&[u8::from(blocks)]);
        w.count(rules.len());
        for rule in rules {
            w.raw(&[rule.kind]);
            w.bytes(rule.value);
            w.raw(&[u8::from(rule.team.is_some())]);
            if let Some(team) = rule.team {
                w.bytes(team);
            }
            w.raw(&[u8::from(rule.allow)]);
        }
        w.raw(&[0]);
        w.count(0);
        w.raw(&[1]);
        w.bytes(b"OWNTEAM");
        w.bytes(b"io.example.engf.app");
        LaunchPolicy::read(&w.bytes).unwrap()
    }

    const HASH: &[u8] = b"00112233445566778899aabbccddeeff00112233";

    fn program<'a>(team: Option<&'a [u8]>, id: Option<&'a [u8]>) -> Program<'a> {
        Program { code_hash: code_hash(HASH), signing_id: id, team_id: team, is_platform: false, is_valid: true, is_proven: true }
    }

    #[test]
    fn the_most_specific_rule_decides() {
        let rules = [
            Listed { kind: kind::TEAM, value: b"T1", team: None, allow: false },
            Listed { kind: kind::SIGNING_ID, value: b"com.example.tool", team: Some(b"T1"), allow: true },
            Listed { kind: kind::CODE_HASH, value: HASH, team: None, allow: false },
        ];
        let blocking = policy(true, &rules);
        assert_eq!(blocking.decide(&program(Some(b"T1"), Some(b"com.example.tool"))), LaunchVerdict { denies: true, reason: reason::DENY_RULE });
        let other_build = Program { code_hash: None, ..program(Some(b"T1"), Some(b"com.example.tool")) };
        assert_eq!(blocking.decide(&other_build), LaunchVerdict { denies: false, reason: reason::ALLOW_RULE });
        let other_program = Program { code_hash: None, ..program(Some(b"T1"), Some(b"com.example.other")) };
        assert!(blocking.decide(&other_program).denies);
        let other_team = Program { code_hash: None, ..program(Some(b"T2"), Some(b"com.example.tool")) };
        assert_eq!(blocking.decide(&other_team).reason, reason::NO_RULE);
    }

    #[test]
    fn a_name_nobody_vouches_for_lets_nothing_start() {
        let rules = [
            Listed { kind: kind::SIGNING_ID, value: b"tool", team: Some(b"T1"), allow: true },
            Listed { kind: kind::TEAM, value: b"T1", team: None, allow: false },
            Listed { kind: kind::TEAM, value: b"OWNTEAM", team: None, allow: false },
            Listed { kind: kind::TEAM, value: b"T2", team: None, allow: true },
            Listed { kind: kind::CODE_HASH, value: HASH, team: None, allow: true },
        ];
        let policy = LaunchPolicy { asks: true, ..policy(true, &rules) };
        let decided = |team: &'static [u8], id: &'static [u8], is_proven| {
            let program = Program { code_hash: None, is_proven, ..program(Some(team), Some(id)) };
            (policy.decide(&program).reason, policy.question(&program, false))
        };
        for (team, id, honest, poser) in [
            (&b"T1"[..], &b"tool"[..], reason::ALLOW_RULE, reason::DENY_RULE),
            (b"T1", b"other", reason::DENY_RULE, reason::DENY_RULE),
            (b"T2", b"tool", reason::ALLOW_RULE, reason::NO_RULE),
            (b"OWNTEAM", b"io.example.engf.app", reason::EXEMPT, reason::DENY_RULE),
        ] {
            assert_eq!(decided(team, id, true), (honest, question::NONE));
            assert_eq!(decided(team, id, false), (poser, question::PROGRAM));
        }
        assert_eq!(policy.decide(&Program { is_proven: false, ..program(None, None) }).reason, reason::ALLOW_RULE);
    }

    #[test]
    fn apple_and_engf_always_start() {
        let all = [Listed { kind: kind::TEAM, value: b"OWNTEAM", team: None, allow: false }];
        let blocking = policy(true, &all);
        assert_eq!(blocking.decide(&program(Some(b"OWNTEAM"), Some(b"io.example.engf.app.endpoint"))).reason, reason::EXEMPT);
        assert!(blocking.decide(&program(Some(b"OWNTEAM"), Some(b"io.example.other"))).denies);
        let apple = Program { is_platform: true, ..program(None, Some(b"com.apple.ls")) };
        let hash = [Listed { kind: kind::CODE_HASH, value: HASH, team: None, allow: false }];
        assert_eq!(policy(true, &hash).decide(&apple).reason, reason::EXEMPT);
    }

    #[test]
    fn an_identifier_needs_its_team_and_an_exception_a_valid_signature() {
        let unsigned_id = [Listed { kind: kind::SIGNING_ID, value: b"com.example.tool", team: None, allow: false }];
        assert_eq!(policy(true, &unsigned_id).decide(&program(Some(b"T1"), Some(b"com.example.tool"))).reason, reason::OFF);
        let rules = [
            Listed { kind: kind::TEAM, value: b"T1", team: None, allow: false },
            Listed { kind: kind::SIGNING_ID, value: b"com.example.tool", team: Some(b"T1"), allow: true },
        ];
        let broken = Program { code_hash: None, is_valid: false, ..program(Some(b"T1"), Some(b"com.example.tool")) };
        assert!(policy(true, &rules).decide(&broken).denies);
    }

    #[test]
    fn off_or_without_rules_nothing_is_looked_up() {
        let rules = [Listed { kind: kind::CODE_HASH, value: HASH, team: None, allow: false }];
        assert_eq!(policy(false, &rules).decide(&program(None, None)).reason, reason::OFF);
        assert_eq!(policy(true, &[]).decide(&program(None, None)).reason, reason::OFF);
        assert!(policy(true, &rules).decide(&program(None, None)).denies);
    }

    #[test]
    fn within_a_kind_the_first_rule_counts() {
        let rules = [
            Listed { kind: kind::CODE_HASH, value: HASH, team: None, allow: false },
            Listed { kind: kind::CODE_HASH, value: b"00112233445566778899AABBCCDDEEFF00112233", team: None, allow: true },
        ];
        assert!(policy(true, &rules).decide(&program(None, None)).denies);
    }

    #[test]
    fn letting_more_start_is_a_weakening() {
        let deny = Listed { kind: kind::TEAM, value: b"T1", team: None, allow: false };
        let allow = Listed { kind: kind::SIGNING_ID, value: b"com.example.tool", team: Some(b"T1"), allow: true };
        let before = policy(true, &[Listed { ..deny }]);
        assert!(policy(false, &[Listed { ..deny }]).weakens(&before));
        assert!(policy(true, &[]).weakens(&before));
        assert!(policy(true, &[Listed { ..deny }, Listed { ..allow }]).weakens(&before));
        assert!(!policy(true, &[Listed { ..deny }, Listed { kind: kind::TEAM, value: b"T2", team: None, allow: false }]).weakens(&before));
        assert!(!before.weakens(&policy(false, &[])));
        assert!(!policy(false, &[]).weakens(&policy(false, &[Listed { ..deny }])));
    }

    type Allowed<'a> = (u8, &'a [u8], Option<&'a [u8]>);

    fn asking(allowances: &[Allowed]) -> LaunchPolicy {
        let mut w = Writer::default();
        w.raw(&[0]);
        w.count(0);
        w.raw(&[1]);
        w.count(allowances.len());
        for (kind, value, hash) in allowances {
            w.raw(&[*kind]);
            w.bytes(value);
            w.raw(&[u8::from(hash.is_some())]);
            if let Some(hash) = hash {
                w.bytes(hash);
            }
        }
        w.raw(&[0]);
        w.bytes(b"io.example.engf.app");
        LaunchPolicy::read(&w.bytes).unwrap()
    }

    const SHA: &[u8] = b"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    #[test]
    fn only_programs_that_cannot_be_notarized_and_scripts_are_asked_about() {
        let policy = asking(&[]);
        let ad_hoc = Program { team_id: None, ..program(None, Some(b"a.out")) };
        assert_eq!(policy.question(&ad_hoc, false), question::PROGRAM);
        assert_eq!(policy.question(&program(Some(b"T1"), Some(b"com.example.tool")), false), question::NONE);
        let broken = Program { is_valid: false, ..program(Some(b"T1"), Some(b"com.example.tool")) };
        assert_eq!(policy.question(&broken, false), question::PROGRAM);
        let shell = Program { is_platform: true, ..program(None, Some(b"com.apple.zsh")) };
        assert_eq!(policy.question(&shell, false), question::NONE);
        assert_eq!(policy.question(&shell, true), question::SCRIPT);
        assert_eq!(policy.question(&ad_hoc, false), question::PROGRAM);
        let off = policy_off();
        assert_eq!(off.question(&ad_hoc, true), question::NONE);
    }

    fn policy_off() -> LaunchPolicy {
        policy(false, &[])
    }

    #[test]
    fn what_the_user_allowed_starts_by_its_code_hash_or_its_path_and_contents() {
        let policy = asking(&[(0, HASH, None), (1, b"/Users/a/Downloads/x.sh", Some(SHA)), (1, b"relative.sh", Some(SHA))]);
        let ad_hoc = Program { team_id: None, ..program(None, None) };
        assert_eq!(policy.question(&ad_hoc, false), question::NONE);
        let other = Program { code_hash: None, ..ad_hoc };
        assert_eq!(policy.question(&other, false), question::PROGRAM);
        let sha = file_hash(SHA).unwrap();
        assert!(policy.allows_file(b"/Users/a/Downloads/x.sh", &sha));
        assert!(!policy.allows_file(b"/Users/a/Downloads/y.sh", &sha));
        assert!(!policy.allows_file(b"/Users/a/Downloads/x.sh", &[0; SHA256_BYTES]));
        assert!(!policy.allows_file(b"relative.sh", &sha));
        let stamped = asking(&[(2, b"/Volumes/share/x.sh", Some(b"16777220:42:1700000000.5:120")), (2, b"/x.sh", Some(b""))]);
        assert!(stamped.allows_stamp(b"/Volumes/share/x.sh", b"16777220:42:1700000000.5:120"));
        assert!(!stamped.allows_stamp(b"/Volumes/share/x.sh", b"16777220:42:1700000001.5:120"));
        assert!(!stamped.allows_stamp(b"/x.sh", b""));
        assert!(stamped.weakens(&asking(&[])));
    }

    #[test]
    fn allowing_a_download_or_no_longer_asking_is_a_weakening() {
        let none = asking(&[]);
        let one = asking(&[(0, HASH, None)]);
        assert!(one.weakens(&none));
        assert!(!none.weakens(&one));
        assert!(policy_off().weakens(&none));
        assert!(!none.weakens(&policy_off()));
    }

    #[test]
    fn broken_blocks_and_bad_values_are_refused() {
        assert!(LaunchPolicy::read(&[2]).is_none());
        assert!(code_hash(b"0011").is_none() && code_hash(b"zz112233445566778899aabbccddeeff00112233").is_none());
        let bad = [Listed { kind: kind::CODE_HASH, value: b"nothex", team: None, allow: false }];
        assert_eq!(policy(true, &bad).decide(&program(None, None)).reason, reason::OFF);
    }
}
