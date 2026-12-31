
use crate::address::{Ip, Range};
use crate::blocked::{CIDR, IP};
use crate::blocklist::URL;
use crate::names::Names;
use crate::wire::{Reader, Writer};
use std::collections::{HashMap, HashSet};

const ESSENTIAL: [&str; 24] = [
    "mdnsresponder", "mdnsresponderhelper", "configd", "airportd", "wifid", "eapolclient", "networkserviceproxy", "symptomsd", "nesessionmanager", "neagent",
    "nehelper", "racoon", "pppd", "trustd", "trustdfilehelper", "ocspd", "timed", "softwareupdated", "softwareupdate", "mobileassetd", "nsurlsessiond",
    "captiveagent", "syspolicyd", "kernel",
];
const OWN: &str = "io.github.usenetj23.engf";
const MOST_OF_IPV4: f64 = 1.0 / 3.0;
const MOST_OF_IPV6: f64 = 8.0 / 65_536.0;
const LOCAL: [&str; 13] = [
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "255.255.255.255", "::1",
    "fe80::/10", "fc00::/7", "ff00::/8",
];

#[derive(Debug)]
pub enum Program {
    Every,
    One { path: Option<String>, identifier: Option<String>, is_sealed: bool },
    Other,
}

#[derive(Debug)]
pub enum Server {
    All,
    Domain(String),
    Host(String),
    Range(Range),
    Other,
}

#[derive(Debug)]
pub struct Condition {
    program: Program,
    number: u32,
    server: Server,
    is_valid: bool,
}

#[derive(Clone, Copy, Debug, PartialEq)]
#[repr(u8)]
pub enum Verdict {
    Fine,
    TooBroad,
    TooMuchTogether,
}

fn is_essential(program: &Program) -> bool {
    let Program::One { path, identifier, is_sealed } = program else { return false };
    let name = match (path, identifier) {
        (Some(path), _) if *is_sealed => path.rsplit('/').find(|part| !part.is_empty()),
        (Some(_), _) => None,
        (None, Some(identifier)) if identifier.to_lowercase().starts_with("com.apple.") => identifier.rsplit('.').find(|part| !part.is_empty()),
        _ => None,
    };
    name.is_some_and(|name| {
        let name = name.to_lowercase();
        ESSENTIAL.contains(&name.as_str()) || name == "kernel_task"
    })
}

fn is_own(program: &Program) -> bool {
    let Program::One { path, identifier, .. } = program else { return false };
    let is_ours = |name: &str| name.strip_prefix(OWN).is_some_and(|rest| rest.is_empty() || rest.starts_with('.'));
    if identifier.as_ref().is_some_and(|name| is_ours(&name.to_lowercase())) {
        return true;
    }
    let path = path.as_deref().unwrap_or_default().to_lowercase();
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/').filter(|part| !matches!(*part, "" | ".")) {
        if part == ".." {
            parts.pop();
        } else {
            parts.push(part);
        }
    }
    match parts.as_slice() {
        ["applications", "engf.app", ..] => true,
        ["library", "systemextensions", rest @ ..] => rest.iter().any(|part| is_ours(part)),
        _ => false,
    }
}

struct Limits {
    local: Vec<Range>,
}

impl Limits {
    fn new() -> Self {
        Self { local: LOCAL.iter().filter_map(|text| Range::read(text)).collect() }
    }

    fn is_too_broad(&self, range: &Range) -> bool {
        let range = range.served();
        let least = if range.network.bytes().len() == 4 { 8 } else { 16 };
        range.prefix < least || self.local.iter().any(|local| local.contains(&range.network) || range.contains(&local.network))
    }

    fn is_broad_text(&self, text: &str) -> bool {
        Range::read(text).is_some_and(|range| self.is_too_broad(&range))
    }

    fn is_broad_entry(&self, kind: u8, text: &str, host: Option<&str>) -> bool {
        match kind {
            CIDR | IP => Range::read(text).is_none_or(|range| self.is_too_broad(&range)),
            URL => host.map(str::to_owned).or_else(|| crate::blocklist::server(text)).is_some_and(|host| self.is_broad_text(host.trim_end_matches('.'))),
            _ => false,
        }
    }

    fn is_broad_condition(&self, condition: &Condition) -> bool {
        if is_own(&condition.program) {
            return true;
        }
        is_limited(&condition.program)
            && match &condition.server {
                Server::All => true,
                Server::Domain(name) => !name.contains('.') || self.is_broad_text(name),
                Server::Host(name) => self.is_broad_text(name),
                Server::Range(range) => self.is_too_broad(range),
                Server::Other => false,
            }
    }
}

fn is_limited(program: &Program) -> bool {
    matches!(program, Program::Every) || is_essential(program)
}

fn cover_too_much(ranges: impl IntoIterator<Item = Range>) -> bool {
    let mut ranges: Vec<Range> = ranges.into_iter().map(|range| range.served()).collect();
    ranges.sort_unstable_by(|a, b| (a.network.bytes().len(), a.network.bytes(), a.prefix).cmp(&(b.network.bytes().len(), b.network.bytes(), b.prefix)));
    let (mut four, mut six) = (0.0, 0.0);
    let mut last: Option<Range> = None;
    for range in ranges {
        if last.is_some_and(|last| last.contains(&range.network)) {
            continue;
        }
        last = Some(range);
        let share = 0.5_f64.powi(i32::from(range.prefix));
        if range.network.bytes().len() == 4 { four += share } else { six += share }
    }
    four > MOST_OF_IPV4 || six > MOST_OF_IPV6
}

pub fn judge(conditions: &[Condition], entries: &Names, hosts: &HashMap<u32, String>) -> (Vec<Verdict>, Vec<Verdict>) {
    let limits = Limits::new();
    let verdict = |is_broad| if is_broad { Verdict::TooBroad } else { Verdict::Fine };
    let mut taken: Vec<Verdict> = conditions.iter().map(|condition| verdict(limits.is_broad_condition(condition))).collect();
    let all = || (0_u32..).zip((0..entries.len()).filter_map(|place| entries.get(place)));
    let mut listed: Vec<Verdict> = all()
        .map(|(place, (text, kind))| verdict(std::str::from_utf8(text).map_or(true, |text| limits.is_broad_entry(kind, text, hosts.get(&place).map(String::as_str)))))
        .collect();

    let program = |condition: &Condition| if matches!(condition.program, Program::Every) { None } else { Some(condition.number) };
    let range = |condition: &Condition| match condition.server {
        Server::Range(range) if is_limited(&condition.program) => Some(range),
        _ => None,
    };
    let mut ranges: HashMap<Option<u32>, Vec<Range>> = HashMap::new();
    for (condition, _) in conditions.iter().zip(&taken).filter(|(condition, verdict)| condition.is_valid && **verdict == Verdict::Fine) {
        if let Some(range) = range(condition) {
            ranges.entry(program(condition)).or_default().push(range);
        }
    }
    let of_list = all().zip(&listed).filter(|((_, (_, kind)), verdict)| *kind == CIDR && **verdict == Verdict::Fine);
    let of_list = of_list.filter_map(|((_, (text, _)), _)| Range::read(std::str::from_utf8(text).ok()?));
    ranges.entry(None).or_default().extend(of_list);
    let excessive: HashSet<Option<u32>> = ranges.into_iter().filter(|(_, ranges)| cover_too_much(ranges.iter().copied())).map(|(program, _)| program).collect();
    for (condition, verdict) in conditions.iter().zip(&mut taken).filter(|(_, verdict)| **verdict == Verdict::Fine) {
        if range(condition).is_some() && excessive.contains(&program(condition)) {
            *verdict = Verdict::TooMuchTogether;
        }
    }
    if excessive.contains(&None) {
        for ((_, (_, kind)), verdict) in all().zip(&mut listed).filter(|(_, verdict)| **verdict == Verdict::Fine) {
            if kind == CIDR {
                *verdict = Verdict::TooMuchTogether;
            }
        }
    }
    (taken, listed)
}

impl Condition {
    pub fn read(r: &mut Reader) -> Option<Self> {
        let number = r.u32()?;
        let program = match r.u8()? {
            0 => Program::Every,
            1 => Program::One { path: r.optional(|r| text(r))?, identifier: r.optional(|r| text(r))?, is_sealed: r.bool()? },
            _ => Program::Other,
        };
        let server = match r.u8()? {
            0 => Server::All,
            1 => Server::Domain(text(r)?),
            2 => Server::Host(text(r)?),
            3 => {
                let network = Ip::from_bytes(r.bytes()?)?;
                Server::Range(Range { network, prefix: r.u8()? })
            }
            _ => Server::Other,
        };
        Some(Self { program, number, server, is_valid: r.bool()? })
    }
}

fn text(r: &mut Reader) -> Option<String> {
    Some(String::from_utf8_lossy(r.bytes()?).into_owned())
}

pub fn answer(question: &[u8], entries: &Names) -> Option<Vec<u8>> {
    let mut r = Reader::new(question);
    let conditions = r.list(Condition::read)?;
    let hosts = r.list(|r| Some((r.u32()?, text(r)?)))?;
    let (taken, listed) = judge(&conditions, entries, &hosts.into_iter().collect());
    let mut w = Writer::default();
    taken.into_iter().chain(listed).for_each(|verdict| w.u8(verdict as u8));
    r.is_empty().then_some(w.bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn condition(program: Program, server: Server) -> Condition {
        Condition { program, number: 1, server, is_valid: true }
    }

    fn one(path: Option<&str>, identifier: Option<&str>, is_sealed: bool) -> Program {
        Program::One { path: path.map(str::to_owned), identifier: identifier.map(str::to_owned), is_sealed }
    }

    fn names(texts: &[&str]) -> Names {
        let mut names = Names::default();
        for text in texts {
            let (kind, text) = crate::blocklist::entry(text).unwrap();
            names.add(text.as_bytes(), kind);
        }
        names
    }

    fn of(program: Program, server: Server) -> Verdict {
        judge(&[condition(program, server)], &Names::default(), &HashMap::new()).0[0]
    }

    fn range(text: &str) -> Server {
        Server::Range(Range::read(text).unwrap())
    }

    #[test]
    fn engf_and_what_macos_needs_stay_reachable() {
        for program in [
            one(None, Some("io.github.usenetj23.engf"), false), one(None, Some("IO.github.usenetj23.eNGF.filter"), false), one(Some("/Applications/eNGF.app/Contents/MacOS/eNGF"), None, false),
            one(Some("/Applications/x/../..//Applications/tmp/.././eNGF.app"), None, false), one(Some("/Library/SystemExtensions/X/io.github.usenetj23.engf.filter.systemextension/a"), None, false),
        ] {
            assert_eq!(of(program, Server::Host("a.example".into())), Verdict::TooBroad);
        }
        for program in [
            one(None, Some("io.github.usenetj23.engfx"), false), one(Some("/Users/a/Applications/eNGF.app/x"), None, false), one(Some("/Library/SystemExtensions/X/other"), None, false),
            one(Some("/usr/sbin/mDNSResponder"), None, false), one(None, Some("com.apple.Safari"), false), one(None, Some("org.example.trustd"), false),
            one(Some("/tmp/x"), Some("com.apple.trustd"), false), Program::Other,
        ] {
            assert_eq!(of(program, Server::All), Verdict::Fine);
        }
        for program in [Program::Every, one(Some("/usr/sbin/mDNSResponder"), None, true), one(None, Some("com.apple.TrustD"), false), one(Some("/x/kernel_task"), None, true)] {
            assert_eq!(of(program, Server::All), Verdict::TooBroad);
        }
        assert_eq!(of(one(Some("/usr/libexec/trustd"), None, true), Server::Host("a.example".into())), Verdict::Fine);
    }

    #[test]
    fn a_server_may_be_no_large_part_of_the_internet() {
        for server in [
            Server::Domain("com".into()), Server::Domain("10.0.0.1".into()), Server::Host("192.168.1.1".into()), range("0.0.0.0/0"), range("4.0.0.0/7"), range("2000::/15"),
            range("192.168.1.1"), range("192.0.0.0/8"), range("64:ff9b::/96"), range("::/0"), range("64:ff9b::a00:1"), range("fe80::1"), range("255.255.255.255"),
        ] {
            assert_eq!(of(Program::Every, server), Verdict::TooBroad);
        }
        for server in [Server::Domain("a.example".into()), Server::Host("localhost".into()), range("11.0.0.0/8"), range("2a00::/16"), range("64:ff9b::808:808"), Server::Other] {
            assert_eq!(of(Program::Every, server), Verdict::Fine);
        }
    }

    #[test]
    fn a_page_of_the_router_is_the_router() {
        let texts = ["http://192.168.1.1/x", "https://u:p@10.0.0.1:80/", "http://192.168.1%2E1/", "http://bad.example/192.168.1.1", "bad.example", "8.8.4.4", "10.0.0.1", "*.a.example"];
        let list = |hosts: &[(u32, &str)]| judge(&[], &names(&texts), &hosts.iter().map(|(place, host)| (*place, (*host).to_owned())).collect()).1;
        let broad = |verdicts: Vec<Verdict>| verdicts.iter().map(|verdict| *verdict == Verdict::TooBroad).collect::<Vec<_>>();
        assert_eq!(broad(list(&[])), [true, true, true, false, false, false, true, false]);
        assert!(broad(list(&[(3, "192.168.1.1")]))[3], "as macOS writes it");
    }

    #[test]
    fn ranges_count_together() {
        let blocks = |first: u8, last: u8| (first..last).map(|number| format!("{number}.0.0.0/8")).collect::<Vec<_>>();
        let fits = |texts: &[String]| !cover_too_much(texts.iter().map(|text| Range::read(text).unwrap()));
        assert!(fits(&blocks(11, 96)) && !fits(&blocks(11, 97)));
        assert!(fits(&vec!["11.0.0.0/8".to_owned(); 200]) && fits(&[blocks(11, 96), vec!["11.1.0.0/16".to_owned()]].concat()));
        let six = |count: u32| (0..count).map(|number| format!("{:x}::/16", 0x2000 + number)).collect::<Vec<_>>();
        assert!(fits(&six(8)) && !fits(&six(9)));

        let texts = blocks(60, 97);
        let list = names(&texts.iter().map(String::as_str).collect::<Vec<_>>());
        let rules = |program: fn() -> Program, is_valid| -> Vec<Condition> {
            blocks(11, 60).iter().map(|text| Condition { is_valid, ..condition(program(), range(text)) }).collect()
        };
        let (taken, listed) = judge(&rules(|| Program::Every, true), &list, &HashMap::new());
        assert!(taken.iter().chain(&listed).all(|verdict| *verdict == Verdict::TooMuchTogether));
        let mut conditions = rules(|| Program::Every, true);
        conditions.push(condition(Program::Every, Server::Host("a.example".into())));
        let mut list_too = list.clone();
        list_too.add(b"a.example", crate::blocked::HOST);
        let (taken, listed) = judge(&conditions, &list_too, &HashMap::new());
        assert_eq!((taken.last(), listed.last(), listed[0]), (Some(&Verdict::Fine), Some(&Verdict::Fine), Verdict::TooMuchTogether));
        for conditions in [rules(|| Program::Every, false), rules(|| one(None, Some("com.apple.trustd"), false), true)] {
            let (taken, listed) = judge(&conditions, &list, &HashMap::new());
            assert!(taken.iter().chain(&listed).all(|verdict| *verdict == Verdict::Fine));
        }
    }

    #[test]
    fn a_question_that_is_not_whole_has_no_answer() {
        let mut w = Writer::default();
        w.count(1);
        w.raw(&7_u32.to_le_bytes());
        w.u8(1);
        w.optional_text(Some("/a"));
        w.optional_text(None::<&str>);
        w.flag(false);
        w.u8(3);
        w.bytes(&[11, 0, 0, 0]);
        w.u8(8);
        w.flag(true);
        w.count(1);
        w.raw(&0_u32.to_le_bytes());
        w.text("10.0.0.1");
        let list = names(&["http://a.example/"]);
        assert_eq!(answer(&w.bytes, &list), Some(vec![0, 1]));
        for end in 0..w.bytes.len() {
            assert_eq!(answer(&w.bytes[..end], &list), None, "{end}");
        }
        w.u8(0);
        assert_eq!(answer(&w.bytes, &list), None);
    }
}
