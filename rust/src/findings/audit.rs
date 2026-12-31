
use super::kinds::Kind;
use super::{plain, Finding, Severity};
use crate::address::Ip;
use crate::pcap::block::Block;
use crate::wire::Reader;
use std::collections::{BTreeMap, HashMap};

const FILTER: f64 = 30.0;
const NO_RULE: f64 = 15.0;
const INCOMING: f64 = 10.0;
const LISTS: f64 = 8.0;
const LOCK: f64 = 3.0;
const ANY_SERVER: f64 = 14.0;
const NOTHING_WAITS: f64 = 5.0;
const EXPOSURE_SCALE: f64 = 20.0;
const HEAVY_RULE: f64 = 6.0;

const KIND: f64 = 15.0;
const MOST_MINUS: f64 = 40.0;
const MOST_PLUS: f64 = 15.0;
const RISKY_HOST: f64 = 0.5;
const RISKY_HOSTS: f64 = 5.0;
const KIND_EXAMPLES: usize = 6;
const UNRESOLVED_SHOWN: usize = 50;
const MANY_UNRESOLVED: usize = 20;

const TOOL_FOLDERS: [&str; 6] = ["/bin/", "/usr/bin/", "/usr/local/", "/opt/", "/Library/Frameworks/", "/Users/"];
const LOCAL_ENDS: [&str; 9] = [".local", ".lan", ".home.arpa", ".internal", ".localhost", ".localdomain", ".corp", ".home", ".intranet"];


struct OpenRule<'a> {
    port: u8,
    who: u8,
    is_shared: bool,
    has_bundle: bool,
    path: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
#[repr(u8)]
enum Reason {
    Nothing,
    EveryProgram,
    Services,
    Several,
    Shared,
    Tool,
}

impl<'a> OpenRule<'a> {
    fn read(r: &mut Reader<'a>) -> Option<Self> {
        let rule = Self { port: r.u8()?, who: r.u8()?, is_shared: r.bool()?, has_bundle: r.bool()?, path: r.optional(plain)? };
        (rule.port < 3 && rule.who < 4).then_some(rule)
    }

    fn is_ordinary_web(&self) -> bool {
        let is_tool = !self.has_bundle && self.path.is_some_and(|path| TOOL_FOLDERS.iter().any(|folder| path.starts_with(folder)));
        !self.is_shared && !is_tool && (self.has_bundle || self.path.is_some())
    }

    fn weight(&self) -> Option<(f64, Reason)> {
        let is_web = self.port == 1;
        let port = match self.port {
            0 => 3.0,
            1 => 0.5,
            _ => 1.5,
        };
        Some(match self.who {
            0 => (port * 3.0, Reason::EveryProgram),
            1 => (port * 2.0, Reason::Services),
            2 => (port * 2.0, Reason::Several),
            _ if is_web && self.is_ordinary_web() => return None,
            _ if self.is_shared => (if is_web { port } else { port * 2.0 }, Reason::Shared),
            _ => (port, if is_web { Reason::Tool } else { Reason::Nothing }),
        })
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Alert,
    SilentAllow,
    SilentDeny,
}

struct Posture<'a> {
    is_on: bool,
    is_locked_down: bool,
    mode: Mode,
    denies_incoming: bool,
    lists: u32,
    outdated: u32,
    is_locked: bool,
    waiting: u32,
    syslog: Option<&'a str>,
    has_rules: bool,
    open_rules: Vec<OpenRule<'a>>,
}

impl<'a> Posture<'a> {
    fn read(r: &mut Reader<'a>) -> Option<Self> {
        Some(Self {
            is_on: r.bool()?, is_locked_down: r.bool()?, mode: *[Mode::Alert, Mode::SilentAllow, Mode::SilentDeny].get(usize::from(r.u8()?))?,
            denies_incoming: r.bool()?, lists: r.u32()?, outdated: r.u32()?, is_locked: r.bool()?, waiting: r.u32()?, syslog: r.optional(plain)?,
            has_rules: r.bool()?, open_rules: r.list(OpenRule::read)?,
        })
    }

    fn list_points(&self) -> f64 {
        if self.lists == 0 {
            return 0.0;
        }
        let (all, outdated) = (f64::from(self.lists), f64::from(self.outdated.min(self.lists)));
        ((if self.lists >= 3 { LISTS } else { 5.0 }) * (all - outdated / 2.0) / all).round()
    }

    fn points(&self, exposure: f64) -> [f64; 7] {
        if !self.is_on {
            return [0.0; 7];
        }
        let if_so = |is_so: bool, points: f64| if is_so { points } else { 0.0 };
        [
            FILTER,
            match self.mode {
                _ if self.is_locked_down => NO_RULE,
                Mode::SilentDeny => NO_RULE,
                Mode::Alert => 12.0,
                Mode::SilentAllow => 0.0,
            },
            if_so(self.is_locked_down || self.denies_incoming, INCOMING),
            self.list_points(),
            if_so(self.is_locked, LOCK),
            (ANY_SERVER * (-exposure / EXPOSURE_SCALE).exp()).round(),
            match self.waiting {
                0 => NOTHING_WAITS,
                1..=3 => 3.0,
                4..=9 => 1.0,
                _ => 0.0,
            },
        ]
    }
}

fn is_outside(host: &str) -> bool {
    let bare = host.trim_matches(['[', ']']);
    if let Some(address) = Ip::read(bare) {
        let mapped = address.bytes().strip_prefix(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff]).and_then(Ip::from_bytes);
        let address = mapped.unwrap_or(address);
        let is_shared = matches!(address.bytes(), [100, second, _, _] if second & 0xc0 == 64);
        return !address.is_local_network() && !is_shared;
    }
    let lower = bare.to_lowercase();
    let name = lower.trim_matches('.');
    name.contains('.') && !LOCAL_ENDS.iter().any(|end| name.ends_with(end))
}


struct Flow<'a> {
    program: &'a str,
    shown: &'a str,
    flags: u8,
    count: u32,
    refused: u32,
}

const OUTGOING: u8 = 1;
const LOCAL: u8 = 2;
const HAS_NAME: u8 = 4;
const WATCHED: u8 = 8;

impl<'a> Flow<'a> {
    fn read(r: &mut Reader<'a>) -> Option<Self> {
        Some(Self { program: plain(r)?, shown: plain(r)?, flags: r.u8()?, count: r.u32()?, refused: r.u32()? })
    }

    fn is(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }
}

fn factor(kind: Kind) -> (f64, u8) {
    match kind {
        Kind::Killchain | Kind::DnsCommand | Kind::CanaryTampered | Kind::HoneyPortProbe | Kind::ArpSpoof | Kind::WifiTwin | Kind::IdsMatch
        | Kind::ProtocolMismatch | Kind::SelfIntegrity | Kind::ChangedWhileClosed | Kind::McpServer | Kind::DualUse | Kind::BruteForce
        | Kind::ExfiltrationBurst | Kind::ThreatHit | Kind::DnsTunnel | Kind::MalwareFound | Kind::SecretReadThenConnected => (1.5, 1),
        Kind::MlAnomaly | Kind::Dga | Kind::Beacon | Kind::UploadSpike | Kind::WatchlistHit | Kind::NewHost | Kind::NewCountry | Kind::Cleartext
        | Kind::VolumeDeviation | Kind::FlowDrift | Kind::DnsLookupVolume | Kind::ConnectionBurst | Kind::ConnectionRate | Kind::DataUse
        | Kind::UnusualUpload | Kind::NewListeningPort | Kind::IndustrialProtocol | Kind::AiSpike | Kind::ShadowAi | Kind::UnattendedEgress
        | Kind::DirectDns | Kind::AppDoh | Kind::SinkholedName | Kind::PortScan | Kind::OutboundScan | Kind::WeakTls => (0.5, 2),
        Kind::SuspiciousPort | Kind::RepeatedBlock | Kind::Custom | Kind::LaunchItem | Kind::RemoteLogin | Kind::GatekeeperOverridden
        | Kind::SignatureInvalidated | Kind::PermissionGranted | Kind::ProfileAdded | Kind::OwnFilesTouched | Kind::SecretRead
        | Kind::AutostartChanged | Kind::TellingLaunch | Kind::FilesEncrypted | Kind::LaunchStopped | Kind::LaunchAsked | Kind::LaunchRuleAdded
        | Kind::PackageRegistryDirect => (1.0, 0),
    }
}

#[derive(Default)]
struct Refused<'a> {
    by_program: HashMap<&'a str, (u64, u64)>,
    by_host: HashMap<&'a str, (u64, u64)>,
}

impl<'a> Refused<'a> {
    fn of(flows: &[Flow<'a>]) -> Self {
        let mut all = Self::default();
        for flow in flows {
            for sums in [all.by_program.entry(flow.program), all.by_host.entry(flow.shown)] {
                let (count, refused) = sums.or_default();
                *count = count.saturating_add(u64::from(flow.count.max(1)));
                *refused = refused.saturating_add(u64::from(flow.refused));
            }
        }
        all
    }

    fn share(&self, finding: &Finding) -> f64 {
        if finding.kind == Kind::RepeatedBlock {
            return 1.0;
        }
        let program = finding.entity.strip_prefix("app:");
        let sums = match program {
            Some(program) => self.by_program.get(program),
            None if finding.kind.is_about_host() => self.by_host.get(finding.entity.as_str()),
            None => self.by_program.get(finding.entity.as_str()),
        };
        #[allow(clippy::cast_precision_loss)]
        sums.map_or(0.0, |(count, refused)| *refused as f64 / *count as f64)
    }
}

#[derive(Default)]
struct Tally {
    minus: f64,
    plus: f64,
    count: usize,
    blocked: usize,
    examples: Vec<usize>,
}

fn sum(values: impl Iterator<Item = f64>) -> f64 {
    values.fold(0.0, |sum, value| sum + value)
}

fn tenth(value: f64) -> f64 {
    (value * 10.0).round() / 10.0
}

const ADVICE: [u8; 14] = [0, 1, 1, 2, 2, 0, 2, 0, 0, 0, 1, 1, 2, 2];

pub fn audit(r: &mut Reader) -> Option<Block> {
    let posture = Posture::read(r)?;
    let findings = r.list(Finding::read)?;
    let flows = r.list(Flow::read)?;
    let mut out = Block::default();

    let weights: Vec<(usize, u8, f64, Reason)> =
        posture.open_rules.iter().enumerate().filter_map(|(place, rule)| rule.weight().map(|(weight, reason)| (place, rule.port, weight, reason))).collect();
    let points = posture.points(sum(weights.iter().map(|(_, _, weight, _)| *weight)));
    let protection: f64 = points.iter().sum();
    let most = [FILTER, NO_RULE, INCOMING, LISTS, LOCK, ANY_SERVER, NOTHING_WAITS];
    out.list(&points.into_iter().zip(most).collect::<Vec<_>>(), |out, (points, most)| {
        out.f64(*points);
        out.f64(*most);
    });
    out.flag(posture.syslog.is_some_and(is_outside));
    out.list(&weights, |out, (place, port, weight, reason)| {
        out.count(*place);
        out.u8(*port);
        out.f64(*weight);
        out.u8(*reason as u8);
    });

    let shares = Refused::of(&flows);
    let mut tallies: BTreeMap<Kind, Tally> = BTreeMap::new();
    let mut counts: BTreeMap<Kind, usize> = BTreeMap::new();
    for (place, finding) in findings.iter().enumerate() {
        let count = counts.entry(finding.kind).or_default();
        *count = count.saturating_add(1);
        let severity = match finding.severity {
            Severity::Critical => 8.0,
            Severity::Warning => 3.0,
            Severity::Info => continue,
        };
        let (weight, share) = (severity * factor(finding.kind).0, shares.share(finding));
        let tally = tallies.entry(finding.kind).or_default();
        tally.plus += weight * share;
        tally.minus += weight * (1.0 - share);
        tally.count = tally.count.saturating_add(1);
        tally.blocked = tally.blocked.saturating_add(usize::from(share >= 1.0));
        if tally.examples.len() < KIND_EXAMPLES {
            tally.examples.push(place);
        }
    }

    let hosts = |is_meant: &dyn Fn(&Flow) -> bool| {
        let mut found: BTreeMap<&str, usize> = BTreeMap::new();
        for (place, flow) in flows.iter().enumerate().filter(|(_, flow)| is_meant(flow)) {
            found.entry(flow.shown).or_insert(place);
        }
        found.into_values().collect::<Vec<_>>()
    };
    let risky = hosts(&|flow| flow.is(WATCHED) && !flow.is(LOCAL) && flow.count > flow.refused);
    let unresolved = hosts(&|flow| flow.is(OUTGOING) && !flow.is(LOCAL) && !flow.is(HAS_NAME) && !flow.shown.is_empty());

    #[allow(clippy::cast_precision_loss)]
    let risky_points = (risky.len() as f64 * RISKY_HOST).min(RISKY_HOSTS);
    let plus = sum(tallies.values().map(|tally| tally.plus.min(KIND)));
    let minus = sum(tallies.values().map(|tally| tally.minus.min(KIND))) + risky_points;
    let (counted_plus, counted_minus) = (plus.min(MOST_PLUS), minus.min(MOST_MINUS));
    let happened = counted_plus - counted_minus;

    out.list(&tallies.iter().collect::<Vec<_>>(), |out, (kind, tally)| {
        out.u8(**kind as u8);
        out.f64(tenth(tally.plus.min(KIND) - tally.minus.min(KIND)));
        out.u8(factor(**kind).1);
        out.count(tally.count);
        out.count(tally.blocked);
        out.list(&tally.examples, |out, place| out.count(*place));
    });
    out.list(&risky, |out, place| out.count(*place));
    for value in [risky_points, plus, counted_plus, minus, counted_minus, tenth(happened)] {
        out.f64(value);
    }
    for value in [(protection + happened).round().clamp(0.0, 100.0), protection, happened.round()] {
        out.f64(value);
    }

    let severe = |severity| findings.iter().filter(|finding| finding.severity == severity).count();
    out.count(severe(Severity::Critical));
    out.count(severe(Severity::Warning));
    out.count(tallies.values().map(|tally| tally.blocked).fold(0, usize::saturating_add));
    out.u64(flows.iter().map(|flow| u64::from(flow.refused)).fold(0, u64::saturating_add));
    out.list(&counts.iter().collect::<Vec<_>>(), |out, (kind, count)| {
        out.u8(**kind as u8);
        out.count(**count);
    });
    out.list(unresolved.get(..UNRESOLVED_SHOWN).unwrap_or(&unresolved), |out, place| out.count(*place));

    let is_raised = |kind| findings.iter().any(|finding| finding.kind == kind && finding.severity >= Severity::Warning);
    let (on, open) = (posture.is_on, posture.is_on && !posture.is_locked_down);
    let is_meant = [
        !on,
        open && posture.mode == Mode::SilentAllow,
        open && !posture.denies_incoming,
        on && posture.lists == 0,
        on && posture.outdated.min(posture.lists) > 0,
        on && weights.iter().any(|(_, _, weight, _)| *weight >= HEAVY_RULE),
        on && posture.waiting >= 4,
        counts.contains_key(&Kind::Cleartext),
        counts.contains_key(&Kind::DnsTunnel),
        is_raised(Kind::ThreatHit),
        is_raised(Kind::Beacon),
        !risky.is_empty(),
        !posture.has_rules,
        unresolved.len() > MANY_UNRESOLVED,
    ];
    let advice: Vec<(u8, u8)> = (0..).zip(ADVICE).zip(is_meant).filter(|(_, is_meant)| *is_meant).map(|(advice, _)| advice).collect();
    out.list(&advice, |out, (what, level)| {
        out.u8(*what);
        out.u8(*level);
    });
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::super::tests::finding;
    use super::*;
    use crate::wire::Writer;

    fn rule(port: u8, who: u8) -> OpenRule<'static> {
        OpenRule { port, who, is_shared: false, has_bundle: true, path: None }
    }

    fn strong() -> Posture<'static> {
        Posture {
            is_on: true, is_locked_down: false, mode: Mode::SilentDeny, denies_incoming: true, lists: 3, outdated: 0, is_locked: true, waiting: 0, syslog: None,
            has_rules: true, open_rules: Vec::new(),
        }
    }

    #[test]
    fn protection_adds_up_to_85() {
        let sum = |posture: &Posture, exposure| posture.points(exposure).iter().sum::<f64>();
        assert_eq!(strong().points(0.0), [30.0, 15.0, 10.0, 8.0, 3.0, 14.0, 5.0]);
        assert_eq!(sum(&Posture { is_on: false, ..strong() }, 0.0), 0.0);
        assert_eq!(sum(&Posture { mode: Mode::Alert, ..strong() }, 0.0), 82.0);
        let open = Posture { mode: Mode::SilentAllow, denies_incoming: false, is_locked: false, lists: 0, ..strong() };
        assert_eq!(sum(&open, 0.0), 49.0);
        assert_eq!(sum(&Posture { is_locked_down: true, ..open }, 0.0), 74.0);
        for (waiting, points) in [(0, 5.0), (1, 3.0), (3, 3.0), (4, 1.0), (9, 1.0), (10, 0.0)] {
            assert_eq!(Posture { waiting, ..strong() }.points(0.0)[6], points, "{waiting}");
        }
        assert_eq!((strong().points(20.0)[5], strong().points(1.0)[5]), (5.0, 13.0));
        for (lists, outdated, points) in [(1, 0, 5.0), (2, 0, 5.0), (2, 1, 4.0), (3, 0, 8.0), (3, 3, 4.0), (6, 1, 7.0), (1, 1, 3.0), (1, 9, 3.0)] {
            assert_eq!(Posture { lists, outdated, ..strong() }.list_points(), points, "{lists} {outdated}");
        }
    }

    #[test]
    fn a_rule_for_any_server_weighs_by_port_and_program() {
        for (port, who, weight, reason) in [
            (0, 0, 9.0, Reason::EveryProgram), (1, 0, 1.5, Reason::EveryProgram), (2, 0, 4.5, Reason::EveryProgram), (0, 1, 6.0, Reason::Services),
            (0, 2, 6.0, Reason::Several), (0, 3, 3.0, Reason::Nothing), (2, 3, 1.5, Reason::Nothing),
        ] {
            assert_eq!(rule(port, who).weight(), Some((weight, reason)), "{port} {who}");
        }
        assert_eq!(rule(1, 3).weight(), None);
        let shared = |port| OpenRule { is_shared: true, ..rule(port, 3) }.weight();
        assert_eq!((shared(0), shared(1), shared(2)), (Some((6.0, Reason::Shared)), Some((0.5, Reason::Shared)), Some((3.0, Reason::Shared))));
        let at = |path| OpenRule { has_bundle: false, path, ..rule(1, 3) }.weight();
        for tool in ["/usr/bin/curl", "/opt/homebrew/bin/x", "/Users/a/x", "/bin/sh", "/usr/local/x", "/Library/Frameworks/x"] {
            assert_eq!(at(Some(tool)), Some((0.5, Reason::Tool)), "{tool}");
            assert_eq!(OpenRule { path: Some(tool), ..rule(1, 3) }.weight(), None);
        }
        assert_eq!((at(Some("/usr/libexec/trustd")), at(None)), (None, Some((0.5, Reason::Tool))));
    }

    #[test]
    fn a_server_is_outside_or_not() {
        for host in ["203.0.113.5", "logs.example.com", "2001:db8::5", "100.63.255.255", "100.128.0.1", "::ffff:203.0.113.5", "local.example.", "a.localx"] {
            assert!(is_outside(host), "{host}");
        }
        for host in ["", ".", "192.168.1.10", "::1", "fe80::1", "nas", "NAS.Local", "localhost", "localhost.", "a.home.arpa", "100.64.0.1", "100.127.255.254", "[::ffff:10.0.0.2]", "x.corp", "x.intranet."] {
            assert!(!is_outside(host), "{host}");
        }
    }

    #[test]
    fn a_finding_counts_by_the_share_that_was_refused() {
        let flow = |program, shown, count, refused| Flow { program, shown, flags: OUTGOING, count, refused };
        let shares = Refused::of(&[flow("A", "h", 3, 3), flow("A", "i", 1, 0), flow("B", "h", 0, 0)]);
        let share = |kind, entity| shares.share(&finding(kind, Severity::Warning, entity, &[], 0.0));
        assert_eq!((share(Kind::Dga, "h"), share(Kind::Dga, "i"), share(Kind::Dga, "A"), share(Kind::Dga, "app:A")), (0.75, 0.0, 0.0, 0.75));
        assert_eq!((share(Kind::DataUse, "A"), share(Kind::DataUse, "h"), share(Kind::RepeatedBlock, "x")), (0.75, 0.0, 1.0));
    }

    #[test]
    fn nothing_adds_up_to_a_plain_zero() {
        assert!(sum(std::iter::empty()).is_sign_positive());
        let block = audit(&mut Reader::new(&[0; 31])).unwrap();
        assert!(!block.bytes().windows(8).any(|part| part == (-0.0f64).to_le_bytes()));
    }

    #[derive(Debug)]
    struct Told {
        kinds: Vec<(f64, u8, u64, u64, usize)>,
        risky: Vec<u64>,
        sums: [f64; 6],
        scores: [f64; 3],
        counts: [u64; 4],
        unresolved: Vec<u64>,
        advice: Vec<(u8, u8)>,
    }

    #[derive(Default)]
    struct Weak {
        is_off: bool,
        waiting: u32,
        rules: Vec<(u8, u8)>,
    }

    type Raised<'a> = (Kind, Severity, &'a str);

    fn told(weak: &Weak, findings: &[Raised], flows: &[(&str, u8, u32, u32)]) -> Told {
        let mut w = Writer::default();
        w.raw(&[u8::from(!weak.is_off), 0, 2, 1, 3, 0, 0, 0, 0, 0, 0, 0, 1]);
        w.raw(&weak.waiting.to_le_bytes());
        w.raw(&[0, 1]);
        w.list(&weak.rules, |w, (port, who)| w.raw(&[*port, *who, 0, 1, 0]));
        w.list(findings, |w, (kind, severity, entity)| {
            w.raw(&[*kind as u8, *severity as u8]);
            w.real(0.0);
            w.text(entity);
            w.count(0);
        });
        w.list(flows, |w, (host, flags, count, refused)| {
            w.text("p");
            w.text(host);
            w.u8(*flags);
            w.raw(&count.to_le_bytes());
            w.raw(&refused.to_le_bytes());
        });
        let block = audit(&mut Reader::new(&w.bytes)).unwrap();
        let r = &mut Reader::new(block.bytes());
        assert_eq!(r.list(|r| r.f64().zip(r.f64())).unwrap().len(), 7);
        assert_eq!(r.bool(), Some(false));
        assert_eq!(r.list(|r| Some((r.u64()?, r.u8()?, r.f64()?, r.u8()?))).unwrap().len(), weak.rules.len());
        let kinds = r.list(|r| {
            r.u8()?;
            Some((r.f64()?, r.u8()?, r.u64()?, r.u64()?, r.list(Reader::u64)?.len()))
        });
        let told = Told {
            kinds: kinds.unwrap(), risky: r.list(Reader::u64).unwrap(), sums: std::array::from_fn(|_| r.f64().unwrap()), scores: std::array::from_fn(|_| r.f64().unwrap()),
            counts: std::array::from_fn(|_| r.u64().unwrap()),
            unresolved: {
                r.list(|r| r.u8().zip(r.u64())).unwrap();
                r.list(Reader::u64).unwrap()
            },
            advice: r.list(|r| r.u8().zip(r.u8())).unwrap(),
        };
        assert!(r.is_empty());
        told
    }

    #[test]
    fn what_was_stopped_adds_and_what_got_through_takes_away() {
        use Severity::{Critical, Info, Warning};
        let flows = [("h", OUTGOING | HAS_NAME, 4, 1), ("i", OUTGOING | HAS_NAME, 2, 2)];
        let one = told(&Weak::default(), &[(Kind::SuspiciousPort, Critical, "h"), (Kind::SuspiciousPort, Critical, "i"), (Kind::SuspiciousPort, Info, "i")], &flows);
        assert_eq!((one.kinds, one.counts), (vec![(4.0, 0, 2, 1, 2)], [2, 0, 1, 3]));
        assert_eq!((one.sums, one.scores), ([0.0, 10.0, 10.0, 6.0, 6.0, 4.0], [89.0, 85.0, 4.0]));
        let many = |kinds: &[Kind], host| kinds.iter().flat_map(|kind| vec![(*kind, Critical, host); 9]).collect::<Vec<_>>();
        let kinds = [Kind::ThreatHit, Kind::DnsTunnel, Kind::SuspiciousPort];
        let through = told(&Weak::default(), &many(&kinds, "x"), &flows);
        assert_eq!((through.sums, through.scores), ([0.0, 0.0, 0.0, 45.0, 40.0, -40.0], [45.0, 85.0, -40.0]));
        assert_eq!(through.kinds[0], (-15.0, 0, 9, 0, KIND_EXAMPLES));
        let stopped = told(&Weak::default(), &many(&kinds, "i"), &flows);
        assert_eq!((stopped.sums, stopped.scores), ([0.0, 45.0, 15.0, 0.0, 0.0, 15.0], [100.0, 85.0, 15.0]));
        assert_eq!(told(&Weak { is_off: true, ..Weak::default() }, &many(&kinds, "x"), &[]).scores, [0.0, 0.0, -40.0]);
        assert_eq!(told(&Weak::default(), &[(Kind::Dga, Warning, "x")], &[]).kinds, [(-1.5, 2, 1, 0, 1)]);
    }

    #[test]
    fn hosts_in_watched_countries_and_without_a_name() {
        let watched = OUTGOING | HAS_NAME | WATCHED;
        let flows = [("b", watched, 1, 0), ("a", watched, 2, 1), ("b", watched, 1, 0), ("c", watched, 2, 2), ("d", watched | LOCAL, 1, 0), ("e", OUTGOING, 1, 0), ("f", 0, 1, 0), ("g", OUTGOING | LOCAL, 1, 0)];
        let some = told(&Weak::default(), &[], &flows);
        assert_eq!((some.risky, some.unresolved, some.sums[0], some.advice), (vec![1, 0], vec![5], 1.0, vec![(11, 1)]));
        let names: Vec<String> = (100..160).map(|name| name.to_string()).collect();
        let of = |count: usize, flags| told(&Weak::default(), &[], &names[..count].iter().map(|name| (name.as_str(), flags, 1, 0)).collect::<Vec<_>>());
        assert_eq!(of(60, watched).sums[0], 5.0);
        assert_eq!((of(60, OUTGOING).unresolved.len(), of(20, OUTGOING).advice, of(21, OUTGOING).advice), (50, vec![], vec![(13, 2)]));
    }

    #[test]
    fn advice_for_what_is_weak() {
        use Severity::{Info, Warning};
        let of = |waiting, rule: Option<(u8, u8)>| told(&Weak { is_off: false, waiting, rules: rule.into_iter().collect() }, &[], &[]).advice;
        assert_eq!((of(3, None), of(4, None)), (vec![], vec![(6, 2)]));
        assert_eq!((of(0, Some((0, 1))), of(0, Some((2, 0)))), (vec![(5, 0)], vec![]));
        assert_eq!(told(&Weak { is_off: true, waiting: 9, rules: vec![(0, 0)] }, &[], &[]).advice, [(0, 0)]);
        let after = |severity| told(&Weak::default(), &[Kind::Beacon, Kind::ThreatHit, Kind::Cleartext, Kind::DnsTunnel].map(|kind| (kind, severity, "x")), &[]).advice;
        assert_eq!((after(Warning), after(Info)), (vec![(7, 0), (8, 0), (9, 0), (10, 1)], vec![(7, 0), (8, 0)]));
    }

    #[test]
    fn every_kind_has_a_factor() {
        let of = |number| Kind::ALL.iter().filter(|kind| factor(**kind).1 == number).count();
        assert_eq!((of(1), of(2), of(0)), (18, 26, 18));
    }
}
