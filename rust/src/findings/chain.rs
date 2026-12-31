
use super::kinds::Kind;
use super::{is_address, lowered, trimmed, Finding, Severity};
use crate::pcap::block::Block;
use std::collections::{BTreeSet, HashMap};

const MANY_SUBJECTS: usize = 1024;
const MOST_SUBJECTS: usize = 16_384;
const KEPT_WHEN_FULL: usize = MOST_SUBJECTS / 8 * 7;
const MOST_STEPS: usize = 512;
const MOST_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub window: f64,
    pub families: usize,
    pub pause: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Step {
    pub at: f64,
    pub kind: Kind,
    pub family: &'static str,
    severity: Severity,
    pub message: String,
}

#[derive(Debug, PartialEq)]
pub struct Chain {
    pub subject: String,
    pub families: Vec<&'static str>,
    pub steps: Vec<Step>,
}

#[derive(Clone, Debug, Default)]
struct Subject {
    steps: Vec<Step>,
    fired: Option<f64>,
    seen: f64,
}

#[derive(Clone, Debug)]
pub struct Correlator {
    limits: Limits,
    subjects: HashMap<String, Subject>,
    left: usize,
}

fn subject(finding: &Finding) -> Option<String> {
    if let Some(name) = finding.programs.first().map(|name| trimmed(name)).filter(|name| !name.is_empty()) {
        return Some(format!("proc:{}", lowered(name)));
    }
    let host = trimmed(&finding.entity);
    (!host.is_empty()).then(|| format!("{}:{host}", if is_address(host) { "ip" } else { "host" }))
}

fn cut(mut message: String) -> String {
    let mut end = MOST_BYTES.min(message.len());
    while !message.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    message.truncate(end);
    message
}

impl Correlator {
    pub fn new(limits: Limits) -> Self {
        Self { limits, subjects: HashMap::new(), left: 0 }
    }

    pub fn subjects(&self) -> usize {
        self.subjects.len()
    }

    pub fn fired(&self) -> usize {
        self.subjects.values().filter(|subject| subject.fired.is_some()).count()
    }

    pub fn observe(&mut self, finding: &Finding, message: String, now: f64) -> Option<Chain> {
        let family = finding.kind.family().filter(|_| finding.severity > Severity::Info)?;
        let name = subject(finding)?;
        if !self.subjects.contains_key(&name) {
            self.make_room(now);
        }
        let limits = self.limits;
        let subject = self.subjects.entry(name.clone()).or_default();
        subject.seen = now;
        subject.steps.push(Step { at: finding.at, kind: finding.kind, family, severity: finding.severity, message: cut(message) });
        subject.steps.retain(|step| step.at > now - limits.window && !crate::due::is_ahead(step.at, now));
        if subject.steps.len() > MOST_STEPS {
            subject.drop_double();
        }

        let families: BTreeSet<&str> = subject.steps.iter().map(|step| step.family).collect();
        let medium: BTreeSet<Kind> = subject.steps.iter().filter(|step| step.kind.is_medium(step.severity)).map(|step| step.kind).collect();
        let is_sure = medium.len() >= 2 || subject.steps.iter().any(|step| step.kind.is_strong(step.severity));
        if families.len() < limits.families || !is_sure || subject.is_paused(limits, now) {
            return None;
        }
        subject.fired = Some(now);
        let mut steps = std::mem::take(&mut subject.steps);
        steps.sort_by(|a, b| {
            a.at.total_cmp(&b.at).then_with(|| (a.family, a.kind.name(), &a.message).cmp(&(b.family, b.kind.name(), &b.message)))
        });
        Some(Chain { subject: name, families: families.into_iter().collect(), steps })
    }

    fn make_room(&mut self, now: f64) {
        let count = self.subjects.len();
        if count < MOST_SUBJECTS && count < MANY_SUBJECTS.max(self.left.saturating_add(self.left / 4)) {
            return;
        }
        let limits = self.limits;
        self.subjects.retain(|_, subject| subject.is_paused(limits, now) || subject.families(limits, now) > 0);
        if count >= MOST_SUBJECTS {
            let mut order: Vec<(bool, f64, String)> = self
                .subjects
                .iter()
                .map(|(name, subject)| (subject.is_paused(limits, now) || subject.families(limits, now) > 1, subject.seen, name.clone()))
                .collect();
            order.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.total_cmp(&b.1)).then_with(|| a.2.cmp(&b.2)));
            for (_, _, name) in order.iter().take(order.len().saturating_sub(KEPT_WHEN_FULL)) {
                self.subjects.remove(name);
            }
        }
        self.left = self.subjects.len();
    }
}

impl Subject {
    fn is_paused(&self, limits: Limits, now: f64) -> bool {
        self.fired.is_some_and(|fired| crate::due::is_recent(fired, limits.pause, now))
    }

    fn families(&self, limits: Limits, now: f64) -> usize {
        self.steps.iter().filter(|step| step.at > now - limits.window).map(|step| step.family).collect::<BTreeSet<_>>().len()
    }

    fn drop_double(&mut self) {
        let mut newest: HashMap<(Kind, Severity), f64> = HashMap::new();
        for step in &self.steps {
            newest.entry((step.kind, step.severity)).and_modify(|at| *at = at.max(step.at)).or_insert(step.at);
        }
        let mut kept: BTreeSet<(Kind, Severity)> = BTreeSet::new();
        let double = self.steps.iter().enumerate().rev().filter(|(_, step)| {
            let key = (step.kind, step.severity);
            newest.get(&key).is_none_or(|at| step.at < *at) || !kept.insert(key)
        });
        if let Some((place, _)) = double.min_by(|a, b| a.1.at.total_cmp(&b.1.at)) {
            self.steps.remove(place);
        }
    }
}

impl Chain {
    pub fn write(&self, out: &mut Block) {
        out.text(&self.subject);
        out.list(&self.families, |out, family| out.text(family));
        out.list(&self.steps, |out, step| {
            out.f64(step.at);
            out.text(step.family);
            out.u8(step.kind as u8);
            out.text(&step.message);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::finding;
    use super::*;
    use Severity::{Critical, Info, Warning};

    const LIMITS: Limits = Limits { window: 900.0, families: 3, pause: 3600.0 };

    fn fires(kinds: &[(Kind, Severity)]) -> Option<usize> {
        let mut correlator = Correlator::new(LIMITS);
        let mut time = 0.0;
        kinds.iter().position(|(kind, severity)| {
            time += 60.0;
            correlator.observe(&finding(*kind, *severity, "h", &["App"], time), String::new(), time).is_some()
        })
    }

    #[test]
    fn three_families_with_evidence_make_a_chain() {
        let warning = |kinds: &[Kind]| fires(&kinds.iter().map(|kind| (*kind, Warning)).collect::<Vec<_>>());
        assert_eq!(warning(&[Kind::Beacon, Kind::DnsTunnel, Kind::UploadSpike]), Some(2));
        assert_eq!(warning(&[Kind::Dga, Kind::DnsTunnel, Kind::UploadSpike]), Some(2));
        assert_eq!(warning(&[Kind::Cleartext, Kind::MlAnomaly, Kind::RepeatedBlock]), None);
        assert_eq!(warning(&[Kind::Cleartext, Kind::DnsTunnel, Kind::UploadSpike]), Some(2), "exactly two medium kinds");
        assert_eq!(warning(&[Kind::Cleartext, Kind::DnsTunnel, Kind::RepeatedBlock]), None, "one medium kind");
        assert_eq!(warning(&[Kind::Cleartext, Kind::MlAnomaly, Kind::RepeatedBlock, Kind::ThreatHit]), Some(3));
        assert_eq!(warning(&[Kind::Cleartext, Kind::UploadSpike, Kind::UploadSpike, Kind::RepeatedBlock]), None, "one medium kind twice");
        assert_eq!(warning(&[Kind::Beacon, Kind::Dga, Kind::ThreatHit]), None, "one family");
        assert_eq!(warning(&[Kind::NewHost, Kind::WatchlistHit, Kind::Beacon, Kind::Killchain]), None);
        assert_eq!(fires(&[(Kind::ThreatHit, Info), (Kind::Cleartext, Warning), (Kind::PortScan, Warning), (Kind::RepeatedBlock, Warning)]), None);
        assert_eq!(fires(&[(Kind::SuspiciousPort, Critical), (Kind::Cleartext, Warning), (Kind::MlAnomaly, Warning)]), Some(2));
    }

    #[test]
    fn a_chain_uses_its_steps_and_pauses() {
        let mut c = Correlator::new(LIMITS);
        let mut see = |kind, at: f64, now: f64| c.observe(&finding(kind, Warning, "h", &["App"], at), format!("{at}"), now);
        assert_eq!(see(Kind::Beacon, 3.0, 3.0), None);
        assert_eq!(see(Kind::DnsTunnel, 1.0, 4.0), None);
        let chain = see(Kind::UploadSpike, 3.0, 5.0).unwrap();
        assert_eq!((chain.subject.as_str(), chain.families.as_slice()), ("proc:app", &["c2", "dns", "exfil"][..]));
        assert_eq!(chain.steps.iter().map(|step| step.kind).collect::<Vec<_>>(), [Kind::DnsTunnel, Kind::Beacon, Kind::UploadSpike]);
        for (kind, at) in [(Kind::Beacon, 3000.0), (Kind::DnsTunnel, 3001.0), (Kind::UploadSpike, 3002.0)] {
            assert_eq!(see(kind, at, at), None);
        }
        assert_eq!(see(Kind::PortScan, 3604.9, 3604.9), None);
        assert!(see(Kind::PortScan, 3605.0, 3605.0).is_some_and(|chain| chain.steps.len() == 5));
        assert_eq!((c.subjects(), c.fired()), (1, 1));
    }

    #[test]
    fn a_step_leaves_with_the_window() {
        for (last, fires) in [(899.9, true), (900.0, false)] {
            let mut c = Correlator::new(LIMITS);
            let mut see = |kind, at: f64| c.observe(&finding(kind, Warning, "h", &[], at), String::new(), at).is_some();
            assert!(!see(Kind::ThreatHit, 0.0) && !see(Kind::DnsTunnel, 500.0));
            assert_eq!(see(Kind::Cleartext, last), fires);
        }
    }

    #[test]
    fn the_subject_is_the_program_then_the_host() {
        let name = |entity: &str, programs: &[&str]| subject(&finding(Kind::Beacon, Warning, entity, programs, 0.0));
        assert_eq!(name("h", &[" Tool\n", "b"]).as_deref(), Some("proc:tool"));
        assert_eq!(name(" H.example ", &["\u{200b}", "b"]).as_deref(), Some("host:H.example"));
        assert_eq!(name("2001:db8::1", &[]).as_deref(), Some("ip:2001:db8::1"));
        assert_eq!(name(" ", &[]), None);
    }

    #[test]
    fn steps_are_bounded_and_the_decision_stays() {
        let mut c = Correlator::new(LIMITS);
        let mut see = |kind, at: f64, now: f64| c.observe(&finding(kind, Warning, "h", &["a"], at), "é".repeat(4000), now);
        assert_eq!(see(Kind::ThreatHit, 0.0, 0.0), None);
        assert_eq!(see(Kind::DnsTunnel, 100.0, 100.0), None);
        for _ in 0..2_000 {
            assert_eq!(see(Kind::DnsTunnel, 1.0, 100.0), None);
        }
        assert_eq!(see(Kind::ThreatHit, 500.0, 950.0), None);
        let chain = see(Kind::Cleartext, 950.0, 950.0).unwrap();
        assert_eq!(chain.families, ["c2", "dns", "transport"]);

        for _ in 0..2_000 {
            assert_eq!(see(Kind::DnsTunnel, 9_000.0, 9_000.0), None);
        }
        assert_eq!(see(Kind::ThreatHit, 9_000.0, 9_000.0), None);
        let chain = see(Kind::Cleartext, 9_000.0, 9_000.0).unwrap();
        assert_eq!(chain.steps.len(), MOST_STEPS);
        assert!(chain.steps.iter().all(|step| step.message.len() == MOST_BYTES));
    }

    #[test]
    fn a_step_makes_room_only_for_a_newer_one_of_its_kind() {
        let mut c = Correlator::new(LIMITS);
        let mut see = |kind, at: f64, now: f64| c.observe(&finding(kind, Warning, "h", &["a"], at), String::new(), now).is_some();
        assert!(!see(Kind::DnsTunnel, 100.0, 100.0) && !see(Kind::DnsTunnel, 1.0, 100.0));
        for _ in 0..2_000 {
            assert!(!see(Kind::ThreatHit, 200.0, 200.0));
        }
        assert!(see(Kind::Cleartext, 950.0, 950.0));
    }

    #[test]
    fn a_step_is_told_in_one_chain_only() {
        let mut c = Correlator::new(Limits { pause: 10.0, ..LIMITS });
        let mut see = |kind, at: f64| c.observe(&finding(kind, Warning, "h", &["a"], at), String::new(), at).is_some();
        assert!(!see(Kind::ThreatHit, 0.0) && !see(Kind::DnsTunnel, 1.0) && see(Kind::Cleartext, 2.0));
        assert!(!see(Kind::ThreatHit, 20.0));
    }

    #[test]
    fn quiet_subjects_are_forgotten() {
        let mut c = Correlator::new(LIMITS);
        let mut see = |kind, name: &str, at: f64| c.observe(&finding(kind, Warning, "h", &[name], at), String::new(), at).is_some();
        assert!(!see(Kind::ThreatHit, "paused", 0.0) && !see(Kind::DnsTunnel, "paused", 0.0) && see(Kind::Cleartext, "paused", 0.0));
        for number in 1..MANY_SUBJECTS {
            see(Kind::Beacon, &format!("p{number}"), 10.0);
        }
        see(Kind::Beacon, "live", 800.0);
        for number in 0..256 {
            see(Kind::Beacon, &format!("new{number}"), 910.0);
        }
        assert_eq!((c.subjects(), c.fired()), (258, 1));
    }

    #[test]
    fn when_full_an_eighth_goes_those_a_chain_misses_least_first() {
        let mut c = Correlator::new(LIMITS);
        let mut see = |kind, name: &str, at: f64| c.observe(&finding(kind, Warning, "h", &[name], 1.0), String::new(), at).is_some();
        assert!(!see(Kind::ThreatHit, "paused", 1.0) && !see(Kind::DnsTunnel, "paused", 1.0) && see(Kind::Cleartext, "paused", 1.0));
        assert!(!see(Kind::ThreatHit, "growing", 1.0) && !see(Kind::DnsTunnel, "growing", 1.0));
        for number in 2..MOST_SUBJECTS {
            see(Kind::Beacon, &format!("p{number:05}"), 2.0);
        }
        see(Kind::Beacon, "p00002", 3.0);
        see(Kind::Beacon, "new", 4.0);
        assert_eq!(c.subjects(), KEPT_WHEN_FULL + 1);
        for (name, stays) in [("paused", true), ("growing", true), ("new", true), ("p00002", true), ("p00003", false), ("p02050", false), ("p02051", true)] {
            assert_eq!(c.subjects.contains_key(&format!("proc:{name}")), stays, "{name}");
        }
    }

    #[test]
    fn many_new_subjects_take_no_more_looks_than_they_must() {
        let mut c = Correlator::new(LIMITS);
        let start = crate::ffi::processor_time();
        for number in 0..40_000 {
            c.observe(&finding(Kind::Beacon, Warning, "h", &[&format!("p{number}")], 1.0), String::new(), 1.0);
        }
        let taken = crate::ffi::processor_time() - start;
        assert!(taken.as_secs_f64() < 2.0, "{taken:?}");
        assert!(c.subjects() <= MOST_SUBJECTS);
    }
}
