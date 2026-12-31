
use super::kinds::Kind;
use super::{families, lowered, program, trimmed, Finding, Severity, SECONDS_TO_1970};
use crate::pcap::block::Block;
use std::collections::{BTreeSet, HashMap};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Confidence {
    Low,
    Medium,
    High,
}

#[derive(Debug)]
pub struct Incident {
    pub id: String,
    pub is_program: bool,
    pub name: String,
    pub findings: Vec<usize>,
    pub families: Vec<&'static str>,
    pub confidence: Confidence,
    pub top: Kind,
    pub more: usize,
    last: f64,
}

fn confidence(findings: &[&Finding]) -> Confidence {
    let counted = || findings.iter().copied().filter(|f| f.severity > Severity::Info);
    if counted().any(|f| f.kind == Kind::Killchain) {
        return Confidence::High;
    }
    let severity = match counted().map(|f| f.severity).max() {
        Some(Severity::Critical) => 2,
        Some(_) => 1,
        None => 0,
    };
    let points = [
        counted().map(|f| f.kind).collect::<BTreeSet<_>>().len(),
        severity,
        families(counted()).len(),
        usize::from(counted().any(|f| f.kind.is_strong(f.severity))),
    ];
    match points.iter().sum::<usize>() {
        7.. => Confidence::High,
        4.. => Confidence::Medium,
        _ => Confidence::Low,
    }
}

fn id(finding: &Finding) -> impl Iterator<Item = u8> + '_ {
    finding.kind.name().bytes().chain(*b"|").chain(finding.entity.bytes())
}

impl Incident {
    fn new(key: &str, (is_program, name): (bool, &str), findings: Vec<(usize, &Finding)>) -> Option<Self> {
        let all: Vec<&Finding> = findings.iter().map(|(_, finding)| *finding).collect();
        let worst = all.iter().map(|f| f.severity).max()?;
        let kinds: BTreeSet<Kind> = all.iter().map(|f| f.kind).collect();
        Some(Self {
            id: format!("{key}|{}", (all.first()?.at + SECONDS_TO_1970) as i64),
            is_program,
            name: name.into(),
            families: families(all.iter().copied()).into_iter().collect(),
            confidence: confidence(&all),
            top: all.iter().find(|f| f.severity == worst)?.kind,
            more: kinds.len().saturating_sub(1),
            last: all.last()?.at,
            findings: findings.into_iter().map(|(place, _)| place).collect(),
        })
    }

    pub fn write(&self, out: &mut Block) {
        out.text(&self.id);
        out.flag(self.is_program);
        out.text(&self.name);
        out.list(&self.findings, |out, place| out.count(*place));
        out.list(&self.families, |out, family| out.text(family));
        out.u8(self.confidence as u8);
        out.u8(self.top as u8);
        out.count(self.more);
    }
}

pub fn group(findings: &[Finding], window: f64) -> Vec<Incident> {
    type Group<'a> = ((bool, &'a str), Vec<(usize, &'a Finding)>);
    let mut groups: HashMap<String, Group> = HashMap::new();
    for (place, finding) in findings.iter().enumerate() {
        let (key, subject) = if let Some(name) = program(finding) {
            (format!("program:{}", lowered(name)), (true, name))
        } else {
            let host = trimmed(&finding.entity);
            if host.is_empty() || host.starts_with("app:") {
                continue;
            }
            (format!("host:{}", lowered(host)), (false, host))
        };
        groups.entry(key).or_insert_with(|| (subject, Vec::new())).1.push((place, finding));
    }
    let mut incidents = Vec::new();
    for (key, (subject, mut members)) in groups {
        members.sort_by(|(_, a), (_, b)| a.at.total_cmp(&b.at).then_with(|| id(a).cmp(id(b))));
        let mut run: Vec<(usize, &Finding)> = Vec::new();
        for member in members {
            if run.last().is_some_and(|(_, before)| member.1.at - before.at >= window) {
                incidents.extend(Incident::new(&key, subject, std::mem::take(&mut run)));
            }
            run.push(member);
        }
        incidents.extend(Incident::new(&key, subject, run));
    }
    incidents.sort_by(|a, b| b.last.total_cmp(&a.last).then_with(|| a.id.cmp(&b.id)));
    incidents
}

#[cfg(test)]
mod tests {
    use super::super::tests::finding;
    use super::*;
    use Severity::{Critical, Info, Warning};

    const DAY: f64 = 86_400.0;

    #[test]
    fn findings_of_a_program_or_a_host_belong_together() {
        let list = [
            finding(Kind::Dga, Warning, "b", &["", " Tool "], 9.0),
            finding(Kind::Beacon, Critical, "a", &["tool"], 5.0),
            finding(Kind::ThreatHit, Warning, " Host ", &[], 7.0),
            finding(Kind::Beacon, Warning, "host", &[" "], 7.0),
            finding(Kind::Beacon, Warning, "app:x", &[], 7.0),
            finding(Kind::Beacon, Warning, "\n", &[], 7.0),
            finding(Kind::Cleartext, Info, "c", &["TOOL"], 9.0 + DAY),
        ];
        let told: Vec<String> = group(&list, DAY)
            .into_iter()
            .map(|i| format!("{} {} {} {:?} {:?} {:?} {:?} {}", i.id, i.is_program, i.name, i.findings, i.families, i.confidence, i.top, i.more))
            .collect();
        assert_eq!(
            told,
            [
                "program:tool|978393609 true Tool [6] [] Low Cleartext 0",
                "program:tool|978307205 true Tool [1, 0] [\"c2\"] Medium Beacon 1",
                "host:host|978307207 false Host [3, 2] [\"c2\"] Medium Beacon 1",
            ]
        );
    }

    #[test]
    fn a_gap_of_a_window_starts_a_new_one() {
        for (gap, count) in [(DAY - 0.5, 1), (DAY, 2)] {
            assert_eq!(group(&[finding(Kind::Beacon, Warning, "h", &[], 0.0), finding(Kind::Dga, Warning, "h", &[], gap)], DAY).len(), count);
        }
        let list = [finding(Kind::Dga, Warning, "h", &["b"], 0.0), finding(Kind::Beacon, Warning, "z", &["b"], 0.0), finding(Kind::Beacon, Warning, "h", &["a"], 0.0)];
        assert_eq!(group(&list, DAY).iter().map(|i| i.findings.clone()).collect::<Vec<_>>(), [vec![2], vec![1, 0]]);
        let list = [finding(Kind::SecretRead, Warning, "h", &["b"], 0.0), finding(Kind::SecretReadThenConnected, Warning, "h", &["b"], 0.0)];
        assert_eq!(group(&list, DAY)[0].findings, [1, 0]);
    }

    #[test]
    fn points_make_the_confidence() {
        use Confidence::{High, Low, Medium};
        let sure = |list: &[(Kind, Severity)]| {
            let list: Vec<Finding> = list.iter().map(|(kind, severity)| finding(*kind, *severity, "h", &[], 0.0)).collect();
            confidence(&list.iter().collect::<Vec<_>>())
        };
        assert_eq!(sure(&[(Kind::NewHost, Warning)]), Low);
        assert_eq!(sure(&[(Kind::DnsTunnel, Warning)]), Low, "3 points");
        assert_eq!(sure(&[(Kind::DnsTunnel, Critical)]), Medium, "4 points");
        assert_eq!(sure(&[(Kind::ThreatHit, Critical)]), Medium);
        assert_eq!(sure(&[(Kind::ThreatHit, Critical), (Kind::NewHost, Warning)]), Medium, "6 points");
        assert_eq!(sure(&[(Kind::ThreatHit, Critical), (Kind::DnsTunnel, Warning)]), High, "7 points");
        assert_eq!(sure(&[(Kind::ThreatHit, Critical), (Kind::DnsTunnel, Info)]), Medium);
        assert_eq!(sure(&[(Kind::Killchain, Warning)]), High);
        assert_eq!(sure(&[(Kind::Killchain, Info)]), Low);
        assert_eq!(sure(&[]), Low);
    }

    #[test]
    fn the_title_names_the_first_of_the_most_severe() {
        let list = [
            finding(Kind::NewHost, Info, "h", &[], 0.0),
            finding(Kind::Beacon, Critical, "h", &[], 2.0),
            finding(Kind::ThreatHit, Critical, "h", &[], 1.0),
            finding(Kind::ThreatHit, Warning, "h", &[], 3.0),
        ];
        let found = group(&list, DAY);
        assert_eq!((found[0].top, found[0].more), (Kind::ThreatHit, 2));
    }
}
