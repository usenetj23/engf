
use super::kinds::Kind;
use super::{plain, Severity};
use crate::pcap::block::Block;
use crate::wire::Reader;
use crate::words::Words;
use std::collections::BTreeMap;

const ADVERTISERS: [&str; 19] = [
    "google", "doubleclick", "facebook", "meta", "amazon ads", "amazon advertising", "twitter", "tiktok", "snap", "pinterest", "taboola", "outbrain", "criteo",
    "appnexus", "pubmatic", "openx", "rubicon", "sharethrough", "index exchange",
];
const TRACKERS: [&str; 26] = [
    "doubleclick", "googlesyndication", "googleadservices", "google-analytics", "googletagmanager", "adservice.google", "criteo", "taboola", "outbrain",
    "appnexus", "pubmatic", "openx", "rubicon", "sharethrough", "indexexchange", "scorecardresearch", "quantserve", "mixpanel", "segment.", "amplitude",
    "hotjar", "branch.io", "appsflyer", "adjust.", "facebook.net", "analytics",
];
const HTTPS: [u16; 2] = [443, 8443];
const EXAMPLES: usize = 8;

struct Flow<'a> {
    shown: &'a str,
    name: Option<&'a str>,
    port: u16,
    bytes: u64,
}

impl<'a> Flow<'a> {
    fn read(r: &mut Reader<'a>) -> Option<Self> {
        Some(Self { shown: plain(r)?, name: r.optional(plain)?, port: r.u16()?, bytes: r.u64()? })
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
#[repr(u8)]
enum What {
    Trackers,
    TrackerShare,
    Advertisers,
    Beacons,
    Ports,
    Critical,
    Warnings,
    Encrypted,
    Clean,
}

#[derive(Debug, PartialEq)]
struct Factor {
    what: What,
    number: u64,
    penalty: u64,
    examples: Vec<usize>,
}

fn words(list: &[&str]) -> Words {
    let mut words = Words::default();
    list.iter().for_each(|word| words.add(word.as_bytes()));
    words
}

#[allow(clippy::cast_precision_loss)]
fn share(part: u64, all: u64) -> f64 {
    if all == 0 { 0.0 } else { part as f64 / all as f64 * 100.0 }
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn whole(share: f64) -> u64 {
    share as u64
}

fn number(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
}

fn factors(flows: &[Flow], findings: &[(Kind, Severity)]) -> Vec<Factor> {
    let (tracking, advertising) = (words(&TRACKERS), words(&ADVERTISERS));
    let (mut trackers, mut advertisers): (BTreeMap<&str, usize>, BTreeMap<&str, usize>) = (BTreeMap::new(), BTreeMap::new());
    let (mut all, mut tracked, mut encrypted) = (0u64, 0u64, 0u64);
    for (place, flow) in flows.iter().enumerate() {
        all = all.saturating_add(flow.bytes);
        if HTTPS.contains(&flow.port) {
            encrypted = encrypted.saturating_add(flow.bytes);
        }
        let Some(name) = flow.name.map(str::as_bytes) else { continue };
        if tracking.is_in(name) {
            trackers.entry(flow.shown).or_insert(place);
            tracked = tracked.saturating_add(flow.bytes);
        }
        if advertising.is_in(name) {
            advertisers.entry(flow.shown).or_insert(place);
        }
    }
    let first = |hosts: &BTreeMap<&str, usize>| hosts.values().copied().take(EXAMPLES).collect::<Vec<_>>();
    let mut factors = Vec::new();
    let mut add = |is_meant: bool, what, number: u64, penalty: u64, examples: Vec<usize>| {
        if is_meant {
            factors.push(Factor { what, number, penalty, examples });
        }
    };

    let (hosts, more) = (number(trackers.len()), number(advertisers.len().saturating_sub(trackers.len())));
    add(hosts > 0, What::Trackers, hosts, hosts.saturating_mul(4).min(28), first(&trackers));
    let part = share(tracked, all);
    add(part > 3.0, What::TrackerShare, whole(part), (whole(part) / 3).min(15), first(&trackers));
    add(more > 0, What::Advertisers, number(advertisers.len()), more.saturating_mul(3).min(12), first(&advertisers));

    let found = |is_meant: &dyn Fn(Kind, Severity) -> bool| -> Vec<usize> {
        findings.iter().enumerate().filter(|(_, (kind, severity))| is_meant(*kind, *severity)).map(|(place, _)| place).collect()
    };
    for (what, places, free, each, most) in [
        (What::Beacons, found(&|kind, _| kind == Kind::Beacon), 0, 12, 24),
        (What::Ports, found(&|kind, _| kind == Kind::SuspiciousPort), 0, 7, 18),
        (What::Critical, found(&|_, severity| severity == Severity::Critical), 0, 10, 20),
        (What::Warnings, found(&|_, severity| severity == Severity::Warning), 5u64, 2, 10),
    ] {
        let count = number(places.len());
        add(count > free, what, count, count.saturating_sub(free).saturating_mul(each).min(most), places.into_iter().take(EXAMPLES).collect());
    }

    let part = share(encrypted, all);
    add(part > 70.0, What::Encrypted, whole(part), 0, Vec::new());
    add(!flows.is_empty() && trackers.is_empty(), What::Clean, 0, 0, Vec::new());
    factors
}

fn step(score: u64, limits: [u64; 4]) -> u8 {
    (0..).zip(limits).find(|(_, limit)| score >= *limit).map_or(4, |(place, _)| place)
}

pub fn privacy(r: &mut Reader) -> Option<Block> {
    let flows = r.list(Flow::read)?;
    let findings = r.list(|r| Some((Kind::read(r)?, Severity::read(r)?)))?;
    let factors = factors(&flows, &findings);
    let score = 100u64.saturating_sub(factors.iter().map(|factor| factor.penalty).fold(0, u64::saturating_add));
    let mut out = Block::default();
    out.u64(score);
    out.u8(step(score, [90, 75, 55, 35]));
    out.u8(step(score, [80, 60, 40, 20]));
    out.list(&factors, |out, factor| {
        out.u8(factor.what as u8);
        out.u64(factor.number);
        out.u64(factor.penalty);
        out.list(&factor.examples, |out, place| out.count(*place));
    });
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flow(shown: &'static str, port: u16, bytes: u64) -> Flow<'static> {
        Flow { shown, name: Some(shown), port, bytes }
    }

    fn said(flows: &[Flow], findings: &[(Kind, Severity)]) -> Vec<(What, u64, u64)> {
        factors(flows, findings).iter().map(|factor| (factor.what, factor.number, factor.penalty)).collect()
    }

    #[test]
    fn every_connection_to_a_tracker_counts() {
        let flows = [flow("github.com", 443, 900), flow("ads.criteo.com", 80, 50), flow("ads.criteo.com", 80, 50), flow("hotjar.com", 80, 0)];
        assert_eq!(said(&flows, &[]), [(What::Trackers, 2, 8), (What::TrackerShare, 10, 3), (What::Encrypted, 90, 0)]);
        assert_eq!(factors(&flows, &[])[0].examples, [1, 3]);
        assert_eq!(said(&[flow("x.example", 8443, 71), flow("y.example", 80, 29)], &[]), [(What::Encrypted, 71, 0), (What::Clean, 0, 0)]);
        assert_eq!(said(&[flow("x.example", 443, 70), flow("y.example", 80, 30)], &[]), [(What::Clean, 0, 0)]);
        assert_eq!(said(&[flow("x.example", 80, 97), flow("hotjar.com", 80, 3)], &[]), [(What::Trackers, 1, 4)]);
        assert_eq!(said(&[], &[]), []);
        assert_eq!(said(&[Flow { name: None, ..flow("1.2.3.4", 80, 0) }], &[]), [(What::Clean, 0, 0)]);
    }

    #[test]
    fn advertisers_cost_only_beyond_the_trackers() {
        let flows = [flow("www.google.com", 80, 0), flow("META.example", 80, 0), flow("hotjar.com", 80, 0)];
        assert_eq!(said(&flows, &[]), [(What::Trackers, 1, 4), (What::Advertisers, 2, 3)]);
        assert_eq!(factors(&flows, &[])[1].examples, [1, 0]);
    }

    #[test]
    fn hosts_cost_up_to_a_limit() {
        const NAMES: [&str; 8] = ["a.hotjar.com", "b.hotjar.com", "c.hotjar.com", "d.hotjar.com", "e.hotjar.com", "f.hotjar.com", "g.hotjar.com", "h.hotjar.com"];
        let trackers = |count: usize| said(&NAMES[..count].iter().map(|name| flow(name, 80, 1)).collect::<Vec<_>>(), &[]);
        assert_eq!((trackers(7), trackers(8)), (vec![(What::Trackers, 7, 28), (What::TrackerShare, 100, 15)], vec![(What::Trackers, 8, 28), (What::TrackerShare, 100, 15)]));
        const ADS: [&str; 5] = ["a.tiktok.com", "b.tiktok.com", "c.tiktok.com", "d.tiktok.com", "e.tiktok.com"];
        let ads = |count: usize| said(&ADS[..count].iter().map(|name| flow(name, 80, 0)).collect::<Vec<_>>(), &[])[0];
        assert_eq!((ads(3), ads(4), ads(5)), ((What::Advertisers, 3, 9), (What::Advertisers, 4, 12), (What::Advertisers, 5, 12)));
    }

    #[test]
    fn findings_cost_up_to_a_limit() {
        use Severity::{Critical, Info, Warning};
        let many = |kind, severity, count| said(&[], &vec![(kind, severity); count]);
        assert_eq!((many(Kind::Beacon, Info, 1), many(Kind::Beacon, Info, 3)), (vec![(What::Beacons, 1, 12)], vec![(What::Beacons, 3, 24)]));
        assert_eq!((many(Kind::SuspiciousPort, Info, 2), many(Kind::SuspiciousPort, Info, 3)), (vec![(What::Ports, 2, 14)], vec![(What::Ports, 3, 18)]));
        assert_eq!((many(Kind::Dga, Critical, 1), many(Kind::Dga, Critical, 3)), (vec![(What::Critical, 1, 10)], vec![(What::Critical, 3, 20)]));
        assert_eq!((many(Kind::Dga, Warning, 5), many(Kind::Dga, Warning, 6)), (vec![], vec![(What::Warnings, 6, 2)]));
        assert_eq!(many(Kind::Dga, Warning, 11), [(What::Warnings, 11, 10)]);
        assert_eq!(factors(&[], &[(Kind::Dga, Critical); 12])[0].examples.len(), EXAMPLES);
    }

    #[test]
    fn a_score_has_a_grade() {
        let grades = [100, 90, 89, 75, 74, 55, 54, 35, 34, 0].map(|score| step(score, [90, 75, 55, 35]));
        assert_eq!(grades, [0, 0, 1, 1, 2, 2, 3, 3, 4, 4]);
    }
}
