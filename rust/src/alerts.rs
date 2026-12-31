
pub mod allowed;
pub mod custom;
pub mod known;
pub mod names;
pub mod presence;

use crate::findings::attack::{KNOWN_SERVICES, RESOLVER_PORTS};
use crate::blocked::Address;
use crate::forest::{outliers, Limits, Point};
use crate::pcap::block::Block;
use crate::registered::PublicSuffixes;
use crate::search::first;
use crate::wire::Reader;
use crate::words::Domains;
use known::{is_benign, is_known_service, is_shared, upload_reason, Providers, Why};
use std::collections::{HashMap, HashSet};

const DISTANT_PAST: f64 = -63_114_076_800.0;
const DISTANT_FUTURE: f64 = 63_113_904_000.0;

const RECENT: f64 = 3_600.0;
const SCAN_PORTS: usize = 20;
const BEACON_SAMPLES: i64 = 12;
const BEACON_SPAN: f64 = 60.0;
const BEACON_INTERVAL: std::ops::RangeInclusive<f64> = 1.0..=600.0;
const LARGE_UPLOAD: u64 = 50 * 1024 * 1024;
const REPEATED_BLOCKS: i64 = 5;
const LONGEST_NAME: usize = 60;
const LONGEST_LABEL: usize = 40;
const THREAT_CRITICAL: i64 = 75;
const THREAT_WEAK: i64 = 50;
const FEWEST_FOR_OUTLIERS: usize = 40;

const DNS: u16 = 53;
const INFO: u8 = 0;
const WARNING: u8 = 1;
const CRITICAL: u8 = 2;

fn later(a: f64, b: f64) -> f64 {
    if b >= a { b } else { a }
}

fn earlier(a: f64, b: f64) -> f64 {
    if b < a { b } else { a }
}


pub struct Name<'a> {
    text: &'a [u8],
    folded: &'a [u8],
}

pub struct Row<'a> {
    index: u32,
    name: u32,
    flags: u8,
    signing: u8,
    ip: &'a [u8],
    host: Option<&'a [u8]>,
    normal: Option<&'a [u8]>,
    address: Option<Address>,
    port: u16,
    transport: u8,
    sent: u64,
    uploaded: u64,
    received: u64,
    count: i64,
    refused: i64,
    first: f64,
    last: f64,
    rule: Option<[u8; 16]>,
}

const LOCAL: u8 = 1;
const WATCHED: u8 = 2;
const DENIED: u8 = 4;
const BY_ADDRESS: u8 = 8;
const KERNEL: u8 = 16;

const DEVELOPER: u8 = 0;
const APPLE: u8 = 1;

impl<'a> Row<'a> {
    fn read(r: &mut Reader<'a>) -> Option<Self> {
        Some(Self {
            index: r.u32()?, name: r.u32()?, flags: r.u8()?, signing: r.u8()?, ip: r.bytes()?, host: r.optional(Reader::bytes)?, normal: r.optional(Reader::bytes)?,
            address: Address::from_bytes(r.bytes()?), port: r.u16()?, transport: r.u8()?, sent: r.u64()?, uploaded: r.u64()?, received: r.u64()?, count: r.i64()?, refused: r.i64()?,
            first: r.f64()?, last: r.f64()?, rule: r.optional(Reader::id)?,
        })
    }

    fn is(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }

    fn is_local(&self) -> bool {
        self.is(LOCAL) || self.address.is_some_and(|a| a.is_local_network())
    }

    fn shown(&self) -> &'a [u8] {
        self.host.unwrap_or(self.ip)
    }

    fn domain(&self) -> &'a [u8] {
        self.normal.or(self.host).unwrap_or_default()
    }

    fn is_at_shared_address(&self) -> bool {
        self.address.is_some_and(is_shared)
    }

    fn pace(&self) -> (f64, f64) {
        let span = self.last - self.first;
        (span / gaps(self.count), span)
    }
}

#[allow(clippy::cast_precision_loss)]
fn gaps(count: i64) -> f64 {
    count.saturating_sub(1).max(1) as f64
}

pub struct Traffic<'a> {
    names: Vec<Name<'a>>,
    rows: Vec<Row<'a>>,
}

impl<'a> Traffic<'a> {
    pub fn read(mut r: Reader<'a>) -> Option<Self> {
        let names = r.list(|r| Some(Name { text: r.bytes()?, folded: r.bytes()? }))?;
        let rows = r.list(Row::read)?;
        (r.is_empty() && rows.iter().all(|row| (row.name as usize) < names.len())).then_some(Self { names, rows })
    }

    fn folded(&self, row: &Row) -> &'a [u8] {
        self.names.get(row.name as usize).map_or(&[], |name| name.folded)
    }
}


#[allow(clippy::cast_precision_loss)]
pub fn features(sent: u64, received: u64, count: i64, first: f64, last: f64, port: u16) -> Point {
    let span = later(0.0, last - first);
    let total = sent.wrapping_add(received) as f64;
    let share = if total > 0.0 { sent as f64 / total } else { 0.0 };
    [(sent as f64).ln_1p(), (received as f64).ln_1p(), (count as f64).ln_1p(), (span / gaps(count)).ln_1p(), span.ln_1p(),
     f64::from(port) / 65_535.0, (total / count.max(1) as f64).ln_1p(), share]
}

#[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation, clippy::cast_sign_loss)]
pub fn budget(count: usize, share: f64, most: u32) -> u32 {
    ((count as f64 * share) as u32).max(1).min(most)
}


#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[repr(u8)]
enum Kind {
    NewHost, Beacon, SuspiciousPort, Cleartext, WatchlistHit, ThreatHit, DnsTunnel, RepeatedBlock, PortScan, UploadSpike, Dga, MlAnomaly,
}

struct Finding {
    kind: Kind,
    severity: u8,
    row: u32,
    at: f64,
    note: u8,
    count: i64,
    value: f64,
    programs: Vec<u32>,
    about: usize,
    host: u32,
}

impl Finding {
    fn new(kind: Kind, severity: u8, row: &Row, at: f64) -> Self {
        Self { kind, severity, row: row.index, at, note: 0, count: 0, value: 0.0, programs: Vec::new(), about: 0, host: row.index }
    }
}

#[derive(Clone, Copy)]
#[repr(u8)]
enum Note {
    None, Shared, Weak,
}

struct Group<'t, 'a> {
    number: usize,
    rows: Vec<&'t Row<'a>>,
    first: f64,
    last: f64,
    is_ignored: bool,
    programs: Vec<u32>,
}

struct Verdict {
    is_malicious: bool,
    score: i64,
    is_about_delivery: bool,
}

pub struct Known<'a> {
    pub cloud: &'a Domains,
    pub providers: &'a Providers,
    pub suffixes: &'a PublicSuffixes,
    pub limits: Limits,
    pub share: f64,
}

struct Lists<'a> {
    now: f64,
    ignored_kinds: u32,
    ignored_hosts: HashSet<&'a [u8]>,
    suspicious_ports: Vec<u16>,
    cleartext_ports: Vec<u16>,
    verdicts: HashMap<&'a [u8], (i64, Verdict)>,
    named_rules: HashSet<[u8; 16]>,
}

impl<'a> Lists<'a> {
    fn read(r: &mut Reader<'a>) -> Option<Self> {
        Some(Self {
            now: r.f64()?, ignored_kinds: r.u32()?, ignored_hosts: r.list(Reader::bytes)?.into_iter().collect(),
            suspicious_ports: r.list(Reader::u16)?, cleartext_ports: r.list(Reader::u16)?,
            verdicts: (0..).zip(r.list(|r| Some((r.bytes()?, Verdict { is_malicious: r.bool()?, score: r.i64()?, is_about_delivery: r.bool()? })))?)
                .map(|(number, (ip, verdict))| (ip, (number, verdict))).collect(),
            named_rules: r.list(Reader::id)?.into_iter().collect(),
        })
    }

    fn ignores(&self, kind: Kind) -> bool {
        self.ignored_kinds >> (kind as u8) & 1 == 1
    }
}

struct Pass<'t, 'a> {
    lists: &'t Lists<'a>,
    traffic: &'t Traffic<'a>,
    known: &'t Known<'t>,
    places: Vec<u32>,
    found: Vec<Finding>,
    positions: HashMap<(Kind, usize), usize>,
}

pub fn evaluate(block: &[u8], known: &Known) -> Option<Block> {
    let mut r = Reader::new(block);
    let lists = Lists::read(&mut r)?;
    let traffic = Traffic::read(r)?;
    let mut order: Vec<u32> = (0u32..).take(traffic.names.len()).collect();
    order.sort_by_key(|number| traffic.names.get(*number as usize).map(|name| name.text));
    let mut places = vec![0; order.len()];
    for (place, number) in (0u32..).zip(&order) {
        if let Some(slot) = places.get_mut(*number as usize) {
            *slot = place;
        }
    }
    let mut pass = Pass { lists: &lists, traffic: &traffic, known, places, found: Vec::new(), positions: HashMap::new() };
    pass.run();
    let mut found = pass.found;
    found.sort_by(|a, b| b.severity.cmp(&a.severity).then(b.at.total_cmp(&a.at)));
    let mut out = Block::default();
    out.list(&found, |out, f| {
        out.u8(f.kind as u8);
        out.u8(f.severity);
        out.u8(f.note);
        out.u32(f.row);
        out.u32(f.host);
        out.f64(f.at);
        out.u64(f.count.cast_unsigned());
        out.f64(f.value);
        out.list(&f.programs, |out, place| out.u32(order.get(*place as usize).copied().unwrap_or(0)));
    });
    Some(out)
}

impl<'t, 'a> Pass<'t, 'a> {
    fn run(&mut self) {
        let remote: Vec<&'t Row<'a>> = self.traffic.rows.iter().filter(|row| !row.is_local()).collect();
        let groups = self.groups(&remote);
        for group in &groups {
            self.destination(group);
            self.verdict(group);
            self.tunnel(group);
            self.blocks(group);
        }
        self.scans(&remote);
        for group in &groups {
            self.uploads(group);
            self.generated(group);
        }
        self.outliers(&remote, &groups);
    }

    fn groups(&self, remote: &[&'t Row<'a>]) -> Vec<Group<'t, 'a>> {
        let mut groups: Vec<Group> = Vec::new();
        let mut numbers: HashMap<&[u8], usize> = HashMap::new();
        for row in remote {
            let number = *numbers.entry(row.shown()).or_insert(groups.len());
            if number == groups.len() {
                let is_ignored = self.lists.ignored_hosts.contains(row.shown());
                groups.push(Group { number, rows: Vec::new(), first: DISTANT_FUTURE, last: DISTANT_PAST, is_ignored, programs: Vec::new() });
            }
            if let Some(group) = groups.get_mut(number) {
                group.rows.push(row);
                group.first = earlier(group.first, row.first);
                group.last = later(group.last, row.last);
            }
        }
        for group in &mut groups {
            group.programs = self.programs(group.rows.iter().copied());
        }
        groups
    }

    fn programs<'r>(&self, rows: impl Iterator<Item = &'r Row<'r>>) -> Vec<u32> {
        let mut programs: Vec<u32> = rows.filter_map(|row| self.places.get(row.name as usize).copied()).collect();
        programs.sort_unstable();
        programs.dedup();
        programs
    }

    fn add(&mut self, group: &Group, finding: Finding) {
        self.add_for(group, finding, group.programs.clone());
    }

    fn add_for(&mut self, group: &Group, mut finding: Finding, programs: Vec<u32>) {
        if self.lists.ignores(finding.kind) || group.is_ignored {
            return;
        }
        finding.about = group.number;
        finding.host = group.rows.first().map_or(finding.row, |row| row.index);
        finding.programs = programs;
        self.keep(finding);
    }

    fn keep(&mut self, finding: Finding) {
        let position = *self.positions.entry((finding.kind, finding.about)).or_insert(self.found.len());
        let Some(known) = self.found.get_mut(position) else { return self.found.push(finding) };
        let mut programs = std::mem::take(&mut known.programs);
        programs.extend(&finding.programs);
        programs.sort_unstable();
        programs.dedup();
        if (finding.severity, finding.at) > (known.severity, known.at) {
            *known = finding;
        }
        known.programs = programs;
    }

    fn destination(&mut self, group: &Group) {
        let (lists, recent) = (self.lists, self.lists.now - RECENT);
        if let Some(row) = group.rows.first().filter(|_| group.first >= recent) {
            self.add(group, Finding::new(Kind::NewHost, INFO, row, earlier(group.first, group.last)));
        }
        for row in &group.rows {
            if let Some((why, mean)) = self.beacon(row) {
                let finding = Finding::new(Kind::Beacon, if why == Why::Nothing { WARNING } else { INFO }, row, row.last);
                self.add(group, Finding { note: why as u8, value: mean, ..finding });
            }
        }
        for row in group.rows.iter().filter(|row| lists.suspicious_ports.contains(&row.port)) {
            let severity = if row.first >= recent { CRITICAL } else { WARNING };
            self.add(group, Finding::new(Kind::SuspiciousPort, severity, row, row.last));
        }
        for row in group.rows.iter().filter(|row| lists.cleartext_ports.contains(&row.port) && (row.sent > 0 || row.received > 0)) {
            self.add(group, Finding::new(Kind::Cleartext, INFO, row, row.last));
        }
        if let Some(row) = group.rows.iter().find(|row| row.is(WATCHED)) {
            let is_edge = group.rows.iter().all(|row| self.is_cloud_edge(row));
            self.add(group, Finding::new(Kind::WatchlistHit, if is_edge { INFO } else { WARNING }, row, group.last));
        }
    }

    fn is_cloud_edge(&self, row: &Row) -> bool {
        row.host.is_some_and(|host| self.known.cloud.find(host).is_some())
    }

    fn beacon(&self, row: &Row) -> Option<(Why, f64)> {
        let (mean, span) = row.pace();
        let is_regular = row.count >= BEACON_SAMPLES && span >= BEACON_SPAN && BEACON_INTERVAL.contains(&mean);
        if !is_regular || KNOWN_SERVICES.iter().any(|ip| ip.as_bytes() == row.ip) || RESOLVER_PORTS.contains(&row.port) {
            return None;
        }
        let why = if is_benign(row.host, row.ip) || is_known_service(row.domain()) {
            Why::KnownService
        } else if self.is_agent_at_its_provider(row) {
            Why::Agent
        } else if row.rule.is_some_and(|rule| self.lists.named_rules.contains(&rule)) {
            Why::NamedRule
        } else {
            Why::Nothing
        };
        Some((why, mean))
    }

    fn is_agent_at_its_provider(&self, row: &Row) -> bool {
        self.known.providers.is_client(self.traffic.folded(row)) && self.known.providers.find(row.domain(), self.known.suffixes).is_some()
    }

    fn verdict(&mut self, group: &Group<'t, 'a>) {
        let lists = self.lists;
        let of = |row: &&'t Row<'a>| lists.verdicts.get(row.ip).map(|found| (*row, found));
        let Some((row, (number, verdict))) = group.rows.iter().filter_map(of).find(|(_, (_, v))| v.is_malicious)
            .or_else(|| group.rows.iter().find_map(of)) else { return };
        let is_shared = verdict.is_about_delivery && group.rows.iter().any(|row| row.host.is_some())
            || group.rows.iter().any(|row| row.is_at_shared_address() || self.is_cloud_edge(row));
        let (severity, note) = if is_shared {
            (INFO, Note::Shared)
        } else if !verdict.is_malicious && verdict.score < THREAT_WEAK {
            (INFO, Note::Weak)
        } else if verdict.is_malicious && verdict.score >= THREAT_CRITICAL {
            (CRITICAL, Note::None)
        } else {
            (WARNING, Note::None)
        };
        let finding = Finding::new(Kind::ThreatHit, severity, row, group.last);
        self.add(group, Finding { note: note as u8, count: *number, ..finding });
    }

    fn tunnel(&mut self, group: &Group) {
        let is_long = |host: &[u8]| length(host) > LONGEST_NAME || host.split(|byte| *byte == b'.').any(|label| length(label) > LONGEST_LABEL);
        if let Some(row) = group.rows.iter().find(|row| row.port == DNS && row.host.is_some_and(is_long)) {
            self.add(group, Finding::new(Kind::DnsTunnel, WARNING, row, row.last));
        }
    }

    fn blocks(&mut self, group: &Group) {
        let denied = || group.rows.iter().copied().filter(|row| row.is(DENIED) && row.refused > 0);
        let count = denied().fold(0i64, |sum, row| sum.saturating_add(row.refused));
        let Some(row) = denied().next().filter(|_| count >= REPEATED_BLOCKS) else { return };
        let is_shared_only = denied().all(|row| row.is(BY_ADDRESS) && row.host.is_some() && row.is_at_shared_address());
        let finding = Finding::new(Kind::RepeatedBlock, if is_shared_only { INFO } else { WARNING }, row, group.last);
        let programs = self.programs(denied());
        self.add_for(group, Finding { note: is_shared_only.into(), count, ..finding }, programs);
    }

    fn scans(&mut self, remote: &[&'t Row<'a>]) {
        if self.lists.ignores(Kind::PortScan) {
            return;
        }
        let mut programs: Vec<(&Row, HashSet<u16>, f64)> = Vec::new();
        let mut numbers: HashMap<u32, usize> = HashMap::new();
        for row in remote.iter().filter(|row| !RESOLVER_PORTS.contains(&row.port) && row.first >= self.lists.now - RECENT) {
            let number = *numbers.entry(row.name).or_insert(programs.len());
            if number == programs.len() {
                programs.push((row, HashSet::new(), DISTANT_PAST));
            }
            if let Some((_, ports, last)) = programs.get_mut(number) {
                ports.insert(row.port);
                *last = later(*last, row.last);
            }
        }
        for (row, ports, last) in programs.into_iter().filter(|(_, ports, _)| ports.len() >= SCAN_PORTS) {
            let finding = Finding::new(Kind::PortScan, WARNING, row, last);
            let programs = self.programs(std::iter::once(row));
            self.keep(Finding { about: row.name as usize, count: i64::try_from(ports.len()).unwrap_or(i64::MAX), programs, ..finding });
        }
    }

    fn uploads(&mut self, group: &Group) {
        let rows: Vec<&Row> = group.rows.iter().copied().filter(|row| row.uploaded >= LARGE_UPLOAD).collect();
        let judged = rows.iter().rev().map(|row| {
            let why = if self.is_agent_at_its_provider(row) { Why::Agent } else { upload_reason(row, self.traffic.folded(row)) };
            (if why == Why::Nothing { WARNING } else { INFO }, row.uploaded, *row, why)
        });
        let Some((severity, bytes, row, why)) = judged.max_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)).then(a.2.last.total_cmp(&b.2.last))) else { return };
        let finding = Finding { note: why as u8, count: i64::try_from(bytes).unwrap_or(i64::MAX), ..Finding::new(Kind::UploadSpike, severity, row, row.last) };
        let programs = self.programs(rows.iter().copied());
        self.add_for(group, finding, programs);
    }

    fn generated(&mut self, group: &Group) {
        let Some(row) = group.rows.first().filter(|row| !row.shown().contains(&b':')) else { return };
        if names::generated(row.domain(), self.known.cloud, self.known.suffixes).is_some() {
            self.add(group, Finding::new(Kind::Dga, WARNING, row, group.last));
        }
    }

    fn outliers(&mut self, remote: &[&'t Row<'a>], groups: &[Group<'t, 'a>]) {
        let rows: Vec<&Row> = remote.iter().copied().filter(|row| !row.is(DENIED) && row.refused < row.count.max(1)).collect();
        if self.lists.ignores(Kind::MlAnomaly) || rows.len() < FEWEST_FOR_OUTLIERS {
            return;
        }
        let points: Vec<Point> = rows.iter().map(|row| features(row.sent, row.received, row.count, row.first, row.last, row.port)).collect();
        let watched: Vec<bool> = rows.iter().map(|row| row.is(WATCHED)).collect();
        let limits = Limits { most: budget(rows.len(), self.known.share, self.known.limits.most), ..self.known.limits };
        let mut seen = HashSet::new();
        for outlier in outliers(&points, &watched, &limits) {
            let Some(row) = rows.get(outlier.index as usize) else { continue };
            let Some(group) = groups.iter().find(|group| group.rows.first().is_some_and(|first| first.shown() == row.shown())) else { continue };
            if !seen.insert(group.number) {
                continue;
            }
            let is_corroborated = self.found.iter().any(|f| f.about == group.number && f.kind != Kind::PortScan && f.severity >= WARNING);
            let finding = Finding::new(Kind::MlAnomaly, if is_corroborated { WARNING } else { INFO }, row, group.last);
            let note = u8::try_from(outlier.feature).unwrap_or(0);
            self.add(group, Finding { note, value: outlier.score, count: outlier.deviation.to_bits().cast_signed(), ..finding });
        }
    }
}

fn length(text: &[u8]) -> usize {
    std::iter::successors(first(text), |(_, rest)| first(rest)).count()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_damaged_block_is_refused() {
        let known = Known { cloud: &Domains::default(), providers: &Providers::default(), suffixes: &PublicSuffixes::default(), limits: Limits::default(), share: 0.01 };
        let mut whole = [0f64.to_le_bytes().to_vec(), vec![0; 4 * 8]].concat();
        assert!(evaluate(&whole, &known).is_some());
        assert!((0..whole.len()).all(|length| evaluate(&whole[..length], &known).is_none()));
        whole.push(0);
        assert!(evaluate(&whole, &known).is_none());
        let row = [vec![0; 10], vec![0; 4 + 1 + 1 + 4 + 2 + 1 + 8 * 7 + 1]].concat();
        let traffic = |names: &[u8]| [names, &1u32.to_le_bytes(), &row].concat();
        assert!(Traffic::read(Reader::new(&traffic(&[0; 4]))).is_none());
        assert!(Traffic::read(Reader::new(&traffic(&[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]))).is_some());
    }

    struct Sent {
        host: &'static str,
        name: u32,
        denied: bool,
        count: i64,
        refused: i64,
        moved: u64,
    }

    fn found(rows: &[Sent], kind: Kind) -> Vec<(u32, i64, Vec<u32>)> {
        let mut block = [100_000f64.to_le_bytes().to_vec(), vec![0; 4 * 6]].concat();
        let text = |block: &mut Vec<u8>, text: &str| {
            block.extend(u32::try_from(text.len()).unwrap().to_le_bytes());
            block.extend(text.as_bytes());
        };
        block.extend(2u32.to_le_bytes());
        for name in ["one", "one", "two", "two"] {
            text(&mut block, name);
        }
        block.extend(u32::try_from(rows.len()).unwrap().to_le_bytes());
        for (index, row) in (0u32..).zip(rows) {
            block.extend(index.to_le_bytes());
            block.extend(row.name.to_le_bytes());
            block.extend([if row.denied { DENIED } else { 0 }, DEVELOPER]);
            text(&mut block, "203.0.113.9");
            block.push(1);
            text(&mut block, row.host);
            block.push(0);
            block.extend(4u32.to_le_bytes());
            block.extend([203, 0, 113, 9]);
            block.extend(443u16.to_le_bytes());
            block.push(0);
            for number in [row.moved, 0, row.moved] {
                block.extend(number.to_le_bytes());
            }
            block.extend(row.count.to_le_bytes());
            block.extend(row.refused.to_le_bytes());
            block.extend(1_000f64.to_le_bytes());
            block.extend(2_000f64.to_le_bytes());
            block.push(0);
        }
        let limits = Limits { score: 0.65, watched_score: 0.6, extreme_score: 0.6, deviation: 3.5, extreme_deviation: 8.0, volumes: 0b101_1111, most: 5 };
        let known = Known { cloud: &Domains::default(), providers: &Providers::default(), suffixes: &PublicSuffixes::default(), limits, share: 0.05 };
        let answer = evaluate(&block, &known).unwrap();
        let mut r = Reader::new(answer.bytes());
        let all = r.list(|r| {
            let (number, _, _, row, _, _, count, _) = (r.u8()?, r.u8()?, r.u8()?, r.u32()?, r.u32()?, r.f64()?, r.i64()?, r.f64()?);
            Some((number, row, count, r.list(Reader::u32)?))
        });
        all.unwrap().into_iter().filter(|(number, ..)| *number == kind as u8).map(|(_, row, count, programs)| (row, count, programs)).collect()
    }

    #[test]
    fn a_repeated_block_counts_what_was_refused() {
        let row = |name, refused| Sent { host: "blocked.example", name, denied: true, count: 50, refused, moved: 0 };
        assert!(found(&[row(0, 0), row(0, REPEATED_BLOCKS - 1)], Kind::RepeatedBlock).is_empty());
        assert_eq!(found(&[row(0, 0), row(1, 6)], Kind::RepeatedBlock), [(1, 6, vec![1])]);
    }

    #[test]
    fn what_was_refused_whole_is_no_outlier() {
        let usual = |_| Sent { host: "usual.example", name: 0, denied: false, count: 2, refused: 0, moved: 1_000 };
        let with = |refused| (1..60).map(usual).chain([Sent { host: "odd.example", name: 1, denied: false, count: 900, refused, moved: 4_000_000 }]).collect::<Vec<_>>();
        let odd = |rows: &[Sent]| found(rows, Kind::MlAnomaly).iter().any(|(row, ..)| *row == 59);
        assert!(odd(&with(0)) && odd(&with(899)));
        assert!(!odd(&with(900)));
    }

    #[test]
    fn numbers_at_their_limits() {
        assert_eq!((budget(0, 0.01, 5), budget(300, 0.01, 5), budget(9_000, 0.01, 5)), (1, 3, 5));
        assert!(features(u64::MAX, u64::MAX, i64::MIN, 5.0, 1.0, 0).iter().take(2).all(|n| n.is_finite()));
        assert_eq!(features(0, 0, 1, 0.0, 0.0, 65_535), [0.0, 0.0, 2f64.ln(), 0.0, 0.0, 1.0, 0.0, 0.0]);
        assert_eq!((later(1.0, f64::NAN), earlier(1.0, f64::NAN), later(1.0, 2.0)), (1.0, 1.0, 2.0));
    }
}
