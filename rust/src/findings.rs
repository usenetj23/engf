
pub mod attack;
pub mod advice;
pub mod audit;
pub mod chain;
pub mod fatigue;
pub mod incidents;
pub mod kinds;
pub mod lookups;
pub mod moves;
pub mod notices;
pub mod offense;
pub mod feed;
pub mod privacy;
pub mod program;
pub mod volume;
pub mod spoof;
pub mod uploads;
pub mod window;

use crate::address::Ip;
use crate::dns::lowered;
use crate::foreign::trimmed;
use crate::pcap::block::Block;
use crate::wire::Reader;
use kinds::Kind;
use notices::{LaunchItem, Notice, OwnSignature};
use offense::{Offense, Policy};
use std::collections::{BTreeMap, BTreeSet, HashMap};

const SECONDS_TO_1970: f64 = 978_307_200.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

impl Severity {
    fn read(r: &mut Reader) -> Option<Self> {
        [Self::Info, Self::Warning, Self::Critical].get(usize::from(r.u8()?)).copied()
    }
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub kind: Kind,
    pub severity: Severity,
    pub at: f64,
    pub entity: String,
    pub programs: Vec<String>,
}

fn text(r: &mut Reader) -> Option<String> {
    Some(String::from_utf8_lossy(r.bytes()?).into_owned())
}

fn plain<'a>(r: &mut Reader<'a>) -> Option<&'a str> {
    std::str::from_utf8(r.bytes()?).ok()
}

impl Finding {
    pub fn read(r: &mut Reader) -> Option<Self> {
        Some(Self { kind: Kind::read(r)?, severity: Severity::read(r)?, at: r.f64()?, entity: text(r)?, programs: r.list(text)? })
    }
}

#[derive(Debug, PartialEq)]
pub struct Merged {
    pub place: usize,
    pub programs: Option<Vec<usize>>,
}

pub fn merge(findings: &[Finding]) -> Vec<Merged> {
    struct Group<'a> {
        place: usize,
        rank: (Severity, f64),
        count: usize,
        programs: BTreeMap<&'a str, usize>,
    }
    let mut groups: Vec<Group> = Vec::new();
    let mut known: HashMap<(Kind, &str), usize> = HashMap::new();
    let mut names = 0usize;
    for (place, finding) in findings.iter().enumerate() {
        let number = *known.entry((finding.kind, &finding.entity)).or_insert(groups.len());
        if number == groups.len() {
            groups.push(Group { place, rank: (finding.severity, finding.at), count: 0, programs: BTreeMap::new() });
        }
        let first_name = names;
        names = names.saturating_add(finding.programs.len());
        let Some(group) = groups.get_mut(number) else { continue };
        group.count = group.count.saturating_add(1);
        if (finding.severity, finding.at) > group.rank {
            (group.place, group.rank) = (place, (finding.severity, finding.at));
        }
        for (name, number) in finding.programs.iter().zip(first_name..) {
            group.programs.entry(name).or_insert(number);
        }
    }
    let merged = |group: Group| Merged { place: group.place, programs: (group.count > 1).then(|| group.programs.into_values().collect()) };
    groups.into_iter().map(merged).collect()
}

fn families<'a>(findings: impl Iterator<Item = &'a Finding>) -> BTreeSet<&'static str> {
    findings.filter(|f| f.severity > Severity::Info).filter_map(|f| f.kind.family()).collect()
}

pub fn answer(question: u8, block: &[u8]) -> Option<Block> {
    let r = &mut Reader::new(block);
    let mut out = Block::default();
    match question {
        0 => out.list(Kind::ALL, |out, kind| {
            out.text(kind.name());
            out.flag(kind.is_about_host());
            out.u8(kind.advice() as u8);
        }),
        1 => out.list(&merge(&r.list(Finding::read)?), |out, merged| {
            out.count(merged.place);
            out.optional(merged.programs.as_ref(), |out, programs| out.list(programs, |out, place| out.count(*place)));
        }),
        2 => {
            let window = r.f64()?;
            out.list(&incidents::group(&r.list(Finding::read)?, window), |out, incident| incident.write(out));
        }
        3 => {
            let (now, window) = (r.f64()?, r.f64()?);
            fatigue::analyze(&r.list(|r| Some((Kind::read(r)?, r.f64()?)))?, now, window).write(&mut out);
        }
        4 => {
            let address = r.bytes().and_then(|bytes| std::str::from_utf8(bytes).ok())?;
            out.flag(attack::is_protected(address));
            out.flag(attack::is_known_service(address));
        }
        5 => {
            let known = r.optional(Offense::read)?;
            let offense = Offense::with(known, r.f64()?, r.f64()?, r.bool()?);
            out.u64(offense.count.cast_unsigned());
            out.flag(offense.is_lasting);
            out.f64(offense.last);
        }
        6 => {
            let policy = Policy::read(r)?;
            let (offense, base, now) = (r.optional(Offense::read)?, r.f64()?, r.f64()?);
            let tier = offense.map_or(0, |offense| offense.tier(policy, now));
            out.u64(tier.cast_unsigned());
            out.f64(offense::seconds(policy, base, tier));
        }
        7 => out.u8(Notice::read(r)?.severity() as u8),
        8 => {
            let known = r.optional(plain)?;
            let judged = LaunchItem { path: plain(r)?, libraries: r.optional(plain)?, is_unreadable: r.bool()? }.judge(known);
            out.flag(judged.is_new);
            out.optional(judged.remember, Block::text);
        }
        9 => {
            let own = OwnSignature {
                team: r.optional(plain)?, is_app_valid: r.bool()?, filter: r.optional(|r| Some((r.bool()?, r.optional(plain)?)))?,
                running_version: r.optional(plain)?, expected_version: plain(r)?,
            };
            out.optional(own.problems(), |out, problems| {
                out.list(&problems, |out, problem| out.u8(*problem as u8));
                out.flag(notices::is_version_only(&problems));
            });
        }
        10 => return audit::audit(r),
        11 => return privacy::privacy(r),
        12 => return volume::volume(r),
        13 => return feed::kept(r),
        14 => return feed::takes_place(r),
        15 => return feed::criticals(r),
        16 => return program::warnings(r),
        17 => out.text(program::visible(std::str::from_utf8(r.bytes()?).ok()?)),
        _ => return None,
    }
    Some(out)
}

fn program(finding: &Finding) -> Option<&str> {
    finding.programs.iter().map(|name| trimmed(name)).find(|name| !name.is_empty())
}

fn is_address(text: &str) -> bool {
    Ip::read(text).is_some()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn finding(kind: Kind, severity: Severity, entity: &str, programs: &[&str], at: f64) -> Finding {
        Finding { kind, severity, at, entity: entity.into(), programs: programs.iter().map(|name| (*name).into()).collect() }
    }

    #[test]
    fn equal_findings_become_the_worst_and_latest_with_every_program() {
        use Severity::{Critical, Info, Warning};
        let list = [
            finding(Kind::Beacon, Warning, "a", &["z", "m"], 5.0),
            finding(Kind::Dga, Info, "a", &["q", "q", "b"], 1.0),
            finding(Kind::Beacon, Warning, "a", &["b", "m"], 6.0),
            finding(Kind::Beacon, Warning, "a", &[], 6.0),
            finding(Kind::Beacon, Critical, "b", &[], 1.0),
            finding(Kind::Beacon, Info, "b", &["c"], 9.0),
        ];
        assert_eq!(
            merge(&list),
            [
                Merged { place: 2, programs: Some(vec![5, 1, 0]) },
                Merged { place: 1, programs: None },
                Merged { place: 4, programs: Some(vec![7]) },
            ]
        );
        assert_eq!(merge(&[]), []);
    }

    #[test]
    fn a_broken_block_gives_nothing() {
        for question in 1..=u8::MAX {
            for block in [&[][..], &[1], &[255; 9], &[1, 0, 0, 0, 200, 0], &[0; 11]] {
                let _ = answer(question, block);
            }
            assert!(answer(question, &[255; 40]).is_none());
        }
        assert!(answer(1, &[0; 4]).is_some_and(|block| block.bytes() == [0; 4]));
        assert!(answer(1, &[1, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).is_none());
        assert!(answer(1, &[1, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).is_some());
    }
}
