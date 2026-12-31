
use super::{Kind, Severity};
use crate::pcap::block::Block;
use crate::wire::Reader;
use std::collections::{HashMap, HashSet};

const REMEMBERED: f64 = 86_400.0;

struct Told<'a> {
    kind: Kind,
    when: f64,
    entity: &'a [u8],
    is_asked: bool,
    is_normal: bool,
}

pub fn kept(r: &mut Reader) -> Option<Block> {
    let kinds = r.list(Kind::read)?;
    let hosts: HashSet<&[u8]> = r.list(Reader::bytes)?.into_iter().collect();
    let cleared = r.optional(Reader::f64)?;
    let findings = r.list(|r| Some(Told { kind: Kind::read(r)?, when: r.f64()?, entity: r.bytes()?, is_asked: r.bool()?, is_normal: r.bool()? }))?;
    let stays = |told: &Told| {
        !told.is_normal && !kinds.contains(&told.kind) && !(told.is_asked && hosts.contains(told.entity)) && cleared.is_none_or(|cleared| told.when > cleared)
    };
    let places: Vec<usize> = findings.iter().enumerate().filter(|(_, told)| stays(told)).map(|(place, _)| place).collect();
    let mut out = Block::default();
    out.list(&places, |out, place| out.count(*place));
    Some(out)
}

pub fn takes_place(r: &mut Reader) -> Option<Block> {
    let cleared = r.optional(Reader::f64)?;
    let (when, known, new) = (r.f64()?, (Severity::read(r)?, r.u64()?), (Severity::read(r)?, r.u64()?));
    let mut out = Block::default();
    out.flag(cleared.is_some_and(|cleared| when <= cleared) || known <= new);
    Some(out)
}

pub fn criticals(r: &mut Reader) -> Option<Block> {
    let now = r.f64()?;
    let handled = r.list(|r| r.bytes().zip(r.f64()))?;
    let findings = r.list(|r| Some((r.bytes()?, Kind::read(r)?, Severity::read(r)?)))?;
    let shown: HashSet<&[u8]> = findings.iter().map(|(id, ..)| *id).collect();
    let is_known = |id: &[u8], when: f64| when >= now - REMEMBERED || shown.contains(id);
    let known: HashMap<&[u8], f64> = handled.iter().copied().filter(|(id, when)| is_known(id, *when)).collect();
    let forgotten: Vec<usize> = handled.iter().enumerate().filter(|(_, (id, when))| !is_known(id, *when)).map(|(place, _)| place).collect();
    let new: Vec<(usize, Kind)> = findings.iter().enumerate()
        .filter(|(_, (id, _, severity))| *severity == Severity::Critical && !known.contains_key(id)).map(|(place, (_, kind, _))| (place, *kind)).collect();
    let mut out = Block::default();
    out.list(&forgotten, |out, place| out.count(*place));
    out.list(&new, |out, (place, _)| out.count(*place));
    out.flag(new.iter().any(|(_, kind)| *kind != Kind::SelfIntegrity));
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::Writer;

    fn places(block: &Block) -> Vec<u64> {
        Reader::new(block.bytes()).list(Reader::u64).unwrap()
    }

    #[test]
    fn what_the_user_ignored_or_cleared_goes() {
        let of = |cleared: Option<f64>| {
            let mut w = Writer::default();
            w.list(&[Kind::Dga], |w, kind| w.u8(*kind as u8));
            w.texts(&["quiet.example"]);
            w.optional(cleared, |w, cleared| w.real(cleared));
            let rows = [
                (Kind::Beacon, 5.0, "a", true, false), (Kind::Dga, 9.0, "a", true, false), (Kind::Beacon, 9.0, "quiet.example", true, false),
                (Kind::Beacon, 9.0, "quiet.example", false, false), (Kind::Beacon, 9.0, "a", true, true), (Kind::Beacon, 5.5, "b", true, false),
            ];
            w.list(&rows, |w, (kind, when, entity, is_asked, is_normal)| {
                w.u8(*kind as u8);
                w.real(*when);
                w.text(entity);
                w.flag(*is_asked);
                w.flag(*is_normal);
            });
            places(&kept(&mut Reader::new(&w.bytes)).unwrap())
        };
        assert_eq!(of(None), [0, 3, 5]);
        assert_eq!(of(Some(5.0)), [3, 5]);
    }

    #[test]
    fn a_weaker_upload_leaves_the_one_kept() {
        use Severity::{Critical, Warning};
        let of = |cleared: Option<f64>, known: (Severity, u64), new: (Severity, u64)| {
            let mut w = Writer::default();
            w.optional(cleared, |w, cleared| w.real(cleared));
            w.real(10.0);
            for (severity, bytes) in [known, new] {
                w.u8(severity as u8);
                w.raw(&bytes.to_le_bytes());
            }
            Reader::new(takes_place(&mut Reader::new(&w.bytes)).unwrap().bytes()).bool().unwrap()
        };
        assert!(!of(None, (Critical, 5), (Warning, 9)) && !of(None, (Warning, 9), (Warning, 8)) && !of(Some(9.0), (Warning, 9), (Warning, 8)));
        assert!(of(None, (Warning, 9), (Critical, 5)) && of(None, (Warning, 9), (Warning, 9)) && of(Some(10.0), (Critical, 9), (Warning, 8)));
    }

    #[test]
    fn a_critical_finding_is_new_once_a_day() {
        use Severity::{Critical, Warning};
        let of = |handled: &[(&str, f64)], findings: &[(&str, Kind, Severity)]| {
            let mut w = Writer::default();
            w.real(REMEMBERED + 100.0);
            w.list(handled, |w, (id, when)| {
                w.text(id);
                w.real(*when);
            });
            w.list(findings, |w, (id, kind, severity)| {
                w.text(id);
                w.u8(*kind as u8);
                w.u8(*severity as u8);
            });
            let block = criticals(&mut Reader::new(&w.bytes)).unwrap();
            let r = &mut Reader::new(block.bytes());
            (r.list(Reader::u64).unwrap(), r.list(Reader::u64).unwrap(), r.bool().unwrap())
        };
        let handled = [("old", 99.0), ("day", 100.0), ("shown", 1.0), ("still", 100.0)];
        let findings = [("shown", Kind::Beacon, Critical), ("new", Kind::Beacon, Critical), ("mild", Kind::Beacon, Warning), ("day", Kind::Beacon, Critical)];
        assert_eq!(of(&handled, &findings), (vec![0], vec![1], true));
        assert_eq!(of(&[], &[("self", Kind::SelfIntegrity, Critical)]), (vec![], vec![0], false));
        assert_eq!(of(&[], &[("self", Kind::SelfIntegrity, Critical), ("x", Kind::Dga, Critical)]).2, true);
        assert_eq!(of(&[("mild", 1.0)], &[("mild", Kind::Beacon, Warning)]), (vec![], vec![], false));
    }
}
