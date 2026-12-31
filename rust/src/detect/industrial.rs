
use super::listeners::{learned, time, Open, Program};
use crate::pcap::block::Block;
use crate::wire::{Reader, Text};
use std::collections::{BTreeMap, HashMap};

const NOT_READ: u8 = 0;
const TAKEN_FOR_ANOTHER: u8 = 4;
const S7COMM: u32 = 1;
const MODBUS: u32 = 2;
const OPC_UA: u32 = 3;

fn line(kind: u8, port: u16, has_traffic: bool, is_learning: bool) -> Option<(u32, bool)> {
    match kind {
        1 => Some((S7COMM, true)),
        2 => Some((MODBUS, true)),
        3 => Some((OPC_UA, true)),
        NOT_READ | TAKEN_FOR_ANOTHER if has_traffic && (kind == NOT_READ || is_learning) => match port {
            102 => Some((S7COMM, false)),
            502 => Some((MODBUS, false)),
            4_840 => Some((OPC_UA, false)),
            _ => None,
        },
        _ => None,
    }
}

pub fn uses(bytes: &[u8]) -> Option<Block> {
    let mut r = Reader::new(bytes);
    let is_learning = r.bool()?;
    let connections = r.list(|r| Some((r.u8()?, r.u16()?, r.bool()?)))?;
    let found: Vec<_> = (0_u32..)
        .zip(&connections)
        .filter_map(|(place, (kind, port, has_traffic))| line(*kind, *port, *has_traffic, is_learning).map(|found| (place, found)))
        .collect();
    let mut out = Block::default();
    out.list(&found, |out, (place, (line, is_seen))| {
        out.u32(*place);
        out.u32(*line);
        out.flag(*is_seen);
    });
    r.is_empty().then_some(out)
}

pub fn observe(bytes: &[u8]) -> Option<Block> {
    let mut r = Reader::new(bytes);
    let (now, is_learning) = (time(&mut r)?, r.bool()?);
    let programs = r.list(Program::read)?;
    let open = r.list(|r| Some(Open { id: r.bytes()?, name: b"", is_unidentified: false, number: r.u32()? }))?;
    if !r.is_empty() {
        return None;
    }
    let known = learned(programs.clone(), &open, now, is_learning);
    let mut out = Block::default();
    out.flag(is_learning || known != programs);
    out.list(&known, |out, program| program.write(out));
    Some(out)
}

struct Use<'a> {
    program: &'a [u8],
    name: &'a [u8],
    line: u32,
    is_seen: bool,
    first: f64,
    is_unidentified: bool,
}

type Chosen<'a> = BTreeMap<u32, (u32, &'a Use<'a>, f64)>;

pub fn findings(bytes: &[u8]) -> Option<Block> {
    let mut r = Reader::new(bytes);
    let now = time(&mut r)?;
    let programs = r.list(Program::read)?;
    let uses = r.list(|r| {
        Some(Use { program: r.bytes()?, name: r.bytes()?, line: r.u32()?, is_seen: r.bool()?, first: time(r)?, is_unidentified: r.bool()? })
    })?;
    let fresh: HashMap<(&Text, u32), f64> =
        programs.iter().flat_map(|program| program.fresh(now).map(move |port| ((&program.id, port.number), port.first))).collect();
    let since: HashMap<(&[u8], u32), f64> = fresh.into_iter().map(|((id, line), first)| ((&**id, line), first)).collect();
    let mut best: BTreeMap<&[u8], Chosen> = BTreeMap::new();
    for (place, found) in (0_u32..).zip(&uses) {
        let Some(began) = since.get(&(found.program, found.line)) else { continue };
        let lines = best.entry(found.name).or_default();
        let is_better = lines.get(&found.line).is_none_or(|(_, known, _)| (!found.is_seen, found.first) < (!known.is_seen, known.first));
        if is_better {
            lines.insert(found.line, (place, found, *began));
        }
    }
    let best: Vec<_> = best.into_iter().collect();
    let mut out = Block::default();
    out.list(&best, |out, (name, lines)| {
        let chosen: Vec<_> = lines.values().collect();
        out.text(name);
        out.flag(chosen.iter().any(|(_, found, _)| found.is_unidentified));
        out.f64(chosen.iter().map(|(_, _, began)| *began).fold(f64::MIN, f64::max));
        out.flag(chosen.iter().any(|(_, found, _)| found.is_seen));
        out.list(&chosen, |out, (place, _, _)| out.u32(*place));
    });
    r.is_empty().then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_decides_and_a_port_only_without_it() {
        assert_eq!(line(1, 9_999, false, false), Some((S7COMM, true)));
        assert_eq!(line(NOT_READ, 4_840, true, false), Some((OPC_UA, false)));
        assert_eq!((line(NOT_READ, 502, false, false), line(NOT_READ, 443, true, false)), (None, None));
        assert_eq!((line(5, 502, true, true), line(TAKEN_FOR_ANOTHER, 102, true, false)), (None, None));
        assert_eq!(line(TAKEN_FOR_ANOTHER, 102, true, true), Some((S7COMM, false)));
        assert_eq!(line(200, 102, true, true), None);
    }

    type Contact = (&'static str, u32, bool, f64, bool);

    fn told(programs: &[(&str, u32, f64)], contacts: &[Contact]) -> Vec<(Text, bool, f64, bool, Vec<u32>)> {
        let mut block = Block::default();
        block.f64(100.0);
        block.list(programs, |out, (id, number, first)| {
            out.text(id.as_bytes());
            out.text(b"");
            out.flag(false);
            out.list(&[(*number, *first)], |out, (number, first)| {
                out.u32(*number);
                out.f64(*first);
                out.f64(0.0);
                out.flag(true);
            });
        });
        block.list(contacts, |out, (id, line, is_seen, first, is_unidentified)| {
            out.text(id.as_bytes());
            out.text(b"node");
            out.u32(*line);
            out.flag(*is_seen);
            out.f64(*first);
            out.flag(*is_unidentified);
        });
        let answer = findings(block.bytes()).unwrap().bytes().to_vec();
        Reader::new(&answer).list(|r| Some((r.text()?, r.bool()?, r.f64()?, r.bool()?, r.list(Reader::u32)?))).unwrap()
    }

    #[test]
    fn a_finding_names_the_earliest_connection_the_latest_time_and_warns_for_any_unknown() {
        let programs = [("a", MODBUS, 10.0), ("b", OPC_UA, 20.0)];
        let contacts = [("a", MODBUS, true, 9.0, false), ("a", MODBUS, true, 7.0, true), ("a", MODBUS, false, 1.0, false), ("b", OPC_UA, false, 3.0, false)];
        assert_eq!(told(&programs, &contacts), [(Text::from(*b"node"), true, 20.0, true, vec![1, 3])]);
        let turned = [contacts[3], contacts[2], contacts[1], contacts[0], ("c", MODBUS, true, 0.0, true), ("a", S7COMM, true, 0.0, true)];
        assert_eq!(told(&programs, &turned), [(Text::from(*b"node"), true, 20.0, true, vec![2, 0])]);
        assert_eq!(told(&programs[1..], &contacts), [(Text::from(*b"node"), false, 20.0, false, vec![3])]);
    }

    #[test]
    fn a_first_look_that_finds_nothing_is_saved() {
        let look = |is_learning: u8| [&0_f64.to_le_bytes()[..], &[is_learning], &[0; 8]].concat();
        let is_saved = |is_learning| observe(&look(is_learning)).map(|block| block.bytes().first() == Some(&1));
        assert_eq!((is_saved(1), is_saved(0)), (Some(true), Some(false)));
    }

    #[test]
    fn broken_blocks_are_refused() {
        assert!(uses(&[0, 1, 0, 0, 0, 0]).is_none() && uses(&[]).is_none() && observe(&[0; 9]).is_none() && findings(&[0; 11]).is_none());
        assert!(uses(&[0, 0, 0, 0, 0]).is_some() && findings(&[0; 16]).is_some() && findings(&[0; 17]).is_none());
    }
}
