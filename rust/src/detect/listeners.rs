
use crate::pcap::block::Block;
use crate::wire::{Reader, Text};
use std::collections::{BTreeMap, BTreeSet, HashMap};

const DAY: f64 = 86_400.0;
const FIRST_DYNAMIC: u32 = 49_152;
const MOST_PORTS: usize = 10;
const FORGOTTEN: f64 = 60.0 * DAY;
pub const LEARNING_LOOKS: u32 = 1_440;
const LOOKS_SAVED: u32 = 60;

#[derive(Clone, PartialEq)]
pub struct Port {
    pub number: u32,
    pub first: f64,
    pub day: f64,
    pub is_new: bool,
}

#[derive(Clone, PartialEq)]
pub struct Program {
    pub id: Text,
    pub name: Text,
    pub is_unidentified: bool,
    pub ports: Vec<Port>,
}

pub struct Open<'a> {
    pub id: &'a [u8],
    pub name: &'a [u8],
    pub is_unidentified: bool,
    pub number: u32,
}

pub fn time(r: &mut Reader) -> Option<f64> {
    r.f64().filter(|time| time.is_finite())
}

fn is_same(a: u32, b: u32) -> bool {
    a == b || a.min(b) >= FIRST_DYNAMIC
}

impl Program {
    pub fn read(r: &mut Reader) -> Option<Self> {
        let (id, name, is_unidentified) = (r.text()?, r.text()?, r.bool()?);
        Some(Self { id, name, is_unidentified, ports: r.list(|r| Some(Port { number: r.u32()?, first: time(r)?, day: time(r)?, is_new: r.bool()? }))? })
    }

    pub fn write(&self, out: &mut Block) {
        out.text(&self.id);
        out.text(&self.name);
        out.flag(self.is_unidentified);
        out.list(&self.ports, |out, port| {
            out.u32(port.number);
            out.f64(port.first);
            out.f64(port.day);
            out.flag(port.is_new);
        });
    }

    pub fn fresh(&self, now: f64) -> impl Iterator<Item = &Port> {
        self.ports.iter().filter(move |port| port.is_new && port.first >= now - DAY && port.first <= now)
    }
}

pub fn learned(mut programs: Vec<Program>, open: &[Open], now: f64, is_learning: bool) -> Vec<Program> {
    let today = (now / DAY).floor() * DAY;
    let mut places: HashMap<Text, usize> = programs.iter().enumerate().map(|(place, program)| (program.id.clone(), place)).collect();
    for program in &mut programs {
        program.ports.retain(|port| port.day >= now - FORGOTTEN);
    }
    for Open { id, name, is_unidentified, number } in open {
        let place = *places.entry((*id).into()).or_insert(programs.len());
        if place == programs.len() {
            programs.push(Program { id: (*id).into(), name: (*name).into(), is_unidentified: *is_unidentified, ports: Vec::new() });
        }
        let Some(program) = programs.get_mut(place) else { continue };
        if *program.name != **name {
            program.name = (*name).into();
        }
        program.is_unidentified = *is_unidentified;
        if let Some(port) = program.ports.iter_mut().find(|port| is_same(port.number, *number)) {
            port.day = port.day.max(today);
        } else if program.ports.len() < MOST_PORTS {
            program.ports.push(Port { number: *number, first: now, day: today, is_new: !is_learning });
        }
    }
    programs.retain(|program| !program.ports.is_empty());
    programs
}

pub fn observe(bytes: &[u8]) -> Option<Block> {
    let mut r = Reader::new(bytes);
    let (now, looks) = (time(&mut r)?, r.u32()?);
    let programs = r.list(Program::read)?;
    let open = r.list(|r| Some(Open { id: r.bytes()?, name: r.bytes()?, is_unidentified: r.bool()?, number: r.u32()? }))?;
    if !r.is_empty() {
        return None;
    }
    let last = programs.iter().flat_map(|program| &program.ports).map(|port| port.day).reduce(f64::max);
    let done = if last.is_some_and(|last| now - last > FORGOTTEN) { 0 } else { looks };
    let is_learning = done < LEARNING_LOOKS;
    let looks = done.saturating_add(1).min(LEARNING_LOOKS);
    let is_counted = is_learning && (done.is_multiple_of(LOOKS_SAVED) || looks == LEARNING_LOOKS);
    let known = learned(programs.clone(), &open, now, is_learning);
    let mut out = Block::default();
    out.flag(is_counted || known != programs);
    out.u32(looks);
    out.list(&known, |out, program| program.write(out));
    Some(out)
}

pub fn findings(bytes: &[u8]) -> Option<Block> {
    let mut r = Reader::new(bytes);
    let now = time(&mut r)?;
    let programs = r.list(Program::read)?;
    let mut found: BTreeMap<&[u8], (bool, f64, BTreeSet<u32>)> = BTreeMap::new();
    for program in &programs {
        for port in program.fresh(now) {
            let (is_unidentified, latest, ports) = found.entry(&program.name).or_insert((false, port.first, BTreeSet::new()));
            *is_unidentified |= program.is_unidentified;
            *latest = latest.max(port.first);
            ports.insert(port.number);
        }
    }
    let found: Vec<_> = found.into_iter().collect();
    let mut out = Block::default();
    out.list(&found, |out, (name, (is_unidentified, latest, ports))| {
        out.text(name);
        out.flag(*is_unidentified);
        out.f64(*latest);
        let ports: Vec<u32> = ports.iter().copied().collect();
        out.list(&ports, |out, port| out.u32(*port));
    });
    r.is_empty().then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::Writer;

    const NONE: &[u8] = &[0; 4];

    fn look(day: f64, looks: u32, known: &[u8], open: &[(&str, u32)]) -> Vec<u8> {
        let mut w = Writer::default();
        w.raw(&(day * DAY).to_le_bytes());
        w.raw(&looks.to_le_bytes());
        w.raw(known);
        w.count(open.len());
        for (id, number) in open {
            w.bytes(id.as_bytes());
            w.bytes(id.to_uppercase().as_bytes());
            w.raw(&[1]);
            w.raw(&number.to_le_bytes());
        }
        w.bytes
    }

    fn input(day: f64, is_learning: bool, known: &[u8], open: &[(&str, u32)]) -> Vec<u8> {
        look(day, if is_learning { 0 } else { LEARNING_LOOKS }, known, open)
    }

    fn after(day: f64, is_learning: bool, known: &[u8], open: &[(&str, u32)]) -> Vec<u8> {
        observe(&input(day, is_learning, known, open)).and_then(|block| block.bytes().get(5..).map(<[u8]>::to_vec)).unwrap_or_default()
    }

    fn saved_and_looks(looks: u32, day: f64, known: &[u8]) -> (bool, u32) {
        let block = observe(&look(day, looks, known, &[("ssh", 22)])).map(|block| block.bytes().to_vec()).unwrap_or_default();
        let mut r = Reader::new(&block);
        (r.bool().unwrap_or_default(), r.u32().unwrap_or_default())
    }

    #[test]
    fn looks_are_counted_and_saved_now_and_then() {
        let known = after(0.0, true, NONE, &[("ssh", 22)]);
        assert_eq!(saved_and_looks(0, 0.0, NONE), (true, 1));
        assert_eq!(saved_and_looks(61, 0.0, &known), (false, 62));
        assert_eq!(saved_and_looks(120, 0.0, &known), (true, 121));
        assert_eq!(saved_and_looks(LEARNING_LOOKS - 1, 0.0, &known), (true, LEARNING_LOOKS));
        assert_eq!(saved_and_looks(LEARNING_LOOKS, 0.0, &known), (false, LEARNING_LOOKS));
        assert_eq!(saved_and_looks(u32::MAX, 0.0, &known), (false, LEARNING_LOOKS));
        assert_eq!(saved_and_looks(LEARNING_LOOKS, 61.0, &known), (true, 1));
    }

    #[test]
    fn a_finding_names_the_new_ports_of_a_name_for_a_day() {
        let known = after(0.0, true, NONE, &[("ssh", 22)]);
        let found = after(1.0, false, &known, &[("ssh", 2_222), ("ssh", 80), ("web", 443)]);
        let told = |day: f64| {
            let block = findings(&[&(day * DAY).to_le_bytes()[..], &found].concat()).map(|block| block.bytes().to_vec()).unwrap_or_default();
            Reader::new(&block).list(|r| Some((r.text()?, r.bool()?, r.f64()?, r.list(Reader::u32)?))).unwrap_or_default()
        };
        let expected: Vec<(Text, bool, f64, Vec<u32>)> = vec![(Box::from(*b"SSH"), true, DAY, vec![80, 2_222]), (Box::from(*b"WEB"), true, DAY, vec![443])];
        assert_eq!(told(1.5), expected);
        assert!(told(2.1).is_empty() && told(0.5).is_empty());
        assert!(findings(&found).is_none());
    }

    fn program(id: &str, name: &str, is_unidentified: bool, number: u32, first: f64) -> Program {
        Program { id: id.as_bytes().into(), name: name.as_bytes().into(), is_unidentified, ports: vec![Port { number, first, day: 0.0, is_new: true }] }
    }

    #[test]
    fn a_signed_program_of_the_same_name_does_not_hide_one_that_is_not() {
        for order in [[0, 1], [1, 0]] {
            let both = [program("a", "node", true, 80, 10.0), program("b", "node", false, 81, 20.0)];
            let mut block = Block::default();
            block.f64(30.0);
            block.list(&order, |out, place| both[*place].write(out));
            let answer = findings(block.bytes()).unwrap().bytes().to_vec();
            let told = Reader::new(&answer).list(|r| Some((r.text()?, r.bool()?, r.f64()?, r.list(Reader::u32)?))).unwrap();
            assert_eq!(told, [(Text::from(*b"node"), true, 20.0, vec![80, 81])]);
        }
    }

    #[test]
    fn a_known_program_takes_its_new_name_and_signature_and_its_day_never_goes_back() {
        let open = [Open { id: b"a", name: b"new", is_unidentified: false, number: 80 }];
        let mut known = program("a", "old", true, 80, 5.0 * DAY);
        known.ports[0].day = 5.0 * DAY;
        let after = learned(vec![known], &open, 3.0 * DAY, false);
        assert_eq!((&*after[0].name, after[0].is_unidentified, after[0].ports[0].day, after[0].ports[0].first), (&b"new"[..], false, 5.0 * DAY, 5.0 * DAY));
    }

    fn new_ports(state: &[u8]) -> Vec<(String, u32)> {
        let programs = Reader::new(state).list(Program::read).unwrap_or_default();
        programs.iter().flat_map(|p| p.ports.iter().filter(|port| port.is_new).map(|port| (String::from_utf8_lossy(&p.id).into_owned(), port.number))).collect()
    }

    #[test]
    fn a_port_is_new_once_and_only_after_the_first_look() {
        let known = after(0.0, true, NONE, &[("ssh", 22)]);
        assert!(new_ports(&known).is_empty());
        let found = after(1.0, false, &known, &[("ssh", 22), ("ssh", 2_222), ("web", 80)]);
        assert_eq!(new_ports(&found), [("ssh".into(), 2_222), ("web".into(), 80)]);
        let closed = after(2.0, false, &found, &[]);
        assert_eq!((closed == found, after(1.5, false, &closed, &[("web", 80)]) == found), (true, true));
    }

    #[test]
    fn dynamic_ports_count_as_one() {
        let known = after(0.0, true, NONE, &[("rapportd", 49_156)]);
        assert!(new_ports(&after(1.0, false, &known, &[("rapportd", 49_152), ("rapportd", 65_535)])).is_empty());
        assert_eq!(new_ports(&after(1.0, false, &known, &[("rapportd", 49_151)])).len(), 1);
    }

    #[test]
    fn a_program_with_many_ports_has_no_new_ones() {
        let many: Vec<(&str, u32)> = (1_000..1_010).map(|port| ("torrent", port)).collect();
        let known = after(0.0, true, NONE, &many);
        assert!(new_ports(&after(1.0, false, &known, &[("torrent", 5_000)])).is_empty());
        let known = after(50.0, false, &known, &[("ssh", 22)]);
        assert_eq!(new_ports(&after(61.0, false, &known, &[("torrent", 5_000)])), [("torrent".into(), 5_000), ("ssh".into(), 22)]);
    }

    #[test]
    fn a_port_in_use_is_kept_and_quiet_ones_are_forgotten() {
        let known = after(0.0, true, NONE, &[("ssh", 22), ("ssh", 2_222)]);
        let used = after(50.0, false, &known, &[("ssh", 22)]);
        assert_eq!(new_ports(&after(70.0, false, &used, &[("ssh", 22), ("ssh", 2_222)])), [("ssh".into(), 2_222)]);
    }

    #[test]
    fn quiet_programs_are_forgotten_and_broken_blocks_refused() {
        let known = after(0.0, true, NONE, &[("ssh", 22)]);
        assert_eq!(after(61.0, false, &known, &[]), NONE);
        let whole = input(0.0, false, &known, &[("ssh", 22)]);
        for length in 0..whole.len() {
            assert!(observe(whole.get(..length).unwrap_or_default()).is_none());
        }
        assert!(observe(&input(f64::NAN, false, NONE, &[])).is_none());
    }
}
