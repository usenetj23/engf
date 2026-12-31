
use std::collections::{BTreeMap, HashMap};

const SAMPLES: usize = 500;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Profile {
    pub mean_bytes: f64,
    pub rhythm: f64,
    pub out_in: f64,
    pub log_out_in: f64,
    pub entropy: f64,
    pub flows: i64,
    pub bytes_out: i64,
    pub bytes_in: i64,
}

pub const SIZE: u32 = 1;
pub const RHYTHM: u32 = 2;
pub const RATIO: u32 = 4;
pub const FUNNEL: u32 = 8;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Drift {
    pub size_factor: f64,
    pub rhythm_factor: f64,
    pub changed: u32,
}

pub fn drift(baseline: &Profile, live: &Profile, rhythm_floor: f64) -> Drift {
    let mut found = Drift::default();
    let mut mark = |is_changed: bool, habit: u32| if is_changed { found.changed |= habit };
    if baseline.mean_bytes > 0.0 {
        found.size_factor = live.mean_bytes / baseline.mean_bytes;
        mark(found.size_factor > 4.0 || found.size_factor < 0.25, SIZE);
    }
    if baseline.rhythm > rhythm_floor {
        found.rhythm_factor = live.rhythm / baseline.rhythm;
        mark(found.rhythm_factor > 3.0 || found.rhythm_factor < 0.33, RHYTHM);
    }
    mark((live.log_out_in - baseline.log_out_in).abs() > 1.0, RATIO);
    mark(baseline.entropy - live.entropy > 2.0 && baseline.entropy > 2.0, FUNNEL);
    found
}

#[derive(Clone, Copy)]
pub struct Flow<'a> {
    pub program: &'a [u8],
    pub name: &'a [u8],
    pub id: &'a [u8],
    pub destination: &'a [u8],
    pub flows: i64,
    pub sent: i64,
    pub received: i64,
    pub first: f64,
    pub last: f64,
}

struct Delta<'a> {
    flows: i64,
    sent: i64,
    received: i64,
    destination: &'a [u8],
    first: f64,
    last: f64,
    previous: Option<f64>,
}

#[derive(Default)]
struct Metabolism {
    flows: i64,
    sent: i64,
    received: i64,
    sizes: Vec<f64>,
    gaps: Vec<f64>,
    destinations: HashMap<Box<[u8]>, i64>,
}

#[allow(clippy::cast_precision_loss)]
impl Metabolism {
    fn add(&mut self, d: &Delta) {
        self.flows = self.flows.saturating_add(d.flows.max(0));
        self.sent = self.sent.saturating_add(d.sent);
        self.received = self.received.saturating_add(d.received);
        if d.flows > 0 {
            match self.destinations.get_mut(d.destination) {
                Some(count) => *count = count.saturating_add(d.flows),
                None => {
                    self.destinations.insert(d.destination.into(), d.flows);
                }
            }
            let bytes = d.sent.saturating_add(d.received);
            if bytes > 0 {
                self.sizes.push(bytes as f64 / d.flows as f64);
            }
        }
        let between = d.flows.saturating_sub(1) as f64;
        match d.previous {
            Some(previous) if d.flows >= 1 && d.last > previous => {
                let span = d.last - previous;
                self.gaps.push(if d.flows == 1 { span } else { span / between });
            }
            _ if d.flows >= 2 && d.last > d.first => self.gaps.push((d.last - d.first) / between),
            _ => {}
        }
        for samples in [&mut self.sizes, &mut self.gaps] {
            if samples.len() > SAMPLES {
                samples.drain(..SAMPLES / 2);
            }
        }
    }

    fn profile(&self) -> Profile {
        let out_in = self.sent as f64 / self.received.max(1) as f64;
        Profile {
            mean_bytes: sum(&self.sizes) / self.sizes.len().max(1) as f64,
            rhythm: variation(&self.gaps),
            out_in,
            log_out_in: out_in.max(1e-3).log10(),
            entropy: self.entropy(),
            flows: self.flows,
            bytes_out: self.sent,
            bytes_in: self.received,
        }
    }

    fn entropy(&self) -> f64 {
        let mut counts: Vec<i64> = self.destinations.values().copied().collect();
        counts.sort_unstable();
        let all = counts.iter().fold(0_i64, |sum, count| sum.saturating_add(*count));
        if all <= 0 {
            return 0.0;
        }
        let bits = counts.iter().fold(0.0, |total, count| {
            let part = *count as f64 / all as f64;
            total + part * part.log2()
        });
        -bits
    }
}

fn sum(values: &[f64]) -> f64 {
    values.iter().fold(0.0, |sum, value| sum + value)
}

#[allow(clippy::cast_precision_loss)]
fn variation(values: &[f64]) -> f64 {
    let count = values.len() as f64;
    let mean = sum(values) / count;
    if values.len() < 2 || mean == 0.0 {
        return 0.0;
    }
    let variance = values.iter().fold(0.0, |sum, value| sum + (value - mean) * (value - mean)) / count;
    variance.sqrt() / mean
}

pub fn profile(flows: &[Flow]) -> Profile {
    let mut all = Metabolism::default();
    for f in flows {
        all.add(&Delta { flows: f.flows, sent: f.sent, received: f.received, destination: f.destination, first: f.first, last: f.last, previous: None });
    }
    all.profile()
}

struct Cursor {
    flows: i64,
    sent: i64,
    received: i64,
    last: f64,
}

#[derive(Default)]
struct Program {
    baseline: Option<Profile>,
    learned: Option<Metabolism>,
    live: Option<Metabolism>,
    alerted: Option<f64>,
    is_dismissed: bool,
    cursors: Option<HashMap<Box<[u8]>, Cursor>>,
    name: Option<Box<[u8]>>,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Limits {
    pub flows: i64,
    pub changes: i64,
    pub programs: i64,
    pub cooldown: f64,
    pub rhythm_floor: f64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Found {
    pub baseline: Profile,
    pub live: Profile,
    pub drift: Drift,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Status {
    pub baselined: usize,
    pub learning: usize,
    pub tracking: usize,
}

pub struct Habits {
    limits: Limits,
    programs: HashMap<Box<[u8]>, Program>,
    found: Vec<(Found, Box<[u8]>)>,
}

impl Habits {
    pub fn new(limits: Limits) -> Self {
        Self { limits, programs: HashMap::new(), found: Vec::new() }
    }

    pub fn found(&self, index: usize) -> Option<&(Found, Box<[u8]>)> {
        self.found.get(index)
    }

    pub fn observe(&mut self, flows: &[Flow], now: f64) -> usize {
        self.found.clear();
        let known = self.programs.values().filter(|p| p.cursors.is_some()).count();
        let is_full = i64::try_from(known).unwrap_or(i64::MAX) >= self.limits.programs;
        let mut groups: BTreeMap<&[u8], Vec<&Flow>> = BTreeMap::new();
        for flow in flows {
            groups.entry(flow.program).or_default().push(flow);
        }
        for (key, flows) in groups {
            if is_full && self.programs.get(key).is_none_or(|p| p.baseline.is_none() && p.cursors.is_none()) {
                continue;
            }
            let program = self.programs.entry(key.into()).or_default();
            if let Some(found) = program.observe(&flows, now, &self.limits) {
                self.found.push((found, program.name.clone().unwrap_or_default()));
            }
        }
        self.found.len()
    }

    pub fn cursors(&self) -> usize {
        self.programs.values().filter_map(|p| p.cursors.as_ref()).map(HashMap::len).fold(0, usize::saturating_add)
    }

    pub fn forget_connections(&mut self, time: f64, count: i64, mut is_kept: impl FnMut(&[u8]) -> bool) {
        if i64::try_from(self.cursors()).unwrap_or(i64::MAX) <= count {
            return;
        }
        for cursors in self.programs.values_mut().filter_map(|p| p.cursors.as_mut()) {
            cursors.retain(|id, cursor| cursor.last >= time || is_kept(id));
            cursors.shrink_to_fit();
        }
    }

    pub fn rebaseline(&mut self, program: &[u8]) -> bool {
        let Some(program) = self.programs.get_mut(program) else { return false };
        let Some(learned) = &program.learned else { return false };
        program.baseline = Some(learned.profile());
        program.live = None;
        program.is_dismissed = false;
        true
    }

    pub fn dismiss(&mut self, program: &[u8]) {
        self.programs.entry(program.into()).or_default().is_dismissed = true;
    }

    pub fn is_dismissed(&self, program: &[u8]) -> bool {
        self.programs.get(program).is_some_and(|p| p.is_dismissed)
    }

    pub fn reset(&mut self, program: &[u8]) {
        if let Some(program) = self.programs.get_mut(program) {
            program.reset();
        }
    }

    pub fn reset_all(&mut self) {
        self.programs.values_mut().for_each(Program::reset);
    }

    pub fn baseline(&self, program: &[u8]) -> Option<Profile> {
        self.programs.get(program)?.baseline
    }

    pub fn status(&self) -> Status {
        let count = |is_in: fn(&Program) -> bool| self.programs.values().filter(|p| is_in(p)).count();
        Status {
            baselined: count(|p| p.baseline.is_some()),
            learning: count(|p| p.learned.is_some() && p.baseline.is_none()),
            tracking: count(|p| p.live.is_some()),
        }
    }
}

impl Program {
    fn reset(&mut self) {
        *self = Self { name: self.name.take(), ..Self::default() };
    }

    fn observe(&mut self, flows: &[&Flow], now: f64, limits: &Limits) -> Option<Found> {
        if self.name.is_none() {
            self.name = flows.first().map(|f| f.name.into());
        }
        let deltas = self.deltas(flows);
        if deltas.is_empty() {
            return None;
        }
        let learned = self.learned.get_or_insert_with(Metabolism::default);
        deltas.iter().for_each(|d| learned.add(d));
        let Some(baseline) = self.baseline else {
            if learned.flows >= limits.flows {
                self.baseline = Some(learned.profile());
                self.live = None;
            }
            return None;
        };
        let live = self.live.get_or_insert_with(Metabolism::default);
        deltas.iter().for_each(|d| live.add(d));
        if live.flows < limits.flows || self.is_dismissed {
            return None;
        }
        let profile = std::mem::take(live).profile();
        let drift = drift(&baseline, &profile, limits.rhythm_floor);
        if i64::from(drift.changed.count_ones()) < limits.changes || self.alerted.is_some_and(|at| crate::due::is_recent(at, limits.cooldown, now)) {
            return None;
        }
        self.alerted = Some(now);
        Some(Found { baseline, live: profile, drift })
    }

    fn deltas<'a>(&mut self, flows: &[&Flow<'a>]) -> Vec<Delta<'a>> {
        let cursors = self.cursors.get_or_insert_with(HashMap::new);
        let mut moved = Vec::new();
        for f in flows {
            let next = Cursor { flows: f.flows, sent: f.sent, received: f.received, last: f.last };
            let previous = match cursors.get_mut(f.id) {
                Some(cursor) => Some(std::mem::replace(cursor, next)),
                None => {
                    cursors.insert(f.id.into(), next);
                    None
                }
            };
            let before = previous.as_ref().map_or((0, 0, 0), |p| (p.flows, p.sent, p.received));
            let (flows, sent, received) = (f.flows.saturating_sub(before.0), f.sent.saturating_sub(before.1), f.received.saturating_sub(before.2));
            if flows < 0 || sent < 0 || received < 0 || (flows == 0 && sent == 0 && received == 0) {
                continue;
            }
            moved.push(Delta { flows, sent, received, destination: f.destination, first: f.first, last: f.last, previous: previous.map(|p| p.last) });
        }
        moved
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: Limits = Limits { flows: 4, changes: 2, programs: 2, cooldown: 100.0, rhythm_floor: 0.1 };

    fn flow<'a>(program: &'a [u8], id: &'a [u8], flows: i64, sent: i64, received: i64) -> Flow<'a> {
        Flow { program, name: program, id, destination: id, flows, sent, received, first: 0.0, last: 10.0 }
    }

    #[test]
    fn variation_is_deviation_over_mean() {
        assert_eq!((variation(&[5.0]), variation(&[0.0, 0.0]), variation(&[10.0, 10.0, 10.0])), (0.0, 0.0, 0.0));
        assert!((variation(&[2.0, 4.0]) - 1.0 / 3.0).abs() < 1e-9);
    }

    #[test]
    fn samples_are_halved_over_the_cap() {
        let mut m = Metabolism::default();
        for i in 0..501 {
            m.add(&Delta { flows: 1, sent: i + 1, received: 0, destination: b"d", first: 0.0, last: 2.0, previous: Some(1.0) });
        }
        assert_eq!((m.sizes.len(), m.gaps.len(), m.sizes.first()), (251, 251, Some(&251.0)));
    }

    #[test]
    fn learns_then_finds_drift_once_per_cooldown() {
        let mut h = Habits::new(LIMITS);
        assert_eq!(h.observe(&[flow(b"p", b"a", 4, 4, 4_000)], 0.0), 0);
        assert_eq!(h.status(), Status { baselined: 1, learning: 0, tracking: 0 });
        assert_eq!(h.observe(&[flow(b"p", b"a", 4, 4, 4_000)], 1.0), 0);
        assert_eq!(h.observe(&[flow(b"p", b"b", 4, 4_000_000, 4)], 2.0), 1);
        assert_eq!(h.found(0).map(|(f, name)| (f.drift.changed, &**name)), Some((SIZE | RATIO, &b"p"[..])));
        assert_eq!(h.observe(&[flow(b"p", b"c", 4, 4_000_000, 4)], 101.0), 0);
        assert_eq!(h.observe(&[flow(b"p", b"d", 4, 4_000_000, 4)], 102.0), 1);
        h.dismiss(b"p");
        assert_eq!(h.observe(&[flow(b"p", b"e", 4, 4_000_000, 4)], 900.0), 0);
        assert!(h.is_dismissed(b"p") && h.rebaseline(b"p") && !h.is_dismissed(b"p") && !h.rebaseline(b"q"));
    }

    #[test]
    fn totals_that_fell_start_anew_and_new_programs_wait_for_room() {
        let mut h = Habits::new(LIMITS);
        h.observe(&[flow(b"p", b"a", 3, 9, 9)], 0.0);
        h.observe(&[flow(b"p", b"a", 2, 5, 5)], 1.0);
        h.observe(&[flow(b"p", b"a", 3, 5, 5)], 2.0);
        assert_eq!(h.baseline(b"p").map(|b| (b.flows, b.bytes_out)), Some((4, 9)));
        h.observe(&[flow(b"q", b"a", 1, 1, 1)], 3.0);
        h.observe(&[flow(b"r", b"a", 1, 1, 1)], 3.0);
        assert_eq!((h.cursors(), h.status().learning), (2, 1));
        h.forget_connections(50.0, 2, |_| false);
        assert_eq!(h.cursors(), 2);
        h.forget_connections(50.0, 1, |id| id == b"z");
        assert_eq!(h.cursors(), 0);
        h.reset_all();
        assert_eq!((h.status(), h.baseline(b"p")), (Status::default(), None));
    }
}
