
use super::{later, Traffic};
use crate::pcap::block::Block;
use crate::wire::{Reader, Text};
use std::collections::HashMap;

const MOST_WINDOWS: usize = 512;
const SINCE_1970: f64 = 978_307_200.0;
const DAY: f64 = 86_400.0;

#[derive(Clone, Copy, Debug, PartialEq)]
#[repr(C)]
pub struct Window {
    pub start: f64,
    pub end: f64,
}

impl Window {
    fn duration(&self) -> f64 {
        later(0.0, self.end - self.start)
    }

    fn overlaps(&self, other: &Window) -> bool {
        self.start <= other.end && other.start <= self.end
    }
}

type Pair = (Text, Text);

pub struct Presence {
    fewest_bytes: u64,
    cooldown: f64,
    windows: Vec<Window>,
    reported: HashMap<Pair, HashMap<i64, f64>>,
    last_reported: HashMap<Pair, f64>,
}

struct Upload {
    row: u32,
    sent: u64,
    last: f64,
    window: Window,
    endpoints: Vec<(u16, u8, u32)>,
}

impl Presence {
    pub fn new(fewest_bytes: u64, cooldown: f64) -> Self {
        Self { fewest_bytes, cooldown, windows: Vec::new(), reported: HashMap::new(), last_reported: HashMap::new() }
    }

    pub fn windows(&self) -> &[Window] {
        &self.windows
    }

    pub fn reported(&self) -> usize {
        self.reported.values().fold(0, |sum, days| sum.saturating_add(days.len()))
    }

    pub fn record(&mut self, window: Window, retention: f64) {
        if window.start.is_nan() || window.end.is_nan() || window.end <= window.start {
            return;
        }
        let mut whole = window;
        for known in self.windows.iter().filter(|known| known.overlaps(&window)) {
            whole = Window { start: whole.start.min(known.start), end: whole.end.max(known.end) };
        }
        self.windows.retain(|known| !known.overlaps(&window));
        self.windows.push(whole);
        self.windows.sort_by(|a, b| a.start.total_cmp(&b.start).then(a.end.total_cmp(&b.end)));
        let excess = self.windows.len().saturating_sub(MOST_WINDOWS);
        self.windows.drain(..excess);
        self.prune(window.end - retention);
    }

    pub fn prune(&mut self, before: f64) {
        self.windows.retain(|window| window.end >= before);
        self.reported.retain(|_, days| {
            days.retain(|_, at| *at >= before);
            !days.is_empty()
        });
        self.last_reported.retain(|_, at| *at >= before);
    }

    pub fn reset(&mut self, program: Option<&[u8]>) {
        let Some(program) = program else {
            self.windows.clear();
            self.reported.clear();
            self.last_reported.clear();
            return;
        };
        self.reported.retain(|(known, _), _| **known != *program);
        self.last_reported.retain(|(known, _), _| **known != *program);
    }

    pub fn uploads(&mut self, block: &[u8], now: f64) -> Option<Block> {
        let traffic = Traffic::read(Reader::new(block))?;
        let mut found: Vec<Upload> = Vec::new();
        for ((program, host), upload) in self.pairs(&traffic) {
            #[allow(clippy::cast_possible_truncation)]
            let day = ((upload.last + SINCE_1970) / DAY).floor() as i64;
            let pair = (Text::from(program), Text::from(host));
            let is_known = self.reported.get(&pair).is_some_and(|days| days.contains_key(&day))
                || self.last_reported.get(&pair).is_some_and(|at| crate::due::is_recent(*at, self.cooldown, now));
            if upload.sent < self.fewest_bytes || is_known {
                continue;
            }
            self.reported.entry(pair.clone()).or_default().insert(day, now);
            self.last_reported.insert(pair, now);
            found.push(upload);
        }
        let mut out = Block::default();
        out.list(&found, |out, upload| {
            out.u32(upload.row);
            out.u64(upload.sent);
            out.f64(upload.window.start);
            out.f64(upload.window.end);
            out.f64(later(0.0, upload.last - upload.window.start));
            out.list(&upload.endpoints, |out, (_, _, row)| out.u32(*row));
        });
        Some(out)
    }

    fn pairs<'a>(&self, traffic: &Traffic<'a>) -> HashMap<(&'a [u8], &'a [u8]), Upload> {
        let mut pairs: HashMap<(&[u8], &[u8]), Upload> = HashMap::new();
        for row in traffic.rows.iter().filter(|row| !row.is_local()) {
            let Some(window) = self.windows.iter().find(|w| row.last >= w.start && row.last <= w.end) else { continue };
            let upload = pairs.entry((traffic.folded(row), row.shown()))
                .or_insert(Upload { row: row.index, sent: 0, last: row.last, window: *window, endpoints: Vec::new() });
            upload.sent = upload.sent.saturating_add(row.sent);
            upload.last = later(upload.last, row.last);
            if upload.window.duration() < window.duration() {
                upload.window = *window;
            }
            if !upload.endpoints.iter().any(|(port, transport, _)| (*port, *transport) == (row.port, row.transport)) {
                upload.endpoints.push((row.port, row.transport, row.index));
            }
        }
        pairs
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_merge_stay_in_order_and_are_bounded() {
        let mut gate = Presence::new(1, 1.0);
        for (start, end) in [(50.0, 60.0), (10.0, 20.0), (20.0, 50.0), (5.0, 5.0), (f64::NAN, 9.0), (70.0, 80.0)] {
            gate.record(Window { start, end }, 1e9);
        }
        assert_eq!(gate.windows(), [Window { start: 10.0, end: 60.0 }, Window { start: 70.0, end: 80.0 }]);
        for i in 0..1_000 {
            let start = 100.0 + f64::from(i) * 10.0;
            gate.record(Window { start, end: start + 1.0 }, 1e9);
        }
        assert_eq!((gate.windows().len(), gate.windows().first().map(|w| w.start)), (MOST_WINDOWS, Some(4_980.0)));
        gate.prune(10_091.0);
        assert_eq!(gate.windows().len(), 1);
        assert!(gate.uploads(&[1], 0.0).is_none());
    }
}
