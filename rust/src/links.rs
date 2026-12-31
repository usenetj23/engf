
use crate::wire::{Reader, Text, Writer};
use std::collections::{HashMap, VecDeque};

const WINDOW: f64 = 30.0;
const MINIMUM_PROBES: usize = 3;
const MINIMUM_LOST: usize = 2;
const RECOVERY: f64 = 60.0;
const MOST_MISSING: u32 = 2;

pub type Id = [u8; 16];

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Probe {
    NoGateway,
    Lost,
    Reply(f64),
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Summary {
    pub count: usize,
    pub lost: usize,
    pub latency: Option<f64>,
    pub loss: f64,
    pub is_gone: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Watch {
    pub rule: Id,
    pub primary: Text,
    pub fallback: Text,
    pub most_latency: Option<f64>,
    pub most_loss: Option<f64>,
}

impl Summary {
    fn is_silent(self) -> bool {
        self.is_gone || (self.count >= MINIMUM_PROBES && self.latency.is_none())
    }

    fn answers(self) -> bool {
        self.count >= MINIMUM_PROBES && self.latency.is_some()
    }
}

impl Watch {
    pub fn read(r: &mut Reader) -> Option<Watch> {
        Some(Watch { rule: r.id()?, primary: r.text()?, fallback: r.text()?, most_latency: r.optional(Reader::f64)?, most_loss: r.optional(Reader::f64)? })
    }

    fn is_poor(&self, link: Summary) -> bool {
        let is_slow = link.latency.is_some_and(|latency| self.most_latency.is_some_and(|most| latency > most));
        let is_lossy = link.lost >= MINIMUM_LOST && self.most_loss.is_some_and(|most| link.loss > most);
        link.is_silent() || (link.answers() && (is_slow || is_lossy))
    }

    fn is_good(&self, link: Summary) -> bool {
        link.count >= MINIMUM_PROBES && !self.is_poor(link)
    }
}

#[allow(clippy::cast_precision_loss)]
fn real(count: usize) -> f64 {
    count as f64
}

#[derive(Default)]
struct Window {
    probes: VecDeque<(f64, Option<f64>)>,
    had_router: bool,
    missing: u32,
}

impl Window {
    fn take(&mut self, probe: Probe, now: f64) {
        let answer = match probe {
            Probe::NoGateway => {
                self.missing = self.missing.saturating_add(1);
                if self.missing >= MOST_MISSING {
                    self.probes.clear();
                }
                return;
            }
            Probe::Lost => None,
            Probe::Reply(milliseconds) => Some(milliseconds),
        };
        (self.had_router, self.missing) = (true, 0);
        self.probes.push_back((now, answer));
        self.probes.retain(|(at, _)| now - at <= WINDOW);
    }
}

fn summary(window: Option<&Window>, now: f64) -> Summary {
    let is_gone = window.is_some_and(|window| window.had_router && window.missing >= MOST_MISSING);
    let recent = window.into_iter().flat_map(|window| &window.probes).filter(|(at, _)| now - at <= WINDOW);
    let (mut count, mut answered, mut sum) = (0_usize, 0_usize, 0.0);
    for (_, milliseconds) in recent {
        count = count.saturating_add(1);
        if let Some(milliseconds) = milliseconds {
            answered = answered.saturating_add(1);
            sum += milliseconds;
        }
    }
    if count == 0 {
        return Summary { is_gone, ..Summary::default() };
    }
    let lost = count.saturating_sub(answered);
    Summary { count, lost, latency: (answered > 0).then(|| sum / real(answered)), loss: real(lost) / real(count) * 100.0, is_gone }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct Switch {
    is_fallback: bool,
    since: Option<f64>,
    good_since: Option<f64>,
    has_failed: bool,
}

impl Switch {
    fn judge(&mut self, watch: &Watch, primary: Summary, fallback: Summary, now: f64) -> bool {
        let has_failed = self.is_fallback && fallback.is_silent();
        let changes = if self.is_fallback {
            (has_failed && primary.answers()) || self.lasts(watch.is_good(primary), now)
        } else {
            let is_ready = if self.has_failed { self.lasts(watch.is_good(fallback), now) || primary.is_silent() } else { true };
            is_ready && watch.is_poor(primary) && (watch.is_good(fallback) || (primary.is_silent() && fallback.answers()))
        };
        if changes {
            *self = Switch { is_fallback: !self.is_fallback, since: Some(now), good_since: None, has_failed };
        }
        changes
    }

    fn lasts(&mut self, is_good: bool, now: f64) -> bool {
        if !is_good {
            self.good_since = None;
            return false;
        }
        now - *self.good_since.get_or_insert(now) >= RECOVERY
    }
}

#[derive(Debug, PartialEq)]
pub struct Status {
    pub rule: Id,
    pub is_fallback: bool,
    pub since: Option<f64>,
    pub primary: Summary,
    pub fallback: Summary,
}

impl Status {
    fn write(&self, w: &mut Writer) {
        w.raw(&self.rule);
        w.flag(self.is_fallback);
        w.optional(self.since, Writer::real);
        for link in [self.primary, self.fallback] {
            w.count(link.count);
            w.optional(link.latency, Writer::real);
            w.real(link.loss);
        }
    }

    pub fn write_all(all: &[Status]) -> Vec<u8> {
        let mut w = Writer::default();
        w.list(all, |w, status| status.write(w));
        w.bytes
    }
}

#[derive(Default)]
pub struct Links {
    watches: Vec<Watch>,
    windows: HashMap<Text, Window>,
    switches: HashMap<Id, Switch>,
}

impl Links {
    pub fn watch(&mut self, new: Vec<Watch>) {
        let old = std::mem::replace(&mut self.watches, new);
        let before = |id: &Id| old.iter().find(|watch| watch.rule == *id);
        let watches = &self.watches;
        self.switches.retain(|id, _| watches.iter().any(|watch| watch.rule == *id && before(id) == Some(watch)));
        self.windows.retain(|name, _| watches.iter().any(|watch| watch.primary == *name || watch.fallback == *name));
    }

    pub fn take(&mut self, probes: &[(Text, Probe)], now: f64) -> Vec<Status> {
        for (name, probe) in probes {
            if !self.watches.iter().any(|watch| watch.primary == *name || watch.fallback == *name) {
                continue;
            }
            self.windows.entry(name.clone()).or_default().take(*probe, now);
        }
        let mut changed = Vec::new();
        for watch in &self.watches {
            let (primary, fallback) = (summary(self.windows.get(&watch.primary), now), summary(self.windows.get(&watch.fallback), now));
            let switch = self.switches.entry(watch.rule).or_default();
            if switch.judge(watch, primary, fallback, now) {
                changed.push(Status { rule: watch.rule, is_fallback: switch.is_fallback, since: switch.since, primary, fallback });
            }
        }
        changed
    }

    pub fn statuses(&self, now: f64) -> Vec<Status> {
        let status = |watch: &Watch| {
            let switch = self.switches.get(&watch.rule).copied().unwrap_or_default();
            let link = |name| summary(self.windows.get(name), now);
            Status { rule: watch.rule, is_fallback: switch.is_fallback, since: switch.since, primary: link(&watch.primary), fallback: link(&watch.fallback) }
        };
        self.watches.iter().map(status).collect()
    }
}

pub fn read_probes(r: &mut Reader) -> Option<Vec<(Text, Probe)>> {
    r.list(|r| {
        let name = r.text()?;
        let probe = match r.u8()? {
            0 => Probe::NoGateway,
            1 => Probe::Lost,
            2 => Probe::Reply(r.f64()?),
            _ => return None,
        };
        Some((name, probe))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULE: Id = [7; 16];

    fn name(text: &str) -> Text {
        text.as_bytes().into()
    }

    fn watch() -> Watch {
        Watch { rule: RULE, primary: name("en0"), fallback: name("en14"), most_latency: Some(100.0), most_loss: Some(30.0) }
    }

    fn window(values: &[Option<f64>]) -> Window {
        Window { probes: values.iter().zip(0_u32..).map(|(value, i)| (f64::from(i) * 5.0, *value)).collect(), had_router: true, missing: 0 }
    }

    fn link(latency: Option<f64>, loss: f64) -> Summary {
        Summary { count: 6, lost: if loss > 0.0 { 3 } else { 0 }, latency, loss, is_gone: false }
    }

    #[test]
    fn a_window_keeps_thirty_seconds() {
        let probes = window(&[Some(10.0), Some(20.0), None, Some(30.0)]);
        assert_eq!(summary(Some(&probes), 15.0), Summary { count: 4, lost: 1, latency: Some(20.0), loss: 25.0, is_gone: false });
        assert_eq!(summary(Some(&probes), 44.0), Summary { count: 1, lost: 0, latency: Some(30.0), loss: 0.0, is_gone: false });
        assert_eq!((summary(Some(&probes), 45.0).count, summary(Some(&probes), 45.1).count), (1, 0));
        assert_eq!(summary(Some(&probes), 100.0), Summary::default());
        assert_eq!(summary(None, 0.0), Summary::default());
    }

    #[test]
    fn a_link_is_poor_above_a_limit_or_when_silent() {
        let w = watch();
        assert!(!w.is_poor(Summary { count: 2, lost: 1, latency: Some(500.0), loss: 50.0, is_gone: false }) && !w.is_good(Summary { count: 2, lost: 0, latency: Some(5.0), loss: 0.0, is_gone: false }));
        assert!(w.is_poor(Summary { count: 3, lost: 0, latency: Some(500.0), loss: 0.0, is_gone: false }));
        assert!(!w.is_poor(link(Some(100.0), 30.0)));
        assert!(w.is_poor(link(Some(10.0), 50.0)));
        let latency_only = Watch { most_loss: None, ..watch() };
        assert!(!latency_only.is_poor(link(Some(10.0), 50.0)) && latency_only.is_poor(link(None, 100.0)));
    }

    #[test]
    fn it_switches_at_once_and_back_after_a_good_minute() {
        let (w, mut s) = (watch(), Switch::default());
        let (poor, good, other) = (link(Some(400.0), 0.0), link(Some(20.0), 0.0), link(Some(15.0), 0.0));
        assert!(!s.judge(&w, good, other, 0.0));
        assert!(s.judge(&w, poor, other, 5.0) && s.is_fallback && s.since == Some(5.0));
        for (primary, now) in [(good, 10.0), (good, 60.0), (poor, 65.0), (good, 70.0), (good, 129.0)] {
            assert!(!s.judge(&w, primary, other, now), "{now}");
        }
        assert!(s.judge(&w, good, other, 130.0) && !s.is_fallback && s.since == Some(130.0));
    }

    #[test]
    fn it_stays_when_the_fallback_is_not_known_to_be_better() {
        let (w, mut s) = (watch(), Switch::default());
        for fallback in [Summary::default(), link(Some(900.0), 0.0), link(None, 100.0)] {
            assert!(!s.judge(&w, link(Some(400.0), 0.0), fallback, 0.0));
        }
        assert_eq!(s, Switch::default());
    }

    fn round(links: &mut Links, primary: Probe, fallback: Probe, now: f64) -> Vec<bool> {
        links.take(&[(name("en0"), primary), (name("en14"), fallback), (name("en9"), Probe::Lost)], now).iter().map(|s| s.is_fallback).collect()
    }

    #[test]
    fn rounds_of_probes_switch_a_rule_and_an_edit_starts_it_again() {
        let mut links = Links::default();
        links.watch(vec![watch()]);
        let mut seen = Vec::new();
        for i in 0..40 {
            let primary = if i < 6 { 300.0 } else { 10.0 };
            seen.extend(round(&mut links, Probe::Reply(primary), Probe::Reply(20.0), f64::from(i) * 5.0));
        }
        assert_eq!(seen, [true, false]);
        assert_eq!(links.windows.len(), 2);
        for i in 40..60 {
            round(&mut links, Probe::Lost, Probe::Reply(20.0), f64::from(i) * 5.0);
        }
        assert!(links.windows.values().all(|w| w.probes.len() <= 7));
        assert!(links.statuses(295.0)[0].is_fallback);
        links.watch(vec![watch()]);
        assert!(links.statuses(295.0)[0].is_fallback);
        links.watch(vec![Watch { most_latency: Some(200.0), ..watch() }]);
        assert!(!links.statuses(295.0)[0].is_fallback);
        links.watch(Vec::new());
        assert!(links.statuses(295.0).is_empty() && links.windows.is_empty() && links.switches.is_empty());
    }

    #[test]
    fn one_lost_probe_never_switches() {
        let w = Watch { most_loss: Some(1.0), ..watch() };
        for count in 3..8 {
            let lost = |lost| Summary { count, lost, latency: Some(10.0), loss: real(lost) / real(count) * 100.0, is_gone: false };
            assert!(!w.is_poor(lost(1)) && w.is_poor(lost(2)), "{count}");
        }
    }

    #[test]
    fn a_silent_fallback_is_left_when_the_own_link_answers() {
        let (poor, good, silent) = (link(Some(400.0), 0.0), link(Some(20.0), 0.0), link(None, 100.0));
        let on_fallback = || {
            let mut s = Switch::default();
            assert!(s.judge(&watch(), poor, good, 0.0));
            s
        };
        for gone in [silent, Summary { is_gone: true, ..Summary::default() }] {
            let mut s = on_fallback();
            assert!(s.judge(&watch(), poor, gone, 30.0) && !s.is_fallback && s.since == Some(30.0));
        }
        let mut s = on_fallback();
        for primary in [silent, Summary::default(), Summary { count: 2, ..poor }] {
            assert!(!s.judge(&watch(), primary, silent, 30.0) && s.is_fallback);
        }
        assert!(!s.judge(&watch(), poor, Summary::default(), 30.0), "not measured, as after sleep, is not silent");
        assert!(!s.judge(&watch(), poor, poor, 30.0), "slow, but it answers");
    }

    #[test]
    fn two_bad_links_do_not_take_turns() {
        let (poor, good, silent) = (link(Some(400.0), 0.0), link(Some(20.0), 0.0), link(None, 100.0));
        let mut s = Switch::default();
        assert!(s.judge(&watch(), poor, good, 0.0) && s.judge(&watch(), poor, silent, 30.0));
        for (fallback, now) in [(good, 35.0), (good, 90.0), (silent, 92.0), (good, 95.0), (good, 154.0)] {
            assert!(!s.judge(&watch(), poor, fallback, now), "{now}");
        }
        assert!(s.judge(&watch(), poor, good, 155.0) && s.is_fallback);
        assert!(s.judge(&watch(), poor, silent, 200.0) && s.judge(&watch(), silent, good, 205.0) && s.is_fallback);
        let mut links = Links::default();
        links.watch(vec![watch()]);
        let switches: usize = (0..720).map(|i| round(&mut links, Probe::Reply(400.0), if i % 12 < 4 { Probe::Reply(20.0) } else { Probe::Lost }, f64::from(i) * 5.0).len()).sum();
        assert!(switches <= 2, "{switches}");
    }

    fn rounds(count: usize, links_at: impl Fn(usize) -> (Probe, Probe)) -> Vec<(usize, bool)> {
        let mut links = Links::default();
        links.watch(vec![watch()]);
        let at = |i: usize| real(i) * 5.0;
        (0..count).flat_map(|i| { let (own, other) = links_at(i); round(&mut links, own, other, at(i)).into_iter().map(move |to| (i, to)) }).collect()
    }

    const GOOD: Probe = Probe::Reply(20.0);

    #[test]
    fn a_link_that_lost_its_router_is_silent() {
        assert_eq!(rounds(40, |i| (if (6..20).contains(&i) { Probe::NoGateway } else { GOOD }, GOOD)), [(7, true), (34, false)]);
        assert_eq!(rounds(400, |i| (if i < 6 { GOOD } else { Probe::NoGateway }, GOOD)), [(7, true)]);
        assert_eq!(rounds(20, |i| (if i < 2 { Probe::Lost } else { Probe::NoGateway }, GOOD)), [(3, true)]);
        assert_eq!(rounds(400, |_| (Probe::NoGateway, GOOD)), [], "never had one");
        assert_eq!(rounds(400, |i| if i < 6 { (GOOD, GOOD) } else { (Probe::NoGateway, Probe::NoGateway) }), [], "nowhere to go");
        assert_eq!(rounds(100, |i| (if i < 6 { GOOD } else { Probe::NoGateway }, if i < 20 { GOOD } else { Probe::Lost })), [(7, true)]);
    }

    #[test]
    fn a_dead_own_link_is_left_for_a_slow_fallback() {
        let slow = Probe::Reply(400.0);
        assert_eq!(rounds(400, |i| (if i < 6 { GOOD } else { Probe::NoGateway }, slow)), [(7, true)]);
        assert_eq!(rounds(400, |i| (if i < 6 { GOOD } else { Probe::Lost }, slow)), [(12, true)], "once no answer is left in the window");
        assert_eq!(rounds(40, |i| (if (6..20).contains(&i) { Probe::NoGateway } else { GOOD }, slow)), [(7, true), (34, false)]);
        assert_eq!(rounds(400, |_| (slow, slow)), [], "both slow");
    }

    #[test]
    fn one_round_without_a_router_changes_nothing() {
        let blinks = |i: usize| if i % 24 == 23 { Probe::NoGateway } else { GOOD };
        let poor = Probe::Reply(400.0);
        assert_eq!(rounds(720, |i| (blinks(i), GOOD)), []);
        assert_eq!(rounds(720, |i| (poor, blinks(i))), [(2, true)]);
        assert_eq!(rounds(100, |i| (poor, if (40..42).contains(&i) { Probe::NoGateway } else { GOOD })), [(2, true), (41, false), (56, true)]);
    }

    #[test]
    fn a_router_that_comes_back_is_judged_anew() {
        let mut links = Links::default();
        links.watch(vec![watch()]);
        for (i, probe) in [Probe::Lost, Probe::Lost, Probe::NoGateway, Probe::NoGateway, Probe::Lost, GOOD, GOOD, GOOD].into_iter().enumerate() {
            round(&mut links, probe, GOOD, real(i) * 2.0);
        }
        let own = links.statuses(14.0)[0].primary;
        assert_eq!((own.count, own.latency, own.loss), (4, Some(20.0), 25.0));
    }

    #[test]
    fn no_router_is_no_judgement() {
        let mut links = Links::default();
        links.watch(vec![watch()]);
        for i in 0..6 {
            assert!(round(&mut links, Probe::NoGateway, Probe::Reply(20.0), f64::from(i) * 5.0).is_empty());
        }
    }
}
