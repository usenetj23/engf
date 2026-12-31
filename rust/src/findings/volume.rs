
use crate::pcap::block::Block;
use crate::wire::Reader;

const ALPHA: f64 = 0.15;
const LEAST_MINUTES: i64 = 12;
const LEAST_DEVIATION: f64 = 4.0;
const PEAK_DECAY: f64 = 0.999;
const PEAK_MARGIN: f64 = 1.5;
const LEAST_SPREAD: f64 = 0.1;
const FLOOR: f64 = 1.0;

#[derive(Debug, Clone, Copy, Default, PartialEq)]
struct Baseline {
    mean: f64,
    spread: f64,
    samples: i64,
    peak: f64,
}

impl Baseline {
    fn read(r: &mut Reader) -> Option<Self> {
        Some(Self { mean: r.f64()?, spread: r.f64()?, samples: r.i64()?, peak: r.f64()? })
    }

    fn write(self, out: &mut Block) {
        out.f64(self.mean);
        out.f64(self.spread);
        out.u64(self.samples.cast_unsigned());
        out.f64(self.peak);
    }

    fn observe(&mut self, bytes: f64) {
        let difference = bytes - self.mean;
        self.mean += ALPHA * difference;
        self.spread = (1.0 - ALPHA) * (self.spread + ALPHA * difference * difference);
        self.peak = (self.peak * PEAK_DECAY).max(bytes);
        self.samples = self.samples.saturating_add(1);
    }

    fn deviation(&self, bytes: f64) -> Option<f64> {
        if self.samples < LEAST_MINUTES || self.mean <= 0.0 || bytes <= self.peak * PEAK_MARGIN {
            return None;
        }
        let far = (bytes - self.mean) / self.spread.sqrt().max(self.mean * LEAST_SPREAD);
        (far >= LEAST_DEVIATION).then_some(far)
    }
}

struct App {
    baseline: Option<Baseline>,
    is_told: bool,
    minutes: Vec<Option<f64>>,
}

struct Raised {
    app: usize,
    minute: usize,
    bytes: f64,
    far: f64,
    usual: f64,
}

fn pass(apps: &mut [App]) -> Vec<Raised> {
    let mut raised = Vec::new();
    for minute in 0..apps.iter().map(|app| app.minutes.len()).max().unwrap_or(0) {
        for (place, app) in apps.iter_mut().enumerate() {
            let moved = app.minutes.get(minute).copied().flatten();
            if moved.is_none() && app.baseline.is_none() {
                continue;
            }
            let (bytes, baseline) = (moved.unwrap_or(0.0), app.baseline.get_or_insert_default());
            let far = baseline.deviation(bytes);
            if let Some(far) = far.filter(|_| !app.is_told) {
                raised.push(Raised { app: place, minute, bytes, far, usual: baseline.mean });
            }
            app.is_told = far.is_some();
            baseline.observe(bytes);
        }
    }
    raised
}

pub fn volume(r: &mut Reader) -> Option<Block> {
    let mut apps = r.list(|r| Some(App { baseline: r.optional(Baseline::read)?, is_told: r.bool()?, minutes: r.list(|r| r.optional(Reader::f64))? }))?;
    let raised = pass(&mut apps);
    let mut out = Block::default();
    out.list(&apps, |out, app| {
        out.optional(app.baseline.filter(|baseline| baseline.mean >= FLOOR), |out, baseline| baseline.write(out));
        out.flag(app.is_told);
    });
    out.list(&raised, |out, raised| {
        out.count(raised.app);
        out.count(raised.minute);
        out.f64(raised.bytes);
        out.f64(raised.far);
        out.f64(raised.usual);
    });
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn after(minutes: &[f64]) -> Baseline {
        let mut baseline = Baseline::default();
        minutes.iter().for_each(|bytes| baseline.observe(*bytes));
        baseline
    }

    #[test]
    fn nothing_is_judged_before_twelve_minutes() {
        assert_eq!(after(&[1e6; 11]).deviation(5e7), None);
        assert!(after(&[1e6; 12]).deviation(5e7).is_some());
        assert_eq!(after(&[0.0; 30]).deviation(1e9), None);
    }

    #[test]
    fn the_mean_follows_and_the_peak_fades() {
        let one = after(&[100.0]);
        assert_eq!((one.mean, one.samples, one.peak), (15.0, 1, 100.0));
        assert!((one.spread - 0.85 * 0.15 * 10_000.0).abs() < 1e-9);
        let two = after(&[100.0, 0.0]);
        assert!((two.mean - 12.75).abs() < 1e-9 && (two.peak - 99.9).abs() < 1e-9);
    }

    #[test]
    fn a_deviation_is_far_above_the_mean_and_the_peak() {
        let steady = Baseline { mean: 100.0, spread: 0.0, samples: 12, peak: 0.0 };
        assert_eq!((steady.deviation(139.0), steady.deviation(140.0)), (None, Some(4.0)));
        let varied = Baseline { spread: 10_000.0, ..steady };
        assert_eq!((varied.deviation(499.0), varied.deviation(500.0)), (None, Some(4.0)));
        let bursts = Baseline { peak: 200.0, ..steady };
        assert_eq!((bursts.deviation(300.0), bursts.deviation(301.0).is_some()), (None, true));
    }

    #[test]
    fn a_burst_every_ten_minutes_becomes_usual() {
        let mut baseline = Baseline::default();
        for minute in 0..1_000 {
            let bytes = if minute % 10 == 0 { 1e6 } else { 0.0 };
            assert!(minute < 100 || baseline.deviation(bytes).is_none(), "{minute}");
            baseline.observe(bytes);
        }
        assert!(baseline.deviation(5e7).is_some());
    }

    #[test]
    fn an_episode_is_told_once() {
        let known = Baseline { mean: 1_000.0, spread: 0.0, samples: 50, peak: 1_000.0 };
        let app = |is_told, minutes: &[f64]| App { baseline: Some(known), is_told, minutes: minutes.iter().map(|bytes| Some(*bytes)).collect() };
        let mut apps = [app(false, &[1e5, 1e9, 0.0, 1e12]), app(true, &[1e5, 1e9, 1e12, 1e15]), app(false, &[1_000.0; 4])];
        let raised = pass(&mut apps);
        assert_eq!(raised.iter().map(|raised| (raised.app, raised.minute, raised.bytes)).collect::<Vec<_>>(), [(0, 0, 1e5), (0, 3, 1e12)]);
        assert_eq!(raised[0].usual, 1_000.0);
        assert_eq!(apps.map(|app| app.is_told), [true, true, false]);
    }

    #[test]
    fn a_quiet_minute_counts_only_for_an_application_that_is_known() {
        let mut apps = [App { baseline: None, is_told: false, minutes: vec![None, Some(10.0), None] }, App { baseline: None, is_told: false, minutes: vec![None] }];
        pass(&mut apps);
        assert_eq!(apps.map(|app| app.baseline.map(|baseline| baseline.samples)), [Some(2), None]);
    }

    #[test]
    fn an_application_quiet_for_long_is_forgotten() {
        let mut w = crate::wire::Writer::default();
        w.list(&[0.99, 1.0], |w, mean| {
            w.u8(1);
            w.real(*mean);
            [0.0, 0.0, 0.0].iter().for_each(|value| w.real(*value));
            w.u8(0);
            w.count(0);
        });
        let block = volume(&mut Reader::new(&w.bytes)).unwrap();
        let r = &mut Reader::new(block.bytes());
        assert_eq!(r.list(|r| r.optional(Baseline::read).zip(r.bool())).unwrap().iter().map(|(baseline, _)| baseline.is_some()).collect::<Vec<_>>(), [false, true]);
    }
}
