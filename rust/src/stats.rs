
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Stats {
    pub min: f64,
    pub max: f64,
    pub last: f64,
    pub mean: f64,
    pub sum: u64,
}

pub fn stats(bytes: &[u64], seconds: &[f64]) -> Stats {
    let mut found = Stats::default();
    let mut time = 0.0_f64;
    let mut first = true;
    for (moved, length) in bytes.iter().zip(seconds) {
        if !length.is_finite() || *length <= 0.0 {
            continue;
        }
        let speed = *moved as f64 / length;
        found.min = if first { speed } else { found.min.min(speed) };
        found.max = found.max.max(speed);
        found.last = speed;
        found.sum = found.sum.saturating_add(*moved);
        time += length;
        first = false;
    }
    if time > 0.0 {
        found.mean = found.sum as f64 / time;
    }
    found
}

const SPIKE_FACTOR: f64 = 3.0;
const SPIKE_SHARE: f64 = 0.04;

pub fn spikes(bytes: &[u64], limit: usize) -> Vec<(usize, f64)> {
    let mut busy: Vec<u64> = bytes.iter().copied().filter(|b| *b > 0).collect();
    busy.sort_unstable();
    let Some(usual) = busy.get(busy.len() / 2).map(|b| *b as f64) else { return Vec::new() };
    let total = bytes.iter().fold(0.0, |sum, b| sum + *b as f64);
    let mut order: Vec<(usize, f64)> = bytes.iter().map(|b| *b as f64).enumerate().filter(|(_, b)| *b >= usual * SPIKE_FACTOR && *b >= total * SPIKE_SHARE).collect();
    order.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
    let mut found: Vec<(usize, f64)> = Vec::new();
    for (index, value) in order {
        if found.len() >= limit {
            break;
        }
        if found.iter().all(|(other, _)| other.abs_diff(index) > 1) {
            found.push((index, value / usual));
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn speeds_and_sum() {
        let s = stats(&[100, 0, 50], &[10.0, 10.0, 5.0]);
        assert_eq!(s, Stats { min: 0.0, max: 10.0, last: 10.0, mean: 6.0, sum: 150 });
    }

    #[test]
    fn empty_and_unusable_buckets() {
        assert_eq!(stats(&[], &[]), Stats::default());
        assert_eq!(stats(&[5, 7], &[0.0, f64::NAN]), Stats::default());
        assert_eq!(stats(&[5, 7], &[1.0]).sum, 5);
    }

    #[test]
    fn spikes_stand_out_once() {
        assert_eq!(spikes(&[10, 10, 90, 100, 10, 10, 0, 50, 10], 4), [(3, 10.0), (7, 5.0)]);
        assert_eq!(spikes(&[10, 10, 90, 100, 10, 10, 0, 50, 10], 1), [(3, 10.0)]);
    }

    #[test]
    fn even_or_no_traffic_has_no_spikes() {
        assert!(spikes(&[10, 12, 9, 11], 4).is_empty());
        assert!(spikes(&[], 4).is_empty() && spikes(&[0, 0], 4).is_empty());
        assert!(spikes(&[7], 4).is_empty());
    }
}
