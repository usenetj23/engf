
const QUIET: f64 = 5.0;
const LONGEST: f64 = 60.0;

pub fn due(first: f64, last: f64) -> f64 {
    (last + QUIET).min(first + LONGEST)
}

pub fn is_of_burst(asked: f64, first: f64) -> bool {
    asked >= first - QUIET
}

#[derive(Clone, Copy, Debug)]
pub struct Retention {
    pub count: usize,
    pub longest: Option<f64>,
    pub minimum: usize,
}

pub fn expired(copies: impl Iterator<Item = (f64, bool)>, retention: Retention, now: f64) -> Vec<bool> {
    let mut place = 0usize;
    copies
        .map(|(made, is_held)| {
            if is_held {
                return false;
            }
            let own = place;
            place = place.saturating_add(1);
            own >= retention.count || own >= retention.minimum && retention.longest.is_some_and(|longest| now - made > longest)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_burst_ends_when_it_is_quiet_or_lasts_too_long() {
        assert_eq!([due(100.0, 104.0), due(100.0, 159.0)], [109.0, 160.0]);
        assert!(is_of_burst(95.0, 100.0) && !is_of_burst(94.9, 100.0) && is_of_burst(130.0, 100.0));
    }

    #[test]
    fn the_newest_stay_by_count_and_age_and_the_held_ones_always() {
        let kept = Retention { count: 3, longest: Some(10.0), minimum: 1 };
        let copies = [(99.0, false), (98.0, true), (80.0, false), (95.0, false), (94.0, false), (1.0, true)];
        assert_eq!(expired(copies.into_iter(), kept, 100.0), [false, false, true, false, true, false]);
        assert_eq!(expired([(1.0, false)].into_iter(), kept, 1e9), [false]);
        assert_eq!(expired([(1.0, false), (0.0, false)].into_iter(), Retention { count: 9, longest: None, minimum: 0 }, 1e9), [false, false]);
    }
}
