
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Figures {
    pub minimum: f64,
    pub worst: f64,
    pub average: f64,
    pub median: f64,
    pub jitter: f64,
    pub loss: f64,
}

#[allow(clippy::cast_precision_loss)]
fn real(count: usize) -> f64 {
    count as f64
}

pub fn figures(samples: &[f64], failures: usize) -> Figures {
    let mut sorted = samples.to_vec();
    sorted.sort_unstable_by(f64::total_cmp);
    let mean = |sum: f64, count: usize| if count == 0 { f64::NAN } else { sum / real(count) };
    let at = |index: usize| sorted.get(index).copied().unwrap_or(f64::NAN);
    let (count, middle) = (sorted.len(), sorted.len() / 2);
    let differences: f64 = samples.iter().zip(samples.iter().skip(1)).map(|(a, b)| (b - a).abs()).sum();
    Figures {
        minimum: at(0),
        worst: at(count.wrapping_sub(1)),
        average: mean(samples.iter().sum(), count),
        median: if count % 2 == 0 { (at(middle.wrapping_sub(1)) + at(middle)) / 2.0 } else { at(middle) },
        jitter: mean(differences, count.saturating_sub(1)),
        loss: mean(real(failures), count.saturating_add(failures)) * 100.0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_figures_of_a_series() {
        let f = figures(&[10.0, 30.0, 20.0, 40.0], 1);
        assert_eq!((f.minimum, f.worst, f.average, f.median, f.loss), (10.0, 40.0, 25.0, 25.0, 20.0));
        assert_eq!(f.jitter, 50.0 / 3.0);
        assert_eq!(figures(&[3.0, 1.0, 2.0], 0).median, 2.0);
    }

    #[test]
    fn what_there_is_none_of_is_no_number() {
        let none = figures(&[], 0);
        assert!([none.minimum, none.worst, none.average, none.median, none.jitter, none.loss].iter().all(|f| f.is_nan()));
        let lost = figures(&[], 3);
        assert!(lost.loss == 100.0 && lost.average.is_nan());
        assert!(figures(&[5.0], 0).jitter.is_nan() && figures(&[5.0], 0).loss == 0.0);
    }
}
