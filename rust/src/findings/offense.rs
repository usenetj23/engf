
use crate::wire::Reader;

#[derive(Clone, Copy)]
pub struct Policy {
    pub lookback: f64,
    pub factor: f64,
    pub longest: f64,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Offense {
    pub count: i64,
    pub is_lasting: bool,
    pub last: f64,
}

impl Policy {
    pub fn read(r: &mut Reader) -> Option<Self> {
        Some(Self { lookback: r.f64()?, factor: r.f64()?, longest: r.f64()? })
    }
}

impl Offense {
    pub fn read(r: &mut Reader) -> Option<Self> {
        Some(Self { count: r.i64()?, is_lasting: r.bool()?, last: r.f64()? })
    }

    pub fn with(known: Option<Self>, first: f64, last: f64, is_lasting: bool) -> Self {
        let Some(known) = known else { return Self { count: 1, is_lasting, last } };
        let is_same = known.count > 0 && first <= known.last;
        Self {
            count: known.count.saturating_add((!is_same).into()),
            is_lasting: known.is_lasting || is_lasting,
            last: if last > known.last { last } else { known.last },
        }
    }

    pub fn tier(self, policy: Policy, now: f64) -> i64 {
        let age = now - self.last;
        let is_old = age >= policy.lookback / 2.0 && !self.is_lasting;
        if age < policy.lookback { self.count.saturating_sub(is_old.into()).max(self.is_lasting.into()) } else { 0 }
    }
}

pub fn seconds(policy: Policy, base: f64, tier: i64) -> f64 {
    let factor = policy.factor.powf(tier.max(1).saturating_sub(1) as f64);
    policy.longest.min(base.max(base * factor))
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: Policy = Policy { lookback: 1_000.0, factor: 2.0, longest: 10_000.0 };

    #[test]
    fn the_same_incident_counts_once() {
        let first = Offense::with(None, 5.0, 10.0, false);
        assert_eq!(first, Offense { count: 1, is_lasting: false, last: 10.0 });
        assert_eq!(Offense::with(Some(first), 10.0, 20.0, false), Offense { count: 1, is_lasting: false, last: 20.0 });
        assert_eq!(Offense::with(Some(first), 10.1, 20.0, true), Offense { count: 2, is_lasting: true, last: 20.0 });
        assert_eq!(Offense::with(Some(Offense { is_lasting: true, ..first }), 1.0, 2.0, false), Offense { count: 1, is_lasting: true, last: 10.0 });
        assert_eq!(Offense::with(Some(Offense { count: 0, ..first }), 1.0, 2.0, false).count, 1);
        assert_eq!(Offense::with(Some(Offense { count: i64::MAX, ..first }), 11.0, 12.0, false).count, i64::MAX);
    }

    #[test]
    fn offenses_age() {
        let tier = |count, is_lasting, now| Offense { count, is_lasting, last: 0.0 }.tier(POLICY, now);
        assert_eq!((tier(3, false, 499.9), tier(3, false, 500.0), tier(3, false, 999.9), tier(3, false, 1_000.0)), (3, 2, 2, 0));
        assert_eq!((tier(3, true, 999.9), tier(3, true, 1_000.0), tier(1, false, 500.0), tier(0, true, 500.0)), (3, 0, 0, 1));
        assert_eq!((tier(3, true, f64::NAN), tier(i64::MIN, false, 500.0)), (0, 0));
    }

    #[test]
    fn a_block_grows_between_two_limits() {
        let length = |tier| seconds(POLICY, 900.0, tier);
        assert_eq!([0, 1, 2, 3, 4, 5, i64::MAX, i64::MIN].map(length), [900.0, 900.0, 1_800.0, 3_600.0, 7_200.0, 10_000.0, 10_000.0, 900.0]);
        assert_eq!(seconds(Policy { factor: 0.5, ..POLICY }, 900.0, 3), 900.0);
    }
}
