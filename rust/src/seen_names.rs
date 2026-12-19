
use std::collections::HashMap;

type Text = Vec<u8>;

const UNCHECKED_ADDRESSES: usize = 64;

#[derive(Clone, Default)]
pub struct SeenNames {
    by_address: HashMap<(Text, Option<Text>), (Text, f64)>,
    by_name: HashMap<(Text, Option<Text>), HashMap<Text, f64>>,
    capacity: usize,
    lifetime: f64,
}

#[derive(PartialEq, Eq, Debug)]
pub struct Attribution {
    pub primary: Option<Text>,
    pub alternative: Option<Option<Text>>,
}

impl SeenNames {
    pub fn new(capacity: usize, lifetime: f64) -> Self {
        Self { capacity: capacity.max(16), lifetime, ..Self::default() }
    }

    pub fn len(&self) -> usize {
        self.by_address.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_address.is_empty()
    }

    fn is_fresh(&self, at: f64, now: f64) -> bool {
        now - at < self.lifetime
    }

    pub fn record(&mut self, name: &[u8], addresses: &[&[u8]], scope: Option<&[u8]>, now: f64) {
        let scope = scope.map(<[u8]>::to_vec);
        for address in addresses {
            self.by_address.insert((address.to_vec(), scope.clone()), (name.to_vec(), now));
        }
        let lifetime = self.lifetime;
        let known = self.by_name.entry((name.to_vec(), scope)).or_default();
        for address in addresses {
            known.insert(address.to_vec(), now);
        }
        if known.len() > UNCHECKED_ADDRESSES {
            known.retain(|_, at| now - *at < lifetime);
        }
        self.trim(now);
    }

    fn trim(&mut self, now: f64) {
        let (capacity, lifetime) = (self.capacity, self.lifetime);
        if self.by_address.len() > capacity {
            self.by_address.retain(|_, (_, at)| now - *at < lifetime);
            if self.by_address.len() > capacity {
                let cutoff = median(self.by_address.values().map(|(_, at)| *at).collect());
                self.by_address.retain(|_, (_, at)| *at > cutoff);
            }
        }
        if self.by_name.len() > capacity {
            self.by_name.retain(|_, known| {
                known.retain(|_, at| now - *at < lifetime);
                !known.is_empty()
            });
            if self.by_name.len() > capacity {
                let latest = |known: &HashMap<Text, f64>| known.values().copied().fold(f64::NEG_INFINITY, f64::max);
                let cutoff = median(self.by_name.values().map(latest).collect());
                self.by_name.retain(|_, known| latest(known) > cutoff);
            }
        }
    }

    pub fn name(&self, address: &[u8], scope: Option<&[u8]>, now: f64) -> Option<&[u8]> {
        let own = scope.and_then(|scope| self.by_address.get(&(address.to_vec(), Some(scope.to_vec()))));
        let system = self.by_address.get(&(address.to_vec(), None));
        let own = own.filter(|(_, at)| self.is_fresh(*at, now));
        let system = system.filter(|(_, at)| self.is_fresh(*at, now));
        match (own, system) {
            (Some(own), Some(system)) => Some(if system.1 > own.1 { &system.0 } else { &own.0 }),
            (one, other) => one.or(other).map(|(name, _)| name.as_slice()),
        }
    }

    pub fn addresses(&self, name: &[u8], scope: Option<&[u8]>, now: f64) -> Vec<&[u8]> {
        self.by_name
            .get(&(name.to_vec(), scope.map(<[u8]>::to_vec)))
            .map(|known| known.iter().filter(|(_, at)| self.is_fresh(**at, now)).map(|(address, _)| address.as_slice()).collect())
            .unwrap_or_default()
    }

    pub fn attribute(&self, claim: Option<&[u8]>, address: &[u8], scope: Option<&[u8]>, now: f64) -> Attribution {
        let system = self.name(address, None, now);
        let Some(candidate) = claim.or_else(|| self.name(address, scope, now)) else {
            return Attribution { primary: None, alternative: None };
        };
        let backing = self.addresses(&normalized(candidate), None, now);
        let alone = Attribution { primary: Some(candidate.to_vec()), alternative: None };
        if backing.contains(&address) || system == Some(candidate) {
            return alone;
        }
        let contradicted = claim.is_some() && !backing.is_empty();
        if !contradicted && system.is_none() {
            return alone;
        }
        Attribution { primary: Some(candidate.to_vec()), alternative: Some(system.map(<[u8]>::to_vec)) }
    }
}

fn normalized(name: &[u8]) -> Vec<u8> {
    let is_plain = name.last() != Some(&b'.') && name.iter().all(|c| (0x21..=0x7e).contains(c) && !c.is_ascii_uppercase());
    if is_plain {
        return name.to_vec();
    }
    let text = String::from_utf8_lossy(name);
    let lowered = crate::address::trim_spaces(&text).to_lowercase();
    lowered.strip_suffix('.').unwrap_or(&lowered).as_bytes().to_vec()
}

fn median(mut values: Vec<f64>) -> f64 {
    values.sort_by(f64::total_cmp);
    values.get(values.len() / 2).copied().unwrap_or(f64::NEG_INFINITY)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_sees_its_own_answers_and_the_systems() {
        let mut names = SeenNames::new(16, 100.0);
        names.record(b"system.example", &[b"1.1.1.1"], None, 0.0);
        names.record(b"own.example", &[b"2.2.2.2"], Some(b"app"), 0.0);
        assert_eq!(names.name(b"2.2.2.2", Some(b"app"), 1.0), Some(&b"own.example"[..]));
        assert_eq!(names.name(b"2.2.2.2", Some(b"other"), 1.0), None);
        assert_eq!(names.name(b"1.1.1.1", Some(b"app"), 1.0), Some(&b"system.example"[..]));
        assert_eq!(names.name(b"1.1.1.1", None, 100.0), None);
    }

    #[test]
    fn a_claim_the_system_contradicts_has_an_alternative() {
        let mut names = SeenNames::new(16, 100.0);
        names.record(b"bank.example", &[b"1.1.1.1"], None, 0.0);
        let found = names.attribute(Some(b"bank.example"), b"6.6.6.6", Some(b"app"), 1.0);
        assert_eq!(found, Attribution { primary: Some(b"bank.example".to_vec()), alternative: Some(None) });
        let backed = names.attribute(Some(b"bank.example"), b"1.1.1.1", Some(b"app"), 1.0);
        assert_eq!(backed.alternative, None);
    }

    #[test]
    fn past_the_capacity_the_older_half_goes() {
        let mut names = SeenNames::new(16, 1000.0);
        for index in 0..40u8 {
            names.record(format!("n{index}").as_bytes(), &[&[index]], None, f64::from(index));
        }
        assert!(names.len() <= 16);
        assert!(names.name(&[39], None, 40.0).is_some());
        assert!(names.name(&[0], None, 40.0).is_none());
    }
}
