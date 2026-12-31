
use crate::wire::Reader;
use std::collections::HashSet;

pub struct Network {
    is_expensive: bool,
    is_vpn: bool,
    is_ethernet: bool,
    has_unresolved: bool,
    signatures: HashSet<u32>,
}

pub struct Profile {
    order: i64,
    switches: bool,
    is_fallback: bool,
    with_hotspot: bool,
    with_vpn: bool,
    with_ethernet: bool,
    names_wifi: bool,
    networks: HashSet<u32>,
    limit: u64,
}

pub struct Choice {
    network: Network,
    profiles: Vec<Profile>,
}

#[derive(Clone, Copy, Default)]
pub struct Standing {
    pub active: Option<usize>,
    pub scheduled: Option<usize>,
    pub before_vpn: Option<usize>,
    pub is_same_place: bool,
    pub leaves_vpn: bool,
}

impl Network {
    fn read(r: &mut Reader) -> Option<Self> {
        Some(Self { is_expensive: r.bool()?, is_vpn: r.bool()?, is_ethernet: r.bool()?, has_unresolved: r.bool()?, signatures: numbers(r)? })
    }

    fn is_identified(&self) -> bool {
        !self.signatures.is_empty() && !self.has_unresolved
    }
}

fn numbers(r: &mut Reader) -> Option<HashSet<u32>> {
    Some(r.list(Reader::u32)?.into_iter().collect())
}

impl Profile {
    fn read(r: &mut Reader) -> Option<Self> {
        Some(Self {
            order: r.i64()?,
            switches: r.bool()?,
            is_fallback: r.bool()?,
            with_hotspot: r.bool()?,
            with_vpn: r.bool()?,
            with_ethernet: r.bool()?,
            names_wifi: r.bool()?,
            networks: numbers(r)?,
            limit: r.u64()?,
        })
    }

    fn matches(&self, network: &Network) -> bool {
        self.switches
            && (network.is_expensive && self.with_hotspot
                || network.is_vpn && self.with_vpn
                || if self.networks.is_empty() {
                    self.names_wifi || self.with_ethernet && network.is_ethernet
                } else {
                    network.is_identified() && network.signatures.is_subset(&self.networks)
                })
    }
}

impl Choice {
    pub fn read(r: &mut Reader) -> Option<Self> {
        Some(Self { network: Network::read(r)?, profiles: r.list(Profile::read)? })
    }

    fn ordered(&self) -> Vec<(usize, &Profile)> {
        let mut ordered: Vec<_> = self.profiles.iter().enumerate().collect();
        ordered.sort_by_key(|(_, profile)| profile.order);
        ordered
    }

    pub fn matches(&self, place: usize) -> bool {
        self.profiles.get(place).is_some_and(|profile| profile.matches(&self.network))
    }

    fn is_fallback(&self, place: usize) -> bool {
        self.profiles.get(place).is_some_and(|profile| profile.is_fallback)
    }

    fn is_with_vpn(&self, place: usize) -> bool {
        self.profiles.get(place).is_some_and(|profile| profile.with_vpn)
    }

    pub fn selected(&self) -> Option<usize> {
        let ordered = self.ordered();
        let first = |wanted: &dyn Fn(&Profile) -> bool| ordered.iter().find(|(_, profile)| wanted(profile)).map(|(place, _)| *place);
        first(&|profile| self.network.is_vpn && profile.with_vpn && profile.networks.is_empty() && profile.matches(&self.network))
            .or_else(|| first(&|profile| !profile.is_fallback && profile.matches(&self.network)))
            .or_else(|| self.first_of_several(&ordered))
            .or_else(|| first(&|profile| profile.is_fallback))
    }

    fn first_of_several(&self, ordered: &[(usize, &Profile)]) -> Option<usize> {
        let here = &self.network.signatures;
        let usable = || ordered.iter().filter(|(_, profile)| profile.switches);
        if here.len() < 2 || self.network.has_unresolved || !here.iter().all(|one| usable().any(|(_, profile)| profile.networks.contains(one))) {
            return None;
        }
        usable().find(|(_, profile)| !profile.networks.is_disjoint(here)).map(|(place, _)| *place)
    }

    pub fn here(&self, now: Standing) -> Option<usize> {
        if now.scheduled.is_some() {
            return now.scheduled;
        }
        let selected = self.selected();
        if self.network.is_vpn && selected.is_some_and(|selected| self.is_with_vpn(selected)) {
            return selected;
        }
        let stays = |active: &usize| self.matches(*active) && (!self.is_fallback(*active) || selected.is_none_or(|selected| self.is_fallback(selected)));
        now.active.filter(stays).or(selected)
    }

    pub fn after_change(&self, now: Standing) -> Option<usize> {
        let selected = self.selected();
        if now.leaves_vpn && selected.is_none_or(|selected| self.is_fallback(selected)) {
            return now.before_vpn.filter(|before| !self.is_with_vpn(*before) && (now.is_same_place || self.matches(*before))).or(selected);
        }
        selected
    }

    pub fn is_unknown(&self, bound: &HashSet<u32>) -> bool {
        self.network.is_identified() && !self.network.signatures.is_subset(bound) && self.selected().is_none_or(|selected| self.is_fallback(selected))
    }

    pub fn over_limit(&self, used: u64) -> Option<usize> {
        let ordered = self.ordered();
        let reached = || ordered.iter().filter(|(_, profile)| profile.limit > 0 && used >= profile.limit);
        let highest = reached().map(|(_, profile)| profile.limit).max()?;
        reached().find(|(_, profile)| profile.limit == highest).map(|(place, _)| *place)
    }
}

pub fn answer(bytes: &[u8]) -> Option<usize> {
    let mut r = Reader::new(bytes);
    let choice = Choice::read(&mut r)?;
    let place = |r: &mut Reader| Some(r.optional(Reader::u32)?.map(|place| place as usize));
    match r.u8()? {
        0 => choice.selected(),
        question @ (1 | 2) => {
            let now = Standing { active: place(&mut r)?, scheduled: place(&mut r)?, before_vpn: place(&mut r)?, is_same_place: r.bool()?, leaves_vpn: r.bool()? };
            if question == 1 { choice.here(now) } else { choice.after_change(now) }
        }
        3 => choice.is_unknown(&numbers(&mut r)?).then_some(1),
        4 => choice.over_limit(r.u64()?),
        5 => choice.matches(r.u32()? as usize).then_some(1),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn network(signatures: &[u32]) -> Network {
        Network { is_expensive: false, is_vpn: false, is_ethernet: false, has_unresolved: false, signatures: signatures.iter().copied().collect() }
    }

    fn profile(networks: &[u32]) -> Profile {
        Profile {
            order: 0, switches: true, is_fallback: false, with_hotspot: false, with_vpn: false, with_ethernet: false, names_wifi: false,
            networks: networks.iter().copied().collect(), limit: 0,
        }
    }

    fn fallback() -> Profile {
        Profile { is_fallback: true, ..profile(&[]) }
    }

    #[test]
    fn a_foreign_network_beside_home_is_not_home() {
        let choice = |here: Network| Choice { network: here, profiles: vec![fallback(), profile(&[1]), profile(&[2])] };
        assert_eq!(choice(network(&[1])).selected(), Some(1));
        assert_eq!(choice(network(&[1, 2])).selected(), Some(1));
        assert_eq!(choice(network(&[1, 9])).selected(), Some(0));
        assert_eq!(choice(Network { has_unresolved: true, ..network(&[1]) }).selected(), Some(0));
        assert_eq!(choice(Network { has_unresolved: true, ..network(&[1, 2]) }).selected(), Some(0));
        let named = Profile { names_wifi: true, with_ethernet: true, ..profile(&[1]) };
        assert_eq!(Choice { network: Network { is_ethernet: true, ..network(&[9]) }, profiles: vec![named, fallback()] }.selected(), Some(1));
    }

    #[test]
    fn a_vpn_that_drops_elsewhere_does_not_bring_home_back() {
        let vpn = Profile { with_vpn: true, ..profile(&[]) };
        let choice = Choice { network: network(&[9]), profiles: vec![fallback(), profile(&[1]), vpn] };
        let now = Standing { before_vpn: Some(1), leaves_vpn: true, ..Standing::default() };
        assert_eq!(choice.after_change(now), Some(0));
        assert_eq!(choice.after_change(Standing { is_same_place: true, ..now }), Some(1));
        assert_eq!(choice.after_change(Standing { is_same_place: true, leaves_vpn: false, ..now }), Some(0));
    }

    #[test]
    fn the_one_in_force_stays_only_when_this_network_selects_it() {
        let wide = Profile { order: 1, ..profile(&[1, 2]) };
        let choice = Choice { network: network(&[1]), profiles: vec![fallback(), profile(&[1]), wide] };
        let active = |place| Standing { active: Some(place), ..Standing::default() };
        assert_eq!([0, 1, 2].map(|place| choice.here(active(place))), [Some(1), Some(1), Some(2)]);
        assert_eq!(choice.here(Standing { scheduled: Some(0), ..active(1) }), Some(0));
    }

    #[test]
    fn limits_go_in_steps() {
        let limited = |limit, order| Profile { limit, order, ..profile(&[]) };
        let choice = Choice { network: network(&[]), profiles: vec![limited(10, 0), limited(5, 1), limited(10, -1), limited(0, -2)] };
        assert_eq!([4, 5, 9, 10].map(|used| choice.over_limit(used)), [None, Some(1), Some(1), Some(2)]);
    }

    #[test]
    fn unknown_is_what_is_identified_and_bound_to_nobody() {
        let choice = |signatures: &[u32]| Choice { network: network(signatures), profiles: vec![fallback(), profile(&[1])] };
        let bound = HashSet::from([1, 2]);
        assert!(choice(&[3]).is_unknown(&bound) && !choice(&[1]).is_unknown(&bound) && !choice(&[2]).is_unknown(&bound) && !choice(&[]).is_unknown(&bound));
        assert_eq!(answer(&[]), None);
    }
}
