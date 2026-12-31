
use super::condition::{Matcher, Rule, Who};
use super::connection::Connection;
use crate::blocked::Address;
use crate::programs::{Action, App};
use crate::wire::Text;
use std::collections::HashMap;

#[derive(Default)]
pub struct Lookup {
    hosts: HashMap<Text, Vec<u32>>,
    domains: HashMap<Text, Vec<u32>>,
    ranges: HashMap<(Address, u32), Vec<u32>>,
    prefixes: Vec<u32>,
    bundles: HashMap<Text, Vec<u32>>,
    paths: HashMap<Text, Vec<u32>>,
    teams: HashMap<Text, Vec<u32>>,
    apple_services: Vec<u32>,
    rest: Vec<u32>,
    pinned: HashMap<Text, Vec<u32>>,
}

impl Lookup {
    pub fn new(rules: &[Rule]) -> Self {
        let mut found = Self::default();
        for (index, rule) in (0..).zip(rules).filter(|(_, rule)| rule.takes_part()) {
            let who = &rule.condition.who;
            if let Who::Program(reference) = who {
                if let Some(path) = reference.pinned_path().filter(|_| rule.action != Action::Pass) {
                    found.pinned.entry(path.into()).or_default().push(index);
                }
            }
            let place = match &rule.condition.matcher {
                Matcher::Host(host) => found.hosts.entry(host.clone()).or_default(),
                Matcher::Domain(domain) => found.domains.entry(domain.clone()).or_default(),
                Matcher::Range { network, prefix, .. } => {
                    if !found.prefixes.contains(prefix) {
                        found.prefixes.push(*prefix);
                    }
                    found.ranges.entry((*network, *prefix)).or_default()
                }
                _ => match who {
                    Who::Program(reference) => match reference.key() {
                        Some((true, path)) => found.paths.entry(path.into()).or_default(),
                        Some((false, bundle)) => found.bundles.entry(bundle.into()).or_default(),
                        None => continue,
                    },
                    Who::Developer(team) => found.teams.entry(team.clone()).or_default(),
                    Who::AppleServices => &mut found.apple_services,
                    Who::Any | Who::Group(_) | Who::Tagged(_) => &mut found.rest,
                },
            };
            place.push(index);
        }
        found
    }

    pub fn candidates(&self, c: &Connection, app: &App) -> Vec<u32> {
        let mut found = self.rest.clone();
        let mut add = |place: Option<&Vec<u32>>| found.extend(place.into_iter().flatten());
        if c.host.is_some() {
            add(self.hosts.get(c.name));
            let mut rest = c.name;
            loop {
                add(self.domains.get(rest));
                let Some(next) = rest.iter().position(|b| *b == b'.').and_then(|dot| rest.get(dot.checked_add(1)?..)) else { break };
                rest = next;
            }
        }
        for address in c.address.into_iter().flat_map(Address::and_behind_nat64) {
            for prefix in &self.prefixes {
                add(address.masked(*prefix).and_then(|network| self.ranges.get(&(network, *prefix))));
            }
        }
        for program in [Some(&app.program), app.starter.as_ref()].into_iter().flatten() {
            program.bundles().for_each(|bundle| add(self.bundles.get(bundle)));
            program.paths().for_each(|path| add(self.paths.get(path)));
        }
        app.program.teams().for_each(|team| add(self.teams.get(team)));
        if app.is_apple_service {
            add(Some(&self.apple_services));
        }
        found.sort_unstable();
        found.dedup();
        found
    }

    pub fn pinned(&self, path: &[u8]) -> &[u32] {
        self.pinned.get(path).map_or(&[], Vec::as_slice)
    }
}
