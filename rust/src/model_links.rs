
use crate::wire::{Reader, Writer};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq)]
pub struct Listener {
    pub program: u32,
    pub port: u16,
    pub is_open: bool,
    pub clients: Vec<u32>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Links {
    pub ports: BTreeMap<u16, bool>,
    pub clients: BTreeSet<u32>,
    pub servers: BTreeSet<u32>,
}

pub fn links(models: &[u32], listeners: &[Listener]) -> BTreeMap<u32, Links> {
    let of = |program: u32| models.get(program as usize).copied().filter(|model| *model != u32::MAX);
    let mut found: BTreeMap<u32, Links> = BTreeMap::new();
    for listener in listeners {
        let owner = of(listener.program);
        if let Some(owner) = owner {
            *found.entry(owner).or_default().ports.entry(listener.port).or_default() |= listener.is_open;
        }
        for client in &listener.clients {
            let theirs = of(*client);
            if theirs == owner {
                continue;
            }
            if let Some(owner) = owner {
                found.entry(owner).or_default().clients.insert(*client);
            }
            if let Some(model) = theirs {
                found.entry(model).or_default().servers.insert(listener.program);
            }
        }
    }
    found
}

pub fn answer(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut r = Reader::new(bytes);
    let models = r.list(Reader::u32)?;
    let listeners = r.list(|r| Some(Listener { program: r.u32()?, port: r.u16()?, is_open: r.bool()?, clients: r.list(Reader::u32)? }))?;
    if !r.is_empty() {
        return None;
    }
    let found = links(&models, &listeners);
    let mut w = Writer::default();
    w.count(found.len());
    for (model, links) in &found {
        w.raw(&model.to_le_bytes());
        w.count(links.ports.len());
        for (port, is_open) in &links.ports {
            w.raw(&port.to_le_bytes());
            w.raw(&[u8::from(*is_open)]);
        }
        for programs in [&links.clients, &links.servers] {
            w.count(programs.len());
            programs.iter().for_each(|program| w.raw(&program.to_le_bytes()));
        }
    }
    Some(w.bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NO: u32 = u32::MAX;

    fn listener(program: u32, port: u16, is_open: bool, clients: &[u32]) -> Listener {
        Listener { program, port, is_open, clients: clients.to_vec() }
    }

    #[test]
    fn tells_clients_from_servers_and_from_the_model_itself() {
        let models = [0, 0, 1, NO, NO];
        let found = links(&models, &[listener(0, 11434, false, &[1, 4, 4]), listener(1, 9000, true, &[]), listener(3, 8118, false, &[1, 4]), listener(2, 8080, false, &[0])]);
        assert_eq!(found[&0].ports, BTreeMap::from([(9000, true), (11434, false)]));
        assert_eq!((&found[&0].clients, &found[&0].servers), (&BTreeSet::from([4]), &BTreeSet::from([2, 3])));
        assert_eq!((&found[&1].clients, found[&1].servers.len()), (&BTreeSet::from([0]), 0));
        assert_eq!(found.len(), 2);
    }

    #[test]
    fn a_port_open_at_one_address_is_open() {
        for order in [[true, false], [false, true]] {
            let found = links(&[0], &order.map(|is_open| listener(0, 80, is_open, &[])));
            assert_eq!(found[&0].ports, BTreeMap::from([(80, true)]));
        }
    }

    #[test]
    fn programs_that_are_not_in_the_list_are_nobody() {
        assert!(links(&[], &[listener(7, 80, true, &[8])]).is_empty());
        assert_eq!(answer(&[0, 0, 0, 0, 0, 0, 0, 0]), Some(vec![0; 4]));
        assert_eq!(answer(&[0, 0, 0, 0, 0, 0, 0, 0, 1]), None);
        assert_eq!(answer(&[1, 0, 0, 0]), None);
    }
}
