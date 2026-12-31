
use crate::address::{Ip, BROADCAST, MULTICAST};
use crate::dns::is_valid_name;
use crate::wire::{Reader, Text};
use std::str;

pub type Id = [u8; 16];

pub const MOST_RELAYS: usize = 2_048;
pub const TCP: u8 = 1;
pub const UDP: u8 = 2;
const LONGEST_INTERFACE: usize = 15;
const LONGEST_SERVICE: usize = 64;
const DNS_PORT: u16 = 53;

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Target {
    Interface(Text),
    Socks(Text, u16),
    Http(Text, u16),
    KnownNetwork(Id),
    Vpn(Option<Text>),
    Server { host: Text, port: Option<u16>, is_number: bool },
    Unknown(Text),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Problem {
    None = 0,
    InterfaceName = 1,
    ProxyPort = 2,
    ProxyAddress = 3,
    Service = 4,
    ServerPort = 5,
    DnsPort = 6,
    ServerAddress = 7,
    NotOneServer = 8,
    Unknown = 9,
}

fn is_plain(name: &[u8], longest: usize, also: &[u8]) -> bool {
    !name.is_empty() && name.len() <= longest && name.iter().all(|b| b.is_ascii_alphanumeric() || also.contains(b))
}

impl Target {
    pub fn read(r: &mut Reader) -> Option<Self> {
        Some(match r.u8()? {
            0 => Self::Interface(r.text()?),
            1 => Self::Socks(r.text()?, r.u16()?),
            2 => Self::Http(r.text()?, r.u16()?),
            3 => Self::KnownNetwork(r.id()?),
            4 => Self::Vpn(r.optional(Reader::text)?),
            5 => Self::Server { host: r.text()?, port: r.optional(Reader::u16)?, is_number: r.bool()? },
            6 => Self::Unknown(r.text()?),
            _ => return None,
        })
    }

    pub fn problem(&self) -> Problem {
        let name = |host: &'_ [u8]| str::from_utf8(host).map(str::to_owned).unwrap_or_default();
        match self {
            Self::Interface(name) if !is_plain(name, LONGEST_INTERFACE, b"") => Problem::InterfaceName,
            Self::Socks(_, 0) | Self::Http(_, 0) => Problem::ProxyPort,
            Self::Socks(host, _) | Self::Http(host, _) if Ip::read(&name(host)).is_none() && !is_valid_name(&name(host)) => Problem::ProxyAddress,
            Self::Vpn(Some(id)) if !is_plain(id, LONGEST_SERVICE, b"-") => Problem::Service,
            Self::Server { port: Some(0), .. } => Problem::ServerPort,
            Self::Server { port: Some(DNS_PORT), .. } => Problem::DnsPort,
            Self::Server { host, is_number, .. } => match Ip::read(&name(host)) {
                Some(ip) if ip.kind() & (MULTICAST | BROADCAST) != 0 || ip.bytes().iter().all(|b| *b == 0) => Problem::NotOneServer,
                None if *is_number || !is_valid_name(&name(host)) => Problem::ServerAddress,
                _ => Problem::None,
            },
            Self::Unknown(_) => Problem::Unknown,
            _ => Problem::None,
        }
    }

    pub fn carries(&self, transport: u8) -> bool {
        match self {
            Self::Interface(_) | Self::KnownNetwork(_) | Self::Vpn(_) | Self::Server { .. } => transport == TCP || transport == UDP,
            Self::Socks(..) | Self::Http(..) => transport == TCP,
            Self::Unknown(_) => false,
        }
    }
}

pub type Rates = (Option<i64>, Option<i64>);

pub fn read_rates(r: &mut Reader) -> Option<Rates> {
    Some((r.optional(Reader::i64)?, r.optional(Reader::i64)?))
}

#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Decision {
    pub target: Option<Target>,
    pub primary: Option<Target>,
    pub blocks: bool,
    pub class: u8,
    pub rates: Option<Rates>,
    pub rule: Option<Id>,
}

impl Decision {
    pub fn read(r: &mut Reader) -> Option<Self> {
        Some(Self {
            target: r.optional(Target::read)?,
            primary: r.optional(Target::read)?,
            blocks: r.bool()?,
            class: r.u8()?,
            rates: r.optional(read_rates)?,
            rule: r.optional(Reader::id)?,
        })
    }

    pub fn is_kill_switch(&self) -> bool {
        self.target.is_some() && self.blocks
    }

    pub fn stays_with(&self, now: &Self) -> bool {
        self.primary == now.primary && self.blocks == now.blocks && self.class == now.class && self.rates == now.rates
    }

    fn unavailable(&self, transport: u8) -> Plan {
        if self.blocks { Plan::of(Way::Block) } else { self.without_route(transport) }
    }

    fn without_route(&self, transport: u8) -> Plan {
        if self.rates.is_some() || (transport == TCP && self.class != 0) {
            return Plan { falls_back: true, ..Plan::of(Way::Unrouted) };
        }
        Plan::of(Way::Direct)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Way {
    Block = 0,
    Direct = 1,
    Unrouted = 2,
    Target = 3,
    Primary = 4,
    Network = 5,
    Tunnel = 6,
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Plan {
    pub way: u8,
    pub falls_back: bool,
    pub place: u32,
}

impl Plan {
    pub fn of(way: Way) -> Self {
        Self { way: way as u8, falls_back: false, place: 0 }
    }
}

#[derive(Debug)]
pub struct Service {
    pub id: Text,
    pub interface: Option<Text>,
    pub exit: Option<Text>,
}

impl Service {
    pub fn read(r: &mut Reader) -> Option<Self> {
        Some(Self { id: r.text()?, interface: r.optional(Reader::text)?, exit: r.optional(Reader::text)? })
    }
}

pub fn tunnel(services: &[Service], id: Option<&[u8]>, is_up: impl Fn(&[u8]) -> bool) -> Option<usize> {
    services.iter().position(|s| id.is_none_or(|id| *s.id == *id) && s.interface.as_deref().is_some_and(&is_up))
}

pub struct Networks {
    pub current: Vec<(Text, Text)>,
    pub bound: Vec<(Id, Vec<Text>)>,
}

impl Networks {
    pub fn read(r: &mut Reader) -> Option<Self> {
        Some(Self { current: r.list(|r| Some((r.text()?, r.text()?)))?, bound: r.list(|r| Some((r.id()?, r.list(Reader::text)?)))? })
    }

    pub fn interface(&self, profile: &Id, is_up: impl Fn(&[u8]) -> bool) -> Option<usize> {
        let (_, bound) = self.bound.iter().find(|(id, _)| id == profile)?;
        let fitting = self.current.iter().enumerate().filter(|(_, (name, network))| is_up(name) && bound.contains(network));
        fitting.min_by_key(|(_, (name, _))| name).map(|(place, _)| place)
    }
}

pub struct State {
    pub transport: u8,
    pub relays_open: usize,
    pub interfaces: Vec<Text>,
    pub networks: Option<Networks>,
    pub services: Option<Vec<Service>>,
    pub is_admitted: bool,
    pub is_proxy_refused: bool,
}

impl State {
    pub fn read(r: &mut Reader) -> Option<Self> {
        Some(Self {
            transport: r.u8()?,
            relays_open: usize::try_from(r.u32()?).ok()?,
            interfaces: r.list(Reader::text)?,
            networks: r.optional(Networks::read)?,
            services: r.optional(|r| r.list(Service::read))?,
            is_admitted: r.bool()?,
            is_proxy_refused: r.bool()?,
        })
    }

    fn is_up(&self, interface: &[u8]) -> bool {
        self.interfaces.iter().any(|name| **name == *interface)
    }

    fn can_use(&self, target: &Target) -> bool {
        target.carries(self.transport) && target.problem() == Problem::None
            && match target {
                Target::Interface(name) => self.is_up(name),
                Target::Server { .. } => self.is_admitted,
                Target::Socks(..) | Target::Http(..) => !self.is_proxy_refused,
                _ => true,
            }
    }
}

pub fn plan(decision: Option<&Decision>, state: &State) -> Plan {
    let Some(decision) = decision else { return Plan::of(Way::Direct) };
    if state.relays_open >= MOST_RELAYS {
        return Plan::of(if decision.blocks { Way::Block } else { Way::Direct });
    }
    let Some(target) = &decision.target else {
        let is_crowded = state.transport != TCP && state.relays_open >= MOST_RELAYS / 2;
        return if is_crowded { Plan::of(Way::Direct) } else { decision.without_route(state.transport) };
    };
    let through = |way: Way, place: Option<usize>| {
        let place = place.and_then(|place| u32::try_from(place).ok()).filter(|_| state.can_use(target));
        place.map(|place| Plan { way: way as u8, falls_back: !decision.blocks, place })
    };
    let found = match target {
        Target::Vpn(id) => through(Way::Tunnel, state.services.as_ref().and_then(|s| tunnel(s, id.as_deref(), |name| state.is_up(name)))),
        Target::KnownNetwork(id) => through(Way::Network, state.networks.as_ref().and_then(|n| n.interface(id, |name| state.is_up(name)))),
        Target::Interface(name) if !state.is_up(name) => {
            let primary = decision.primary.as_ref().filter(|primary| *primary != target && state.can_use(primary));
            primary.map(|_| Plan { falls_back: !decision.blocks, ..Plan::of(Way::Primary) })
        }
        _ => through(Way::Target, Some(0)),
    };
    found.unwrap_or_else(|| decision.unavailable(state.transport))
}

pub fn allows_datagram(decision: Option<&Decision>, relayed: Option<&Target>, opened_by: Option<&Decision>) -> bool {
    let Some(decision) = decision.filter(|d| d.is_kill_switch()) else { return true };
    let is_same_rule = matches!(relayed, Some(Target::Interface(_)))
        && opened_by.is_some_and(|opened| decision.rule.is_some() && decision.rule == opened.rule && decision.primary == opened.primary);
    is_same_rule || decision.target.as_ref() == relayed || decision.primary.as_ref() == relayed
}

pub fn rewrites_datagram(decision: Option<&Decision>, relayed: Option<&Target>) -> bool {
    matches!(relayed, Some(Target::Server { .. })) && decision.is_some_and(|d| d.target.as_ref() == relayed)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Path {
    OtherServer,
    Itself,
    Fallback,
}

impl Path {
    pub fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            0 => Self::OtherServer,
            1 => Self::Itself,
            2 => Self::Fallback,
            _ => return None,
        })
    }
}

pub fn keeps_path(path: Path, decision: Option<&Decision>, relayed: Option<&Target>, opened_by: Option<&Decision>) -> bool {
    let is_rewritten = rewrites_datagram(decision, relayed);
    match path {
        Path::OtherServer => is_rewritten,
        Path::Fallback if is_rewritten => decision.is_some_and(|d| !d.blocks),
        Path::Itself | Path::Fallback => !is_rewritten && allows_datagram(decision, relayed, opened_by),
    }
}

pub fn keeps_tunnel(relayed: Option<&Target>, id: &[u8], interface: &[u8], services: Option<&[Service]>) -> bool {
    let is_pinned = matches!(relayed, Some(Target::Interface(name)) if **name == *interface);
    let service = services.and_then(|services| services.iter().find(|s| *s.id == *id));
    is_pinned && service.is_some_and(|s| s.interface.as_deref() == Some(interface))
}

pub fn keeps_network(relayed: Option<&Target>, wanted: &[Text], current: &[(Text, Text)]) -> bool {
    let Some(Target::Interface(name)) = relayed else { return false };
    current.iter().find(|(other, _)| other == name).is_some_and(|(_, network)| wanted.contains(network))
}

#[cfg(test)]
mod tests;
