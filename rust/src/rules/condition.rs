
use super::connection::Connection;
use super::ALWAYS;
use crate::blocked::Address;
use crate::programs::{Action, Reference, Script};
use crate::wire::{Reader, Text};

pub type Id = [u8; 16];

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Server {
    pub rank: u8,
    pub detail: u32,
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Specificity {
    pub detail: u32,
    pub server: u8,
    pub port: u8,
    pub app: u8,
    pub extras: u8,
}

#[derive(Clone)]
pub enum Matcher {
    Any,
    Host(Text),
    Domain(Text),
    Range { network: Address, prefix: u32, server: Server },
    LocalNetwork,
    Multicast,
    Broadcast,
    Bonjour,
    OnLink,
    Regex(u32),
    Group(u32),
    Unsupported,
}

#[derive(Clone)]
pub enum Who {
    Any,
    Program(Reference),
    Group(u32),
    Tagged(Vec<u32>),
    AppleServices,
    Developer(Text),
}

#[derive(Clone, Copy)]
pub enum Ports {
    Any,
    Single(u16),
    Range(u16, u16),
    Group(u32),
}

#[derive(Clone)]
pub enum Interface {
    Any,
    Kind(u8),
    Named(Text),
}

#[derive(Clone)]
pub struct Geo {
    is_exclusion: bool,
    codes: Vec<Text>,
}

#[derive(Clone)]
pub struct Exit {
    countries: Vec<Text>,
    allows_unknown: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Standing {
    Ordinary,
    Priority,
    Managed,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum VpnPolicy {
    None,
    Required,
    Exempt,
}

#[derive(Clone)]
pub struct Condition {
    pub who: Who,
    pub matcher: Matcher,
    pub ports: Ports,
    pub transport: u8,
    pub direction: u8,
    pub interface: Interface,
    pub geo: Option<Geo>,
    pub via: Option<Reference>,
    pub via_any_depth: bool,
    pub script: Option<Script<Text>>,
    pub owner: Option<Option<u32>>,
    pub while_interface: Option<(bool, u8)>,
    pub verified_only: bool,
}

#[derive(Clone, Copy)]
pub struct Relay(u8);

#[derive(Clone)]
pub struct Rule {
    pub id: Id,
    pub group: Id,
    pub is_enabled: bool,
    pub action: Action,
    pub scheduled: Option<Action>,
    pub schedule: u32,
    pub section_schedule: u32,
    pub expires: Option<f64>,
    pub created: f64,
    pub standing: Standing,
    pub covers_helpers: bool,
    pub vpn: VpnPolicy,
    pub exit: Option<Exit>,
    pub has_extras: bool,
    pub needs_allow: bool,
    pub relay: Relay,
    pub is_exception: bool,
    pub limits_model: bool,
    pub is_temporary: bool,
    pub condition: Condition,
    pub narrow: Specificity,
    pub position: u32,
    pub held_off: u8,
}

impl Relay {
    pub fn asks(self) -> bool {
        self.0 & 1 != 0
    }

    pub fn is_kill_switch(self) -> bool {
        self.0 & 2 != 0
    }

    pub fn is_through_vpn(self) -> bool {
        self.0 & 4 != 0
    }
}

pub fn read_range(r: &mut Reader) -> Option<(Address, u32)> {
    let address = Address::from_bytes(r.bytes()?)?;
    let prefix = u32::from(r.u8()?);
    Some((address.masked(prefix)?, prefix))
}

impl Matcher {
    pub fn read(r: &mut Reader) -> Option<Self> {
        Some(match r.u8()? {
            0 => Self::Any,
            1 => Self::Host(r.text()?),
            2 => Self::Domain(r.text()?),
            3 => {
                let address = Address::from_bytes(r.bytes()?)?;
                let prefix = u32::from(r.u8()?);
                let is_single = prefix == if address.is_v6() { 128 } else { 32 };
                let server = if is_single { Server { rank: 4, detail: 0 } } else { Server { rank: 2, detail: address.ranked(prefix) } };
                Self::Range { network: address.masked(prefix)?, prefix, server }
            }
            4 => Self::LocalNetwork,
            5 => Self::Multicast,
            6 => Self::Broadcast,
            7 => Self::Bonjour,
            8 => Self::OnLink,
            9 => Self::Regex(r.u32()?),
            10 => Self::Group(r.u32()?),
            11 => Self::Unsupported,
            _ => return None,
        })
    }

    pub fn server(&self) -> Server {
        let (rank, detail) = match self {
            Self::Any | Self::Unsupported => (0, 0),
            Self::Regex(_) => (1, 0),
            Self::Range { server, .. } => return *server,
            Self::LocalNetwork => (2, 0),
            Self::OnLink => (2, 1),
            Self::Multicast => (2, 4),
            Self::Broadcast => (2, 32),
            Self::Bonjour => (2, 127),
            Self::Domain(name) => (3, u32::try_from(name.split(|b| *b == b'.').filter(|label| !label.is_empty()).count()).unwrap_or(u32::MAX)),
            Self::Group(_) => (3, 0),
            Self::Host(_) => (4, 0),
        };
        Server { rank, detail }
    }

    pub fn is_name(&self) -> bool {
        matches!(self, Self::Host(_) | Self::Domain(_) | Self::Regex(_))
    }
}

impl Who {
    fn read(r: &mut Reader) -> Option<Self> {
        Some(match r.u8()? {
            0 => Self::Any,
            1 => Self::Program(Reference::read(r)?),
            2 => Self::Group(r.u32()?),
            3 => Self::Tagged(r.list(Reader::u32)?),
            4 => Self::AppleServices,
            5 => Self::Developer(r.text()?),
            _ => return None,
        })
    }
}

impl Ports {
    fn read(r: &mut Reader) -> Option<Self> {
        Some(match r.u8()? {
            0 => Self::Any,
            1 => Self::Single(r.u16()?),
            2 => Self::Range(r.u16()?, r.u16()?),
            3 => Self::Group(r.u32()?),
            _ => return None,
        })
    }

    pub fn include(self, port: u16) -> Option<bool> {
        match self {
            Self::Any => None,
            Self::Single(one) => Some(one == port),
            Self::Range(low, high) => Some(low <= port && port <= high),
            Self::Group(_) => Some(false),
        }
    }
}

impl Condition {
    pub fn read(r: &mut Reader) -> Option<Self> {
        Some(Self {
            who: Who::read(r)?,
            matcher: Matcher::read(r)?,
            ports: Ports::read(r)?,
            transport: r.u8()?,
            direction: r.u8()?,
            interface: match r.u8()? {
                0 => Interface::Any,
                1 => Interface::Kind(r.u8()?),
                2 => Interface::Named(r.text()?),
                _ => return None,
            },
            geo: r.optional(|r| Some(Geo { is_exclusion: r.bool()?, codes: r.list(Reader::text)? }))?,
            via: r.optional(Reference::read)?,
            via_any_depth: r.bool()?,
            script: r.optional(Script::<Text>::read)?,
            owner: r.optional(|r| r.optional(Reader::u32))?,
            while_interface: r.optional(|r| Some((r.bool()?, r.u8()?)))?,
            verified_only: r.bool()?,
        })
    }

    pub fn specificity(&self) -> Specificity {
        let Server { rank, detail } = self.matcher.server();
        let extras = [
            self.transport != 0, self.direction != 2, !matches!(self.interface, Interface::Any), self.geo.is_some(), self.via.is_some(),
            self.script.is_some(), self.owner.is_some(), self.verified_only,
        ];
        Specificity {
            detail,
            server: rank,
            port: match self.ports { Ports::Any => 0, Ports::Single(_) => 2, Ports::Range(..) | Ports::Group(_) => 1 },
            app: match self.who { Who::Any => 0, Who::Program(_) => 2, _ => 1 },
            extras: extras.iter().fold(0, |count: u8, is_set| count.saturating_add(u8::from(*is_set))),
        }
    }

    pub fn covers_all_outgoing(&self) -> bool {
        self.direction != 1 && self.while_interface.is_none()
            && self.specificity() == Specificity { extras: u8::from(self.direction == 0), ..Specificity::default() }
            && matches!(self.matcher, Matcher::Any)
    }
}

impl Rule {
    pub fn read(r: &mut Reader) -> Option<Self> {
        let mut rule = Self {
            id: r.id()?,
            group: r.id()?,
            is_enabled: r.bool()?,
            action: Action::read(r)?,
            scheduled: r.optional(Action::read)?,
            schedule: r.u32()?,
            section_schedule: r.u32()?,
            expires: r.optional(Reader::f64)?,
            created: r.f64()?,
            standing: match r.u8()? {
                0 => Standing::Ordinary,
                1 => Standing::Priority,
                2 => Standing::Managed,
                _ => return None,
            },
            covers_helpers: r.bool()?,
            vpn: match r.u8()? {
                0 => VpnPolicy::None,
                1 => VpnPolicy::Required,
                2 => VpnPolicy::Exempt,
                _ => return None,
            },
            exit: r.optional(|r| Some(Exit { countries: r.list(Reader::text)?, allows_unknown: r.bool()? }))?,
            has_extras: r.bool()?,
            needs_allow: r.bool()?,
            relay: Relay(r.u8()?),
            is_exception: r.bool()?,
            limits_model: r.bool()?,
            is_temporary: r.bool()?,
            condition: Condition::read(r)?,
            narrow: Specificity::default(),
            position: u32::MAX,
            held_off: 0,
        };
        rule.narrow = rule.condition.specificity();
        Some(rule)
    }

    pub fn takes_part(&self) -> bool {
        self.held_off == 0
    }

    pub fn action_now(&self, c: &Connection) -> Action {
        match self.scheduled.filter(|_| self.schedule != ALWAYS) {
            Some(scheduled) if c.is_schedule_gone(self.schedule) => {
                let gives_way = self.action == Action::Allow && !self.relay.is_kill_switch() && !self.relay.is_through_vpn();
                if scheduled == Action::Deny || gives_way { scheduled } else { self.action }
            }
            Some(scheduled) if c.is_schedule_open(self.schedule) => scheduled,
            _ => self.action,
        }
    }
}

impl Geo {
    pub fn names_exceptions(&self) -> bool {
        self.is_exclusion && !self.codes.is_empty()
    }

    pub fn matches(&self, country: Option<&[u8]>) -> bool {
        !self.codes.is_empty() && country.is_some_and(|country| self.codes.iter().any(|code| **code == *country) != self.is_exclusion)
    }
}

impl Exit {
    pub fn permits(&self, exit: Option<&[u8]>) -> bool {
        exit.map_or(self.allows_unknown, |exit| self.countries.iter().any(|country| **country == *exit))
    }
}
