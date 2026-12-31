
use super::ALWAYS;
use crate::blocked::Address;
use crate::programs::Action;
use crate::schedule::{Clock, Schedule};
use crate::wire::{Reader, Text};
use std::cell::{Cell, OnceCell};

pub const WIFI: u8 = 0;
pub const ETHERNET: u8 = 1;
pub const VPN: u8 = 2;
pub const LOOPBACK: u8 = 3;
pub const OTHER: u8 = 4;
const TCP: u8 = 1;
const UDP: u8 = 2;
const UNKNOWN_INTERFACE: &[u8] = b"unknown";

pub trait Ask {
    fn expression(&self, expression: u32, name: u32) -> u8;
    fn country(&self) -> Option<Text>;
}

pub struct Nobody;

impl Ask for Nobody {
    fn expression(&self, _: u32, _: u32) -> u8 {
        0
    }

    fn country(&self) -> Option<Text> {
        None
    }
}

struct Answers<'a> {
    ask: &'a dyn Ask,
    name: u32,
    expressions: Vec<Cell<Option<u8>>>,
    country: OnceCell<Option<Text>>,
}

pub struct Connection<'a> {
    pub host: Option<&'a [u8]>,
    pub name: &'a [u8],
    pub address: Option<Address>,
    pub service_port: u16,
    pub port: u16,
    pub transport: u8,
    pub is_udp: bool,
    pub is_incoming: bool,
    pub interface_kind: u8,
    pub interface: &'a [u8],
    pub on_local_subnet: bool,
    pub on_link_subnet: bool,
    pub on_subnet_broadcast: bool,
    pub exit: Option<&'a [u8]>,
    pub now: f64,
    pub is_open: bool,
    pub is_relayed: bool,
    pub is_past_pause: bool,
    pub aliases: Vec<(&'a [u8], &'a [u8])>,
    schedules: Vec<bool>,
    answers: Answers<'a>,
}

pub const NO_EXPRESSION: u32 = u32::MAX;

impl<'a> Connection<'a> {
    pub fn read(bytes: &'a [u8], schedules: &[Schedule], expressions: usize, ask: &'a dyn Ask) -> Option<Self> {
        let mut r = Reader::new(bytes);
        let r = &mut r;
        let mut found = Self {
            host: r.optional(Reader::bytes)?,
            name: r.bytes()?,
            address: Address::from_bytes(r.bytes()?),
            service_port: r.u16()?,
            port: r.u16()?,
            transport: r.u8()?,
            is_udp: r.bool()?,
            is_incoming: r.bool()?,
            interface_kind: r.u8()?,
            interface: r.bytes()?,
            on_local_subnet: r.bool()?,
            on_link_subnet: r.bool()?,
            on_subnet_broadcast: r.bool()?,
            exit: r.optional(Reader::bytes)?,
            now: r.f64()?,
            is_open: r.bool()?,
            is_relayed: r.bool()?,
            is_past_pause: r.bool()?,
            aliases: r.list(|r| Some((r.bytes()?, r.bytes()?)))?,
            schedules: Vec::new(),
            answers: Answers { ask, name: 0, expressions: vec![Cell::new(None); expressions], country: OnceCell::new() },
        };
        let clock = r.optional(|r| Some(Clock { weekday: r.u8()?, minute: r.u16()? }))?;
        found.schedules = schedules.iter().map(|schedule| clock.is_some_and(|clock| schedule.is_open(clock))).collect();
        r.is_empty().then_some(found)
    }

    pub fn to_alias(&self, place: usize) -> Option<Self> {
        let (host, name) = *self.aliases.get(place)?;
        let number = u32::try_from(place).ok()?.checked_add(1)?;
        Some(Self {
            host: Some(host),
            name,
            is_open: true,
            aliases: Vec::new(),
            schedules: self.schedules.clone(),
            answers: Answers { ask: self.answers.ask, name: number, expressions: vec![Cell::new(None); self.answers.expressions.len()], country: self.answers.country.clone() },
            ..*self
        })
    }

    pub fn leaving<'b>(&'b self, interface: &'b [u8], interface_kind: u8, exit: Option<&'b [u8]>) -> Connection<'b> {
        Connection {
            interface,
            interface_kind,
            exit,
            aliases: self.aliases.clone(),
            schedules: self.schedules.clone(),
            answers: Answers { ask: self.answers.ask, name: self.answers.name, expressions: self.answers.expressions.clone(), country: self.answers.country.clone() },
            ..*self
        }
    }

    pub fn is_schedule_open(&self, schedule: u32) -> bool {
        schedule == ALWAYS || self.schedules.get(schedule as usize) == Some(&true)
    }

    pub fn is_in_schedule(&self, schedule: u32, action: Action) -> bool {
        self.is_schedule_open(schedule) || (self.is_schedule_gone(schedule) && action == Action::Deny)
    }

    pub fn is_schedule_gone(&self, schedule: u32) -> bool {
        schedule != ALWAYS && schedule as usize >= self.schedules.len()
    }

    pub fn answer(&self, expression: u32) -> u8 {
        if self.host.is_none() || expression == NO_EXPRESSION {
            return 0;
        }
        let Some(place) = self.answers.expressions.get(expression as usize) else { return 2 };
        place.get().unwrap_or_else(|| {
            let answer = self.answers.ask.expression(expression, self.answers.name);
            place.set(Some(answer));
            answer
        })
    }

    pub fn country(&self) -> Option<&[u8]> {
        self.answers.country.get_or_init(|| self.answers.ask.country()).as_deref()
    }

    pub fn has_address(&self, test: impl Fn(&Address) -> bool) -> bool {
        self.address.as_ref().is_some_and(test)
    }

    pub fn is_loopback(&self) -> bool {
        self.interface_kind == LOOPBACK || self.has_address(Address::is_loopback)
    }

    fn stays_nearby(&self) -> bool {
        self.on_local_subnet || self.has_address(|a| a.is_loopback() || a.is_multicast() || a.is_broadcast() || a.is_link_local())
    }

    pub fn leaves_outside_vpn(&self) -> bool {
        self.interface_kind != VPN && self.interface_kind != LOOPBACK && !self.stays_nearby()
    }

    pub fn asks_exit_country(&self) -> bool {
        !self.is_incoming && self.interface_kind != LOOPBACK && !self.stays_nearby()
    }

    pub fn is_on_link(&self) -> bool {
        self.has_address(|a| {
            !a.is_multicast() && !a.is_broadcast() && !a.is_loopback() && !self.on_subnet_broadcast
                && (self.on_link_subnet
                    || (a.is_link_local() && self.interface.starts_with(b"en") && (self.interface_kind == WIFI || self.interface_kind == ETHERNET)))
        })
    }

    pub fn is_new_and_leaves(&self) -> bool {
        !self.is_open && !self.is_incoming && !self.is_loopback()
    }

    pub fn can_be_paced(&self, includes_other_udp: bool) -> bool {
        match self.transport {
            TCP => true,
            UDP if !self.is_udp || includes_other_udp => !self.on_subnet_broadcast && !self.has_address(|a| a.is_multicast() || a.is_broadcast()),
            _ => false,
        }
    }

    pub fn has_unknown_interface(&self) -> bool {
        self.interface == UNKNOWN_INTERFACE
    }
}
