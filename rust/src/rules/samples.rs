
use super::connection::Ask;
use super::{Found, Question, Rules, View, ALWAYS};
use crate::blocked::Index;
use crate::names::Names;
use crate::wire::Text;
use std::cell::Cell;
use std::sync::Arc;

pub const ALLOW: u8 = 0;
pub const DENY: u8 = 1;
pub const ASK: u8 = 2;
pub const PASS: u8 = 3;
pub const GROUP: [u8; 16] = [200; 16];
pub const NOW: f64 = 1_000.0;

pub fn id(n: u8) -> [u8; 16] {
    [n; 16]
}

pub fn text(t: &str) -> Vec<u8> {
    [&u32::try_from(t.len()).unwrap().to_le_bytes(), t.as_bytes()].concat()
}

pub fn some(bytes: &[u8]) -> Vec<u8> {
    [&[1], bytes].concat()
}

pub fn list(items: &[Vec<u8>]) -> Vec<u8> {
    [u32::try_from(items.len()).unwrap().to_le_bytes().to_vec(), items.concat()].concat()
}

pub fn reference(path: &str) -> Vec<u8> {
    [vec![1, 0, 0], some(&text(path)), vec![0, 0, 0]].concat()
}

pub fn signed(bundle: &str, team: &str) -> Vec<u8> {
    [vec![0], some(&text(bundle)), some(&text(team)), vec![0, 0, 0, 0]].concat()
}

pub fn pinned(path: &str, code: &str) -> Vec<u8> {
    [vec![1, 0, 0], some(&text(path)), some(&text(code)), vec![0, 0]].concat()
}

pub fn any_version(path: &str, team: &str) -> Vec<u8> {
    [vec![1, 0], some(&text(team)), some(&text(path)), vec![0, 0, 1]].concat()
}

#[derive(Clone)]
pub struct Asks {
    pub interface: Vec<u8>,
    pub geo: Vec<u8>,
    pub via: Vec<u8>,
    pub via_any_depth: bool,
    pub script: Vec<u8>,
    pub owner: Vec<u8>,
    pub while_interface: Vec<u8>,
    pub verified_only: bool,
}

pub const ANYTHING: Asks = Asks {
    interface: Vec::new(), geo: Vec::new(), via: Vec::new(), via_any_depth: false, script: Vec::new(), owner: Vec::new(), while_interface: Vec::new(), verified_only: false,
};

impl Asks {
    fn bytes(&self) -> Vec<u8> {
        let or_none = |bytes: &Vec<u8>| if bytes.is_empty() { vec![0] } else { bytes.clone() };
        [or_none(&self.interface), or_none(&self.geo), or_none(&self.via), vec![u8::from(self.via_any_depth)], or_none(&self.script), or_none(&self.owner),
         or_none(&self.while_interface), vec![u8::from(self.verified_only)]].concat()
    }
}

#[derive(Clone)]
pub struct SampleRule {
    pub id: u8,
    pub group: [u8; 16],
    pub is_enabled: bool,
    pub action: u8,
    pub scheduled: Option<u8>,
    pub schedule: u32,
    pub section_schedule: u32,
    pub expires: Option<f64>,
    pub standing: u8,
    pub covers_helpers: bool,
    pub vpn: u8,
    pub exit: Option<(Vec<&'static str>, bool)>,
    pub has_extras: bool,
    pub needs_allow: bool,
    pub relay: u8,
    pub limits_model: bool,
    pub is_temporary: bool,
    pub who: Vec<u8>,
    pub matcher: Vec<u8>,
    pub ports: Vec<u8>,
    pub transport: u8,
    pub direction: u8,
    pub asks: Asks,
}

pub fn rule(id: u8, action: u8) -> SampleRule {
    SampleRule {
        id, group: GROUP, is_enabled: true, action, scheduled: None, schedule: ALWAYS, section_schedule: ALWAYS, expires: None, standing: 0,
        covers_helpers: false, vpn: 0, exit: None, has_extras: false, needs_allow: false, relay: 0, limits_model: false, is_temporary: false, who: vec![0], matcher: vec![0], ports: vec![0],
        transport: 0, direction: 2, asks: ANYTHING,
    }
}

pub fn host(name: &str) -> Vec<u8> {
    [vec![1], text(name)].concat()
}

pub fn domain(name: &str) -> Vec<u8> {
    [vec![2], text(name)].concat()
}

pub fn program(path: &str) -> Vec<u8> {
    [vec![1], reference(path)].concat()
}

impl SampleRule {
    pub fn bytes(&self) -> Vec<u8> {
        let mut b = [id(self.id), self.group].concat();
        b.extend([u8::from(self.is_enabled), self.action]);
        b.extend(self.scheduled.map_or(vec![0], |action| vec![1, action]));
        b.extend([self.schedule.to_le_bytes(), self.section_schedule.to_le_bytes()].concat());
        b.extend(self.expires.map_or(vec![0], |end| some(&end.to_le_bytes())));
        b.extend(0f64.to_le_bytes());
        b.extend([self.standing, u8::from(self.covers_helpers), self.vpn]);
        b.extend(self.exit.as_ref().map_or(vec![0], |(codes, allows_unknown)| {
            [vec![1], list(&codes.iter().map(|code| text(code)).collect::<Vec<_>>()), vec![u8::from(*allows_unknown)]].concat()
        }));
        b.extend([u8::from(self.has_extras), u8::from(self.needs_allow), self.relay, 0, u8::from(self.limits_model), u8::from(self.is_temporary || self.expires.is_some())]);
        b.extend([self.who.clone(), self.matcher.clone(), self.ports.clone()].concat());
        b.extend([self.transport, self.direction]);
        b.extend(self.asks.bytes());
        b
    }
}

#[derive(Clone)]
pub struct SampleList {
    pub id: u8,
    pub status: u8,
    pub is_for_browsers: bool,
    pub schedule: u32,
    pub group_schedule: u32,
    pub hosts: Vec<&'static str>,
}

#[derive(Clone)]
pub struct Sample {
    pub filters: bool,
    pub pause: Option<Option<f64>>,
    pub lockdown: bool,
    pub only_monitors: bool,
    pub is_strict: bool,
    pub call_apps: Vec<Vec<u8>>,
    pub limited: Vec<Vec<u8>>,
    pub limited_until: Option<f64>,
    pub kill_switch: bool,
    pub helpers_of_any: bool,
    pub trusts_local: bool,
    pub active_interfaces: Option<u8>,
    pub outgoing: u8,
    pub follows_aliases: bool,
    pub counts_unknown_countries: bool,
    pub order: Option<Vec<u8>>,
    pub profile: Option<Vec<[u8; 16]>>,
    pub groups: Vec<([u8; 16], bool, bool)>,
    pub schedules: Vec<(u8, i64, i64)>,
    pub port_groups: Vec<Vec<(u16, u16, u8)>>,
    pub host_groups: Vec<Vec<Vec<u8>>>,
    pub app_groups: Vec<(u32, Vec<Vec<u8>>)>,
    pub lists: Vec<SampleList>,
    pub speed_limits: Vec<(Vec<u8>, bool)>,
    pub expressions: u32,
    pub rules: Vec<SampleRule>,
}

pub fn sample(rules: &[SampleRule]) -> Sample {
    Sample {
        filters: true, pause: None, lockdown: false, only_monitors: false, is_strict: false, call_apps: vec![], limited: vec![], limited_until: None, kill_switch: false,
        helpers_of_any: false, trusts_local: false, active_interfaces: None, app_groups: vec![], outgoing: ALLOW, follows_aliases: false, counts_unknown_countries: false, order: None, profile: None, groups: vec![(GROUP, true, false)], schedules: vec![], port_groups: vec![],
        host_groups: vec![], lists: vec![], speed_limits: vec![], expressions: 0, rules: rules.to_vec(),
    }
}

impl Sample {
    pub fn bytes(&self) -> Vec<u8> {
        let time = |t: f64| some(&t.to_le_bytes());
        let ids = |ids: &[u8]| list(&ids.iter().map(|n| id(*n).to_vec()).collect::<Vec<_>>());
        let ports = |items: &Vec<(u16, u16, u8)>| list(&items.iter().map(|(low, high, t)| [&low.to_le_bytes()[..], &high.to_le_bytes(), &[*t]].concat()).collect::<Vec<_>>());
        let mut b = vec![u8::from(self.filters)];
        b.extend(self.pause.map_or(vec![0], |until| some(&until.map_or(vec![0], time))));
        b.extend([u8::from(self.lockdown), u8::from(self.only_monitors), u8::from(self.is_strict), u8::from(!self.call_apps.is_empty())]);
        b.extend([list(&self.call_apps), list(&self.limited), self.limited_until.map_or(vec![0], time)].concat());
        b.extend([u8::from(self.kill_switch), u8::from(self.helpers_of_any), u8::from(self.trusts_local), self.outgoing, u8::from(self.follows_aliases), u8::from(self.counts_unknown_countries), 1]);
        b.extend(self.active_interfaces.map_or(vec![0], |kinds| vec![1, kinds]));
        b.extend(list(&[]));
        b.extend(self.order.as_ref().map_or(vec![0], |order| some(&ids(order))));
        b.extend(self.profile.as_ref().map_or(vec![0], |groups| {
            let all: Vec<u8> = self.lists.iter().map(|l| l.id).collect();
            [vec![1, ALLOW, 0], list(&groups.iter().map(|g| g.to_vec()).collect::<Vec<_>>()), ids(&all)].concat()
        }));
        b.extend(list(&self.groups.iter().map(|(id, is_on, is_managed)| [id.to_vec(), vec![u8::from(*is_on), u8::from(*is_managed)]].concat()).collect::<Vec<_>>()));
        b.extend(list(&self.schedules.iter().map(|(days, start, end)| {
            [vec![*days], list(&[[start.to_le_bytes(), end.to_le_bytes()].concat()])].concat()
        }).collect::<Vec<_>>()));
        b.extend(list(&self.port_groups.iter().map(ports).collect::<Vec<_>>()));
        b.extend(list(&self.host_groups.iter().map(|entries| [list(entries), vec![0, 1]].concat()).collect::<Vec<_>>()));
        b.extend(list(&self.app_groups.iter().map(|(schedule, members)| [schedule.to_le_bytes().to_vec(), list(members)].concat()).collect::<Vec<_>>()));
        b.extend(list(&self.lists.iter().map(|l| [&id(l.id)[..], &[l.status, u8::from(l.is_for_browsers)], &l.schedule.to_le_bytes(), &l.group_schedule.to_le_bytes()].concat()).collect::<Vec<_>>()));
        b.extend(list(&self.speed_limits.iter().map(|(app, other)| [app.clone(), vec![1, u8::from(*other)]].concat()).collect::<Vec<_>>()));
        b.extend(self.expressions.to_le_bytes());
        b.extend(list(&self.rules.iter().map(SampleRule::bytes).collect::<Vec<_>>()));
        b
    }

    pub fn read(&self) -> Rules {
        let mut rules = Rules::read(&self.bytes()).unwrap();
        for view in [View::InForce, View::Reported] {
            let slots = rules.lists().slots(view);
            for number in 0..=slots.iter().map(|slot| slot.index).max().unwrap_or(0) {
                let mut index = Index::default();
                for slot in slots.iter().filter(|slot| slot.index == number) {
                    let mut names = Names::default();
                    for host in &self.lists[slot.list as usize].hosts {
                        let (kind, name) = host.strip_prefix("*.").map_or((0, *host), |_| (1, *host));
                        names.add(name.as_bytes(), kind);
                    }
                    index.add_list(Arc::new(names));
                }
                index.finish();
                rules.lists_mut().set_index(view, number as usize, Arc::new(index));
            }
        }
        rules
    }
}

#[derive(Clone, Default)]
pub struct SampleProgram {
    pub bundle: Option<&'static str>,
    pub path: &'static str,
    pub container: Option<&'static str>,
    pub team: Option<&'static str>,
    pub code: Option<&'static str>,
    pub signing: u8,
    pub is_development: bool,
    pub is_simulator: bool,
    pub pattern: Option<&'static str>,
    pub claim: Option<(&'static str, &'static str)>,
}

pub fn at(path: &'static str) -> SampleProgram {
    SampleProgram { path, signing: 3, ..SampleProgram::default() }
}

pub fn spoiled(identifier: &'static str, team: &'static str) -> SampleProgram {
    SampleProgram { claim: Some((identifier, team)), ..at("/spoiled") }
}

pub fn by(bundle: &'static str, team: &'static str) -> SampleProgram {
    SampleProgram { bundle: Some(bundle), team: Some(team), path: "/signed", ..SampleProgram::default() }
}

impl SampleProgram {
    fn bytes(&self) -> Vec<u8> {
        let or_none = |value: Option<&str>| value.map_or(vec![0], |value| some(&text(value)));
        let claim = self.claim.map_or(vec![0], |(id, team)| some(&[some(&text(id)), some(&text(team)), 1u32.to_le_bytes().to_vec()].concat()));
        [or_none(self.bundle), text(self.path), vec![0], or_none(self.container), or_none(self.team), or_none(self.code),
         vec![self.signing, u8::from(self.is_development), u8::from(self.is_simulator), 0], or_none(self.pattern), claim].concat()
    }
}

#[derive(Clone)]
pub struct SampleConnection {
    pub program: SampleProgram,
    pub kinds: [bool; 4],
    pub user: Option<u32>,
    pub script: Option<(&'static str, Option<&'static str>, Option<&'static str>)>,
    pub starter: Option<SampleProgram>,
    pub ancestors: Vec<SampleProgram>,
    pub host: Option<&'static str>,
    pub address: Vec<u8>,
    pub port: u16,
    pub transport: u8,
    pub is_incoming: bool,
    pub interface_kind: u8,
    pub interface: &'static str,
    pub on_local_subnet: bool,
    pub exit: Option<&'static str>,
    pub now: f64,
    pub is_open: bool,
    pub is_relayed: bool,
    pub is_past_pause: bool,
    pub aliases: Vec<&'static str>,
    pub clock: Option<(u8, u16)>,
}

pub fn to(host: &'static str) -> SampleConnection {
    SampleConnection {
        program: at("/a"), kinds: [false; 4], user: None, script: None, starter: None, ancestors: vec![], host: Some(host), address: vec![1, 2, 3, 4], port: 443,
        transport: 1, is_incoming: false, interface_kind: 0, interface: "en0", on_local_subnet: false, exit: None, now: NOW, is_open: false, is_relayed: false, is_past_pause: false, aliases: vec![],
        clock: Some((2, 600)),
    }
}

impl SampleConnection {
    pub fn app(&self) -> Vec<u8> {
        let mut b = self.program.bytes();
        b.extend(self.kinds.map(u8::from));
        b.extend(self.user.map_or(vec![0], |user| some(&user.to_le_bytes())));
        b.extend(self.script.map_or(vec![0], |(path, contents, stamp)| {
            let or_none = |value: Option<&str>| value.map_or(vec![0], |value| some(&text(value)));
            [vec![1], text(path), or_none(contents), or_none(stamp)].concat()
        }));
        b.extend(self.starter.as_ref().map_or(vec![0], |starter| some(&starter.bytes())));
        b.extend(list(&self.ancestors.iter().map(SampleProgram::bytes).collect::<Vec<_>>()));
        b
    }

    pub fn bytes(&self) -> Vec<u8> {
        let mut b = self.host.map_or(vec![0], |host| some(&text(host)));
        b.extend(text(self.host.unwrap_or("")));
        b.extend([&u32::try_from(self.address.len()).unwrap().to_le_bytes()[..], &self.address].concat());
        b.extend([self.port.to_le_bytes(), self.port.to_le_bytes()].concat());
        b.extend([self.transport, u8::from(self.transport == 2), u8::from(self.is_incoming), self.interface_kind]);
        b.extend(text(self.interface));
        b.extend([u8::from(self.on_local_subnet), 0, 0]);
        b.extend(self.exit.map_or(vec![0], |exit| some(&text(exit))));
        b.extend(self.now.to_le_bytes());
        b.extend([self.is_open, self.is_relayed, self.is_past_pause].map(u8::from));
        b.extend(list(&self.aliases.iter().map(|alias| [text(alias), text(alias)].concat()).collect::<Vec<_>>()));
        b.extend(self.clock.map_or(vec![0], |(day, minute)| [&[1, day], &minute.to_le_bytes()[..]].concat()));
        b
    }

    pub fn ask<T>(&self, ask: &dyn Ask, body: impl FnOnce(&Question) -> T) -> T {
        body(&Question { app: &self.app(), connection: &self.bytes(), ask })
    }
}

#[derive(Default)]
pub struct Counting {
    pub answer: u8,
    pub country: Option<&'static str>,
    pub asked: Cell<usize>,
}

impl Ask for Counting {
    fn expression(&self, _: u32, _: u32) -> u8 {
        self.asked.set(self.asked.get().saturating_add(1));
        self.answer
    }

    fn country(&self) -> Option<Text> {
        self.country.map(|code| code.as_bytes().into())
    }
}

pub fn places(found: Option<Vec<Found>>) -> Vec<u32> {
    found.unwrap().iter().map(|found| found.place).collect()
}
