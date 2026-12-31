
use super::settings::State;
use crate::wire::{Reader, Writer};

#[derive(Clone, Copy)]
#[repr(u8)]
enum Setting {
    RemoteLogin,
    ScreenSharing,
    RemoteManagement,
    FileSharing,
    RemoteAppleEvents,
    InternetSharing,
    PrinterSharing,
    AirPlayReceiver,
    MediaSharing,
    HttpServer,
    NfsExports,
    AirDrop,
    AirDropEveryone,
    MediaPublic,
    Firewall,
    StealthMode,
    BlockAll,
    SignedDownloads,
    SmbGuest,
    SshPassword,
    SshRoot,
    SshRootKeysOnly,
    VncLegacy,
    WeakKeyExchange,
}

const SETTINGS: usize = 24;

type Weight = u8;
const INFO: Weight = 0;
const LOW: Weight = 1;
const MEDIUM: Weight = 2;
const HIGH: Weight = 3;

fn raised(weight: Weight) -> Weight {
    weight.saturating_add(1).min(HIGH)
}

struct Service {
    setting: Setting,
    ports: &'static [u16],
    owners: &'static [&'static str],
    weight: Weight,
    roams: bool,
    programs: &'static [&'static str],
}

const fn service(setting: Setting, ports: &'static [u16], weight: Weight, roams: bool, programs: &'static [&'static str]) -> Service {
    Service { setting, ports, owners: &[], weight, roams, programs }
}

const SERVICES: [Service; 12] = [
    service(Setting::RemoteLogin, &[22], HIGH, false, &["/usr/libexec/sshd-keygen-wrapper", "/usr/sbin/sshd"]),
    service(Setting::ScreenSharing, &[5900], HIGH, true, &["/System/Library/CoreServices/RemoteManagement/screensharingd.bundle/Contents/MacOS/screensharingd"]),
    service(Setting::RemoteManagement, &[3283], HIGH, true, &["/System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/MacOS/ARDAgent"]),
    service(Setting::FileSharing, &[445], HIGH, false, &["/usr/sbin/smbd"]),
    service(Setting::RemoteAppleEvents, &[3031], HIGH, false, &["/System/Library/Frameworks/CoreServices.framework/Frameworks/AE.framework/Versions/A/Support/AEServer"]),
    service(Setting::InternetSharing, &[], HIGH, false, &[]),
    service(Setting::PrinterSharing, &[631], MEDIUM, false, &[]),
    Service { owners: &["airplay", "controlcenter"], ..service(Setting::AirPlayReceiver, &[5000, 7000], MEDIUM, true, &[]) },
    service(Setting::MediaSharing, &[3689], LOW, true, &[]),
    Service { owners: &["httpd"], ..service(Setting::HttpServer, &[80, 443], HIGH, false, &[]) },
    service(Setting::NfsExports, &[2049], HIGH, false, &[]),
    service(Setting::AirDrop, &[], LOW, true, &[]),
];

const CONFIRMED_PORTS: &[u16] = &[];

struct Socket<'a> {
    owner: &'a str,
    port: u16,
    is_loopback: bool,
}

pub fn open(r: &mut Reader) -> Option<Vec<u8>> {
    let sockets = r.list(|r| Some(Socket { owner: std::str::from_utf8(r.bytes()?).ok()?, port: r.u16()?, is_loopback: r.bool()? }))?;
    let mut w = Writer::default();
    w.list(&SERVICES, |w, service| {
        let is_open = |socket: &Socket| {
            let owner = socket.owner.to_ascii_lowercase();
            !socket.is_loopback && service.ports.contains(&socket.port) && (service.owners.is_empty() || service.owners.iter().any(|part| owner.contains(part)))
        };
        let places: Vec<usize> = sockets.iter().enumerate().filter(|(_, socket)| is_open(socket)).map(|(place, _)| place).collect();
        w.list(&places, |w, place| w.count(*place));
        w.texts(service.programs);
    });
    Some(w.bytes)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum Reach {
    NotListening,
    EveryNetwork,
    LocalNetwork,
    Blocked,
    NotConfirmed,
}

struct Door {
    port: u16,
    from_public: bool,
    from_local: bool,
}

fn reach(doors: &[Door], confirmed: &[u16]) -> Reach {
    let of = |door: &Door| match door {
        Door { from_public: true, .. } => Reach::EveryNetwork,
        Door { from_local: true, .. } => Reach::LocalNetwork,
        Door { port, .. } if confirmed.contains(port) => Reach::Blocked,
        _ => Reach::NotConfirmed,
    };
    let all: Vec<Reach> = doors.iter().map(of).collect();
    [Reach::EveryNetwork, Reach::LocalNetwork, Reach::NotConfirmed].into_iter().find(|reach| all.contains(reach)).unwrap_or(Reach::Blocked)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum RowState {
    InOrder,
    Attention,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum Detail {
    Off,
    On,
    Unknown,
    OnUnknownNetwork,
    OnForEveryone,
    ByReach,
    OpenOnUnknownNetwork,
    OffButDenied,
    OnBlocksAll,
    OnKeysOnly,
}

#[derive(Debug, PartialEq, Eq)]
struct Row {
    number: u8,
    state: RowState,
    weight: Weight,
    detail: Detail,
    reach: Option<Reach>,
    ports: Vec<u16>,
}

struct Mac {
    states: [State; SETTINGS],
    is_enforcing: bool,
    denies_incoming: bool,
    on_unknown_network: bool,
    has_sockets: bool,
}

impl Mac {
    fn state(&self, setting: Setting) -> State {
        self.states.get(setting as usize).copied().unwrap_or(State::Unknown)
    }

    fn is_on(&self, setting: Setting) -> bool {
        self.state(setting) == State::On
    }

    fn service(&self, number: u8, service: &Service, doors: &[Door]) -> Row {
        let is_for_all = matches!(service.setting, Setting::AirDrop) && self.is_on(Setting::AirDropEveryone);
        let is_public = matches!(service.setting, Setting::MediaSharing) && self.is_on(Setting::MediaPublic);
        let weight = if is_for_all || is_public { MEDIUM } else { service.weight };
        let is_strange = service.roams && self.on_unknown_network;
        let row = |state, weight, detail, reach| Row { number, state, weight, detail, reach, ports: Vec::new() };
        if doors.is_empty() {
            return match self.state(service.setting) {
                State::Off => row(RowState::InOrder, service.weight, Detail::Off, None),
                State::Unknown => row(RowState::Unknown, service.weight, Detail::Unknown, None),
                State::On if !service.ports.is_empty() && !self.has_sockets => row(RowState::Unknown, service.weight, Detail::Unknown, None),
                State::On if !service.ports.is_empty() => row(RowState::Attention, INFO, Detail::ByReach, Some(Reach::NotListening)),
                State::On if is_strange => row(RowState::Attention, raised(weight), Detail::OnUnknownNetwork, None),
                State::On => row(RowState::Attention, weight, if is_for_all { Detail::OnForEveryone } else { Detail::On }, None),
            };
        }
        let reach = if self.is_enforcing { reach(doors, CONFIRMED_PORTS) } else { Reach::EveryNetwork };
        let (weight, detail) = match reach {
            Reach::EveryNetwork | Reach::NotListening => (raised(weight), Detail::ByReach),
            Reach::LocalNetwork if is_strange => (raised(weight), Detail::OpenOnUnknownNetwork),
            Reach::LocalNetwork | Reach::NotConfirmed => (weight, Detail::ByReach),
            Reach::Blocked => (weight.saturating_sub(1), Detail::ByReach),
        };
        let mut ports: Vec<u16> = doors.iter().map(|door| door.port).collect();
        ports.sort_unstable();
        ports.dedup();
        Row { ports, ..row(RowState::Attention, weight, detail, Some(reach)) }
    }

    fn setting(&self, number: u8, setting: Setting, problem: State, weight: Weight) -> Row {
        let (state, detail) = match self.state(setting) {
            State::Unknown => (RowState::Unknown, Detail::Unknown),
            found => (if found == problem { RowState::Attention } else { RowState::InOrder }, if found == State::On { Detail::On } else { Detail::Off }),
        };
        Row { number, state, weight, detail, reach: None, ports: Vec::new() }
    }

    fn firewall(&self) -> Row {
        let is_denied = self.is_enforcing && self.denies_incoming;
        let row = self.setting(12, Setting::Firewall, State::Off, if is_denied { LOW } else { MEDIUM });
        let detail = match row.state {
            RowState::Attention if is_denied => Detail::OffButDenied,
            RowState::InOrder if self.is_on(Setting::BlockAll) => Detail::OnBlocksAll,
            _ => row.detail,
        };
        Row { detail, ..row }
    }

    fn rows(&self, doors: &[Vec<Door>]) -> Vec<Row> {
        let mut rows: Vec<Row> = (0..).zip(&SERVICES).zip(doors).map(|((number, service), doors)| self.service(number, service, doors)).collect();
        let is_on = |sought: Setting| {
            self.is_on(sought) || SERVICES.iter().zip(&rows).any(|(service, row)| service.setting as u8 == sought as u8 && row.state == RowState::Attention)
        };
        let (files, login) = (is_on(Setting::FileSharing), is_on(Setting::RemoteLogin));
        let screen = is_on(Setting::ScreenSharing) || is_on(Setting::RemoteManagement);
        rows.push(self.firewall());
        rows.push(self.setting(13, Setting::StealthMode, State::Off, LOW));
        rows.push(self.setting(14, Setting::SignedDownloads, State::On, LOW));
        if files {
            rows.push(self.setting(15, Setting::SmbGuest, State::On, MEDIUM));
        }
        if login {
            rows.push(self.setting(16, Setting::SshPassword, State::On, MEDIUM));
            let needs_key = self.is_on(Setting::SshRootKeysOnly);
            let root = self.setting(17, Setting::SshRoot, State::On, if needs_key { LOW } else { MEDIUM });
            let detail = if needs_key && root.state == RowState::Attention { Detail::OnKeysOnly } else { root.detail };
            rows.push(Row { detail, ..root });
        }
        if screen {
            rows.push(self.setting(18, Setting::VncLegacy, State::On, HIGH));
            rows.push(self.setting(19, Setting::WeakKeyExchange, State::On, HIGH));
        }
        rows
    }
}

pub fn rows(r: &mut Reader) -> Option<Vec<u8>> {
    let states = r.list(|r| Some(State::numbered(r.u8()?)))?.try_into().ok()?;
    let mac = Mac { states, is_enforcing: r.bool()?, denies_incoming: r.bool()?, on_unknown_network: r.bool()?, has_sockets: r.bool()? };
    let doors = r.list(|r| r.list(|r| Some(Door { port: r.u16()?, from_public: r.bool()?, from_local: r.bool()? })))?;
    if doors.len() != SERVICES.len() {
        return None;
    }
    let mut w = Writer::default();
    w.list(&mac.rows(&doors), |w, row| {
        w.raw(&[row.number, row.state as u8, row.weight, row.detail as u8]);
        w.optional(row.reach, |w, reach| w.u8(reach as u8));
        w.list(&row.ports, |w, port| w.raw(&port.to_le_bytes()));
    });
    Some(w.bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mac(on: &[Setting]) -> Mac {
        let mut states = [State::Off; SETTINGS];
        for setting in on {
            states[*setting as usize] = State::On;
        }
        Mac { states, is_enforcing: true, denies_incoming: true, on_unknown_network: false, has_sockets: true }
    }

    fn closed() -> Vec<Vec<Door>> {
        SERVICES.iter().map(|_| Vec::new()).collect()
    }

    fn door(port: u16, from_public: bool, from_local: bool) -> Door {
        Door { port, from_public, from_local }
    }

    #[test]
    fn the_place_of_a_service_is_its_setting() {
        for (place, service) in SERVICES.iter().enumerate() {
            assert_eq!(service.setting as usize, place);
        }
        assert_eq!(Setting::WeakKeyExchange as usize + 1, SETTINGS);
    }

    #[test]
    fn the_widest_reach_counts_and_a_confirmed_port_only_when_all_are() {
        let cases: [(&[Door], Reach); 5] = [
            (&[door(1, false, false), door(2, false, true), door(3, true, true)], Reach::EveryNetwork),
            (&[door(1, false, false), door(2, false, true)], Reach::LocalNetwork),
            (&[door(1, false, false), door(9, false, false)], Reach::NotConfirmed),
            (&[door(1, false, false)], Reach::Blocked),
            (&[door(1, true, false)], Reach::EveryNetwork),
        ];
        for (doors, expected) in cases {
            assert_eq!(reach(doors, &[1]), expected);
        }
    }

    #[test]
    fn the_services_are_these() {
        assert!(CONFIRMED_PORTS.is_empty(), "needs the live test in docs/MANUAL_TESTS.md");
        let expected: [(&[u16], Weight, bool, &[&str], &[&str]); 12] = [
            (&[22], HIGH, false, &[], &["sshd-keygen-wrapper", "sshd"]),
            (&[5900], HIGH, true, &[], &["screensharingd"]),
            (&[3283], HIGH, true, &[], &["ARDAgent"]),
            (&[445], HIGH, false, &[], &["smbd"]),
            (&[3031], HIGH, false, &[], &["AEServer"]),
            (&[], HIGH, false, &[], &[]),
            (&[631], MEDIUM, false, &[], &[]),
            (&[5000, 7000], MEDIUM, true, &["airplay", "controlcenter"], &[]),
            (&[3689], LOW, true, &[], &[]),
            (&[80, 443], HIGH, false, &["httpd"], &[]),
            (&[2049], HIGH, false, &[], &[]),
            (&[], LOW, true, &[], &[]),
        ];
        for (service, (ports, weight, roams, owners, programs)) in SERVICES.iter().zip(expected) {
            let names: Vec<&str> = service.programs.iter().filter_map(|path| path.rsplit('/').next()).collect();
            assert_eq!((service.ports, service.weight, service.roams, service.owners, &names[..]), (ports, weight, roams, owners, programs));
            assert!(service.programs.iter().all(|path| path.starts_with("/usr/") || path.starts_with("/System/")));
        }
    }

    #[test]
    fn every_service_weighs_what_its_reach_does() {
        for (place, service) in SERVICES.iter().enumerate() {
            let up = raised(service.weight);
            for is_strange in [false, true] {
                let row = |state: State, open: &[(bool, bool)]| {
                    let mut mac = Mac { on_unknown_network: is_strange, ..mac(&[]) };
                    mac.states[place] = state;
                    let mut doors = closed();
                    doors[place] = open.iter().map(|(from_public, from_local)| door(9, *from_public, *from_local)).collect();
                    let row = mac.rows(&doors).swap_remove(place);
                    (row.state, row.weight, row.detail, row.reach)
                };
                let roams = service.roams && is_strange;
                assert_eq!(row(State::Off, &[]), (RowState::InOrder, service.weight, Detail::Off, None));
                assert_eq!(row(State::Unknown, &[]), (RowState::Unknown, service.weight, Detail::Unknown, None));
                let on = match (service.ports.is_empty(), roams) {
                    (false, _) => (RowState::Attention, INFO, Detail::ByReach, Some(Reach::NotListening)),
                    (true, true) => (RowState::Attention, up, Detail::OnUnknownNetwork, None),
                    (true, false) => (RowState::Attention, service.weight, Detail::On, None),
                };
                assert_eq!(row(State::On, &[]), on);
                for state in [State::Off, State::Unknown, State::On] {
                    assert_eq!(row(state, &[(true, true)]), (RowState::Attention, up, Detail::ByReach, Some(Reach::EveryNetwork)));
                    assert_eq!(row(state, &[(false, false)]), (RowState::Attention, service.weight, Detail::ByReach, Some(Reach::NotConfirmed)));
                    let local = if roams { (up, Detail::OpenOnUnknownNetwork) } else { (service.weight, Detail::ByReach) };
                    assert_eq!(row(state, &[(false, true)]), (RowState::Attention, local.0, local.1, Some(Reach::LocalNetwork)));
                }
            }
        }
    }

    #[test]
    fn every_setting_weighs_what_it_should() {
        let settings = [
            (13, Setting::StealthMode, State::Off, LOW), (14, Setting::SignedDownloads, State::On, LOW), (15, Setting::SmbGuest, State::On, MEDIUM),
            (16, Setting::SshPassword, State::On, MEDIUM), (17, Setting::SshRoot, State::On, MEDIUM), (18, Setting::VncLegacy, State::On, HIGH),
            (19, Setting::WeakKeyExchange, State::On, HIGH),
        ];
        for (number, setting, problem, weight) in settings {
            for state in [State::On, State::Off, State::Unknown] {
                let mut mac = mac(&[Setting::FileSharing, Setting::RemoteLogin, Setting::ScreenSharing]);
                mac.states[setting as usize] = state;
                let rows = mac.rows(&closed());
                let row = rows.iter().find(|row| row.number == number).unwrap();
                let expected = if state == State::Unknown { RowState::Unknown } else if state == problem { RowState::Attention } else { RowState::InOrder };
                assert_eq!((row.state, row.weight), (expected, weight), "{number}");
            }
        }
        let firewall = |state| {
            let mut mac = Mac { denies_incoming: false, ..mac(&[]) };
            mac.states[Setting::Firewall as usize] = state;
            let row = mac.rows(&closed()).swap_remove(12);
            (row.number, row.state, row.weight, row.detail)
        };
        assert_eq!(firewall(State::Off), (12, RowState::Attention, MEDIUM, Detail::Off));
        assert_eq!(firewall(State::On), (12, RowState::InOrder, MEDIUM, Detail::On));
        assert_eq!(firewall(State::Unknown), (12, RowState::Unknown, MEDIUM, Detail::Unknown));
    }

    #[test]
    fn without_the_sockets_a_service_that_is_on_is_unknown() {
        for (place, service) in SERVICES.iter().enumerate() {
            let rows = Mac { has_sockets: false, ..mac(&[service.setting]) }.rows(&closed());
            let expected = if service.ports.is_empty() { (RowState::Attention, Detail::On) } else { (RowState::Unknown, Detail::Unknown) };
            assert_eq!((rows[place].state, rows[place].detail, rows[place].weight, rows[place].reach), (expected.0, expected.1, service.weight, None));
            assert!(rows.iter().take(12).enumerate().all(|(other, row)| other == place || row.state == RowState::InOrder));
            let around = rows.iter().skip(15).map(|row| row.number).collect::<Vec<_>>();
            assert_eq!(around, match place { 0 => vec![16, 17], 1 | 2 => vec![18, 19], 3 => vec![15], _ => vec![] });
        }
    }

    #[test]
    fn a_strange_network_raises_only_what_roams() {
        let mut mac = mac(&[]);
        mac.on_unknown_network = true;
        let mut doors = closed();
        doors[0].push(door(22, false, true));
        doors[1].push(door(5900, false, true));
        doors[7] = vec![door(7000, false, true), door(5000, false, true), door(7000, false, true)];
        let rows = mac.rows(&doors);
        assert_eq!((rows[0].weight, rows[0].detail), (HIGH, Detail::ByReach));
        assert_eq!((rows[1].weight, rows[1].detail), (HIGH, Detail::OpenOnUnknownNetwork));
        assert_eq!((rows[7].weight, rows[7].detail, &rows[7].ports[..]), (HIGH, Detail::OpenOnUnknownNetwork, &[5000, 7000][..]));
    }

    #[test]
    fn a_socket_belongs_to_the_service_of_its_port_and_owner() {
        let mut w = Writer::default();
        let sockets = [("httpd", 443u16, false), ("node", 80, false), ("launchd", 22, false), ("launchd", 22, true), ("node", 5000, false), ("The AirPlay", 7000, false), ("ControlCenter", 5000, false)];
        w.list(&sockets, |w, (owner, port, is_loopback)| {
            w.text(owner);
            w.raw(&port.to_le_bytes());
            w.flag(*is_loopback);
        });
        let answer = open(&mut Reader::new(&w.bytes)).unwrap();
        let mut r = Reader::new(&answer);
        let found = r.list(|r| r.list(Reader::u32).zip(r.list(Reader::text))).unwrap();
        let places: Vec<Vec<u32>> = found.iter().map(|(places, _)| places.clone()).collect();
        let mut expected = vec![Vec::new(); SERVICES.len()];
        (expected[0], expected[7], expected[9]) = (vec![2], vec![5, 6], vec![0]);
        assert_eq!(places, expected);
        assert_eq!((found[0].1.len(), found[7].1.len()), (2, 0));
    }

    #[test]
    fn what_is_open_to_everyone_weighs_more() {
        let row = |on: &[Setting], place: usize| {
            let row = &mac(on).rows(&closed())[place];
            (row.weight, row.detail)
        };
        assert_eq!(row(&[Setting::AirDrop], 11), (LOW, Detail::On));
        assert_eq!(row(&[Setting::AirDrop, Setting::AirDropEveryone], 11), (MEDIUM, Detail::OnForEveryone));
        let media = |on: &[Setting]| {
            let mut doors = closed();
            doors[8].push(door(3689, false, true));
            mac(on).rows(&doors)[8].weight
        };
        assert_eq!((media(&[]), media(&[Setting::MediaPublic])), (LOW, MEDIUM));
    }

    #[test]
    fn protection_that_is_off_closes_nothing() {
        let mut off = mac(&[]);
        off.is_enforcing = false;
        let mut doors = closed();
        doors[0].push(door(22, false, false));
        let rows = off.rows(&doors);
        assert_eq!((rows[0].reach, rows[0].weight), (Some(Reach::EveryNetwork), HIGH));
        assert_eq!((rows[12].weight, rows[12].detail), (MEDIUM, Detail::Off));
        let rows = mac(&[]).rows(&doors);
        assert_eq!((rows[0].reach, rows[12].weight, rows[12].detail), (Some(Reach::NotConfirmed), LOW, Detail::OffButDenied));
        assert_eq!(mac(&[Setting::Firewall, Setting::BlockAll]).rows(&closed())[12].detail, Detail::OnBlocksAll);
    }

    #[test]
    fn root_with_a_key_weighs_less() {
        let root = |on: &[Setting]| {
            let row = &mac(on).rows(&closed())[16];
            (row.number, row.weight, row.detail)
        };
        assert_eq!(root(&[Setting::RemoteLogin, Setting::SshRoot]), (17, MEDIUM, Detail::On));
        assert_eq!(root(&[Setting::RemoteLogin, Setting::SshRoot, Setting::SshRootKeysOnly]), (17, LOW, Detail::OnKeysOnly));
    }

    #[test]
    fn a_known_network_raises_nothing_without_ports() {
        let of = |on_unknown_network| {
            let row = &Mac { on_unknown_network, ..mac(&[Setting::AirDrop]) }.rows(&closed())[11];
            (row.weight, row.detail)
        };
        assert_eq!((of(false), of(true)), ((LOW, Detail::On), (MEDIUM, Detail::OnUnknownNetwork)));
    }

    #[test]
    fn dependent_rows_follow_their_service() {
        let numbers = |on: &[Setting]| mac(on).rows(&closed()).iter().skip(12).map(|row| row.number).collect::<Vec<_>>();
        assert_eq!(numbers(&[]), [12, 13, 14]);
        assert_eq!(numbers(&[Setting::FileSharing]), [12, 13, 14, 15]);
        assert_eq!(numbers(&[Setting::RemoteLogin]), [12, 13, 14, 16, 17]);
        assert_eq!(numbers(&[Setting::RemoteManagement]), [12, 13, 14, 18, 19]);
    }

    #[test]
    fn broken_blocks_give_nothing() {
        assert_eq!(rows(&mut Reader::new(&[1, 0, 0, 0, 0, 1, 1, 1, 0, 0, 0, 0])), None);
        assert_eq!(open(&mut Reader::new(&[1, 0, 0, 0, 1, 0, 0, 0, 0xff, 0, 0, 0])), None);
    }
}
