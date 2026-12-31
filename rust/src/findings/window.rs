
use crate::alerts::known::Providers;
use crate::blocked::Address;
use crate::dns::normalize;
use crate::foreign::trimmed;
use crate::pcap::block::Block;
use crate::registered::PublicSuffixes;
use crate::wire::Reader;
use crate::words::Domains;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

const HTTPS: u16 = 443;
const DNS_PORTS: [(u16, u8); 2] = [(53, 1), (853, 2)];
const RECENT: f64 = 600.0;
const AI_EXPORT: u64 = 50_000_000;
const NAMED_HOSTS: usize = 3;
const MOST_CONTACTS: usize = 4_096;

const RESOLVERS: [&str; 12] = [
    "8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844", "1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001",
    "9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9",
];

const PACKAGE_MANAGERS: [&str; 21] = [
    "npm", "npx", "pnpm", "pnpx", "yarn", "bun", "bunx", "pip", "pip3", "pipx", "uv", "uvx", "poetry", "pdm", "cargo", "go", "brew", "curl", "wget",
    "node", "ruby",
];
const SHELLS: [&str; 9] = ["sh", "bash", "zsh", "dash", "ksh", "tcsh", "csh", "fish", "nu"];
const TERMINAL_FOLDERS: [&str; 3] = ["Terminal.app", "iTerm.app", "Warp.app"];
const HOOD: &str = "hood";


struct Origin<'a> {
    path: &'a str,
    has_bundle: bool,
    is_terminal: bool,
}

struct Program<'a> {
    name: &'a str,
    folded: &'a str,
    path: &'a str,
    helper: Option<&'a str>,
    flags: u8,
    started_by: Option<&'a str>,
    ancestors: Option<Vec<Origin<'a>>>,
    responsible: Option<Origin<'a>>,
}

const BROWSER: u8 = 1;
const OWN: u8 = 2;
const MCP: u8 = 4;

struct Row<'a> {
    index: u32,
    program: usize,
    port: u16,
    shown: &'a str,
    host: Option<&'a str>,
    has_address: bool,
    address: Option<Address>,
    uploaded: u64,
    first: f64,
    last: f64,
}

struct Lists<'a> {
    now: f64,
    doh_hosts: HashSet<&'a str>,
    doh_domains: HashSet<&'a str>,
    is_protecting: bool,
    sinkhole: Option<Address>,
    servers: HashSet<Address>,
    registries: Option<HashSet<&'a str>>,
    tools: HashMap<&'a str, u32>,
    services: Vec<&'a str>,
    contacts: HashSet<&'a str>,
}

pub struct Window<'a> {
    lists: Lists<'a>,
    programs: Vec<Program<'a>>,
    rows: Vec<Row<'a>>,
}

fn text<'a>(r: &mut Reader<'a>) -> Option<&'a str> {
    std::str::from_utf8(r.bytes()?).ok()
}

fn texts<'a>(r: &mut Reader<'a>) -> Option<HashSet<&'a str>> {
    r.list(text).map(|list| list.into_iter().collect())
}

impl<'a> Origin<'a> {
    fn read(r: &mut Reader<'a>) -> Option<Self> {
        Some(Self { path: text(r)?, has_bundle: r.bool()?, is_terminal: r.bool()? })
    }
}

impl<'a> Program<'a> {
    fn read(r: &mut Reader<'a>) -> Option<Self> {
        Some(Self {
            name: text(r)?, folded: text(r)?, path: text(r)?, helper: r.optional(text)?, flags: r.u8()?, started_by: r.optional(text)?,
            ancestors: r.optional(|r| r.list(Origin::read))?, responsible: r.optional(Origin::read)?,
        })
    }

    fn is(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }
}

impl<'a> Row<'a> {
    fn read(r: &mut Reader<'a>) -> Option<Self> {
        let (index, program, port, shown) = (r.u32()?, usize::try_from(r.u32()?).ok()?, r.u16()?, text(r)?);
        let host = match r.u8()? {
            0 => None,
            1 => Some(shown),
            2 => Some(text(r)?),
            _ => return None,
        };
        Some(Self {
            index, program, port, shown, host, has_address: r.bool()?, address: Address::from_bytes(r.bytes()?), uploaded: r.u64()?, first: r.f64()?,
            last: r.f64()?,
        })
    }
}

impl<'a> Lists<'a> {
    fn read(r: &mut Reader<'a>) -> Option<Self> {
        Some(Self {
            now: r.f64()?, doh_hosts: texts(r)?, doh_domains: texts(r)?, is_protecting: r.bool()?, sinkhole: Address::from_bytes(r.bytes()?),
            servers: r.list(Reader::bytes)?.into_iter().filter_map(Address::from_bytes).collect(), registries: r.optional(texts)?,
            tools: r.list(|r| Some((text(r)?, r.u32()?)))?.into_iter().collect(), services: r.list(text)?, contacts: texts(r)?,
        })
    }
}

impl<'a> Window<'a> {
    pub fn read(block: &'a [u8]) -> Option<Self> {
        let mut r = Reader::new(block);
        let window = Self { lists: Lists::read(&mut r)?, programs: r.list(Program::read)?, rows: r.list(Row::read)? };
        (r.is_empty() && window.rows.iter().all(|row| row.program < window.programs.len())).then_some(window)
    }

    fn with_programs(&self) -> impl Iterator<Item = (&Row<'a>, &Program<'a>)> {
        self.rows.iter().filter_map(|row| Some((row, self.programs.get(row.program)?)))
    }
}


struct Group<'a> {
    row: u32,
    last: f64,
    programs: BTreeMap<&'a str, usize>,
    hosts: BTreeMap<&'a str, u32>,
    note: u32,
}

struct Groups<'a, K> {
    places: HashMap<K, usize>,
    all: Vec<Group<'a>>,
}

impl<'a, K: std::hash::Hash + Eq> Groups<'a, K> {
    fn new() -> Self {
        Self { places: HashMap::new(), all: Vec::new() }
    }

    fn add(&mut self, key: K, row: &Row<'a>, program: &Program<'a>) -> Option<&mut Group<'a>> {
        let place = *self.places.entry(key).or_insert(self.all.len());
        if place == self.all.len() {
            self.all.push(Group { row: row.index, last: row.last, programs: BTreeMap::new(), hosts: BTreeMap::new(), note: 0 });
        }
        let group = self.all.get_mut(place)?;
        group.last = group.last.max(row.last);
        group.programs.entry(program.name).or_insert(row.program);
        Some(group)
    }

    fn write(&self, out: &mut Block) {
        out.list(&self.all, |out, group| {
            out.u32(group.row);
            out.f64(group.last);
            out.u32(group.note);
            out.list(&group.programs.values().collect::<Vec<_>>(), |out, program| out.count(**program));
            out.list(&group.hosts.values().collect::<Vec<_>>(), |out, row| out.u32(**row));
        });
    }
}

pub struct Known<'a> {
    pub providers: &'a Providers,
    pub suffixes: &'a PublicSuffixes,
    pub doh: Option<&'a Domains>,
}

pub fn evaluate(block: &[u8], known: &Known) -> Option<Block> {
    let window = Window::read(block)?;
    let mut out = Block::default();
    window.tools().write(&mut out);
    window.ai_services(known, &mut out);
    window.encrypted_dns(known).write(&mut out);
    window.package_managers().write(&mut out);
    window.dns_servers().write(&mut out);
    window.sinkholed().write(&mut out);
    Some(out)
}

impl<'a> Window<'a> {
    fn tools(&self) -> Groups<'a, &'a str> {
        let entries: Vec<Option<u32>> = self.programs.iter().map(|program| self.tool(program)).collect();
        let mut groups = Groups::new();
        for (row, program) in self.with_programs().filter(|(row, _)| row.has_address) {
            let Some(Some(entry)) = entries.get(row.program) else { continue };
            let Some(group) = groups.add(program.name, row, program) else { continue };
            group.note = *entry;
            group.hosts.entry(row.shown).or_insert(row.index);
            if group.hosts.len() > NAMED_HOSTS {
                group.hosts.pop_last();
            }
        }
        groups
    }

    fn tool(&self, program: &Program) -> Option<u32> {
        [program.path, program.name, program.helper.unwrap_or_default()].iter().find_map(|name| {
            let name = trimmed(name);
            let file = normalize(name.rsplit('/').next().unwrap_or(name));
            self.lists.tools.get(file.strip_suffix(".app").unwrap_or(&file)).copied()
        })
    }

    fn ai_services(&self, known: &Known, out: &mut Block) {
        struct Contact<'a> {
            program: usize,
            name: &'a str,
            service: u32,
            first: f64,
            is_mcp: bool,
        }
        let mut found: HashMap<&str, Option<u32>> = HashMap::new();
        let mut contacts: BTreeMap<(&str, u32), Contact> = BTreeMap::new();
        let (mut uploaded, mut services) = (0u64, BTreeSet::new());
        for (row, program) in self.with_programs().filter(|(row, _)| row.has_address) {
            let Some(host) = row.host.filter(|host| !host.is_empty()) else { continue };
            let Some(service) = *found.entry(host).or_insert_with(|| known.providers.find(host.as_bytes(), known.suffixes)) else { continue };
            let contact = contacts.entry((program.folded, service))
                .or_insert(Contact { program: row.program, name: program.name, service, first: row.first, is_mcp: false });
            contact.first = contact.first.min(row.first);
            contact.is_mcp |= program.is(MCP);
            if row.uploaded > 0 {
                uploaded = uploaded.saturating_add(row.uploaded);
                services.insert(service);
            }
        }
        let key = |name: &str, service: u32| format!("{name}|{}", self.lists.services.get(service as usize).copied().unwrap_or_default());
        contacts.retain(|(name, service), _| !self.lists.contacts.contains(key(name, *service).as_str()));
        let room = MOST_CONTACTS.saturating_sub(self.lists.contacts.len());
        out.list(&contacts.keys().take(room).collect::<Vec<_>>(), |out, (name, service)| out.text(key(name, *service)));
        contacts.retain(|(name, _), contact| contact.is_mcp || !known.providers.is_client(name.as_bytes()));
        let mut new: Vec<Contact> = contacts.into_values().collect();
        new.sort_by_key(|contact| (contact.name, contact.service));
        out.list(&new, |out, contact| {
            out.count(contact.program);
            out.u32(contact.service);
            out.f64(contact.first);
        });
        out.optional((uploaded >= AI_EXPORT).then_some(uploaded), |out, bytes| {
            out.u64(bytes);
            out.list(&services.iter().collect::<Vec<_>>(), |out, service| out.u32(**service));
        });
    }

    fn encrypted_dns(&self, known: &Known) -> Groups<'a, (&'a str, bool)> {
        let mut groups = Groups::new();
        for (row, program) in self.with_programs().filter(|(row, _)| row.port == HTTPS) {
            let Some(server) = self.doh_server(row, known) else { continue };
            let is_browser = program.is(BROWSER);
            if program.is(OWN) || is_browser && !self.lists.is_protecting {
                continue;
            }
            if let Some(group) = groups.add((server, is_browser), row, program) {
                group.note = is_browser.into();
            }
        }
        groups
    }

    fn doh_server(&self, row: &Row<'a>, known: &Known) -> Option<&'a str> {
        let host = row.host.filter(|host| !host.is_empty());
        let is_service = |host: &str| {
            self.lists.doh_hosts.contains(host) || is_under(host, &self.lists.doh_domains) || known.doh.is_some_and(|list| list.find(host.as_bytes()).is_some())
        };
        if host.is_some_and(is_service) {
            return host;
        }
        let resolver = RESOLVERS.iter().find(|known| Address::parse(known.as_bytes()) == row.address)?;
        host.or(Some(resolver))
    }

    fn dns_servers(&self) -> Groups<'a, Address> {
        let mut groups = Groups::new();
        for (row, program) in self.with_programs().filter(|(row, program)| row.last >= self.lists.now - RECENT && !program.is(OWN)) {
            let Some((_, bit)) = DNS_PORTS.iter().find(|(port, _)| *port == row.port) else { continue };
            let Some(address) = row.address.filter(|address| !address.is_loopback() && !self.lists.servers.contains(address)) else { continue };
            if let Some(group) = groups.add(address, row, program) {
                group.note |= u32::from(*bit);
            }
        }
        groups
    }

    fn sinkholed(&self) -> Groups<'a, &'a str> {
        let mut groups = Groups::new();
        for (row, program) in self.with_programs().filter(|(row, _)| row.address.is_some() && row.address == self.lists.sinkhole) {
            if let Some(host) = row.host.filter(|_| !row.shown.is_empty()) {
                groups.add(host, row, program);
            }
        }
        groups
    }

    fn package_managers(&self) -> Groups<'a, &'a str> {
        let mut groups = Groups::new();
        let Some(registries) = &self.lists.registries else { return groups };
        let mut judged: HashMap<usize, bool> = HashMap::new();
        for (row, program) in self.with_programs() {
            let Some(host) = row.host.filter(|host| registries.contains(host)) else { continue };
            if !*judged.entry(row.program).or_insert_with(|| program.is_package_manager() && !program.is_through_hood() && !program.is_of_an_application()) {
                continue;
            }
            if let Some(group) = groups.add(program.path, row, program) {
                group.hosts.entry(host).or_insert(row.index);
            }
        }
        groups
    }
}

fn is_under(host: &str, domains: &HashSet<&str>) -> bool {
    let parents = host.match_indices('.').filter_map(|(at, dot)| host.get(at.saturating_add(dot.len())..));
    std::iter::once(host).chain(parents).any(|name| domains.contains(name))
}


fn file_name(path: &str) -> &str {
    path.trim_end_matches('/').rsplit('/').next().unwrap_or_default()
}

fn application(path: &str) -> Option<&str> {
    let folder = folder(path)?;
    let is_terminal = path.split('/').any(|part| TERMINAL_FOLDERS.contains(&part));
    (!path.contains("/Contents/Developer/") && !folder.contains(".framework/") && !is_terminal).then_some(folder)
}

fn folder(path: &str) -> Option<&str> {
    path.split_once(".app/").map(|(folder, _)| folder)
}

impl Program<'_> {
    fn is_package_manager(&self) -> bool {
        let name = file_name(self.path).to_lowercase();
        PACKAGE_MANAGERS.contains(&name.as_str()) || name.starts_with("python")
    }

    fn is_through_hood(&self) -> bool {
        let others = self.ancestors.iter().flatten().chain(&self.responsible).map(|origin| origin.path);
        std::iter::once(self.path).chain(self.started_by).chain(others).any(|path| file_name(path) == HOOD)
    }

    fn is_of_an_application(&self) -> bool {
        application(self.path).is_some()
            || self.started_by.and_then(application).is_some() && !self.is_typed_in_an_editor()
            || self.responsible.as_ref().is_some_and(|origin| !origin.is_terminal && (origin.has_bundle || application(origin.path).is_some()))
    }

    fn is_typed_in_an_editor(&self) -> bool {
        let Some(chain) = &self.ancestors else { return false };
        let Some(first) = chain.iter().find_map(|origin| application(origin.path)) else { return false };
        let editor = chain.iter().find(|origin| origin.is_terminal).and_then(|origin| folder(origin.path));
        editor == Some(first) && chain.iter().take_while(|origin| application(origin.path).is_none()).any(|origin| SHELLS.contains(&file_name(origin.path)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::Writer;

    const NOW: f64 = 1_000_000.0;

    #[derive(Clone, Default)]
    struct App {
        name: &'static str,
        path: &'static str,
        helper: Option<&'static str>,
        flags: u8,
        started_by: Option<&'static str>,
        ancestors: Option<Vec<(&'static str, bool, bool)>>,
        responsible: Option<(&'static str, bool, bool)>,
    }

    #[derive(Clone, Copy)]
    struct Flow {
        app: usize,
        port: u16,
        host: Option<&'static str>,
        ip: &'static str,
        uploaded: u64,
        ago: f64,
    }

    struct Day {
        is_protecting: bool,
        has_hood: bool,
        sinkhole: &'static str,
        contacts: Vec<String>,
        apps: Vec<App>,
        flows: Vec<Flow>,
    }

    fn app(name: &'static str, path: &'static str) -> App {
        App { name, path, ..App::default() }
    }

    fn flow(app: usize, port: u16, host: Option<&'static str>, ip: &'static str) -> Flow {
        Flow { app, port, host, ip, uploaded: 0, ago: 10.0 }
    }

    fn day(apps: &[App], flows: &[Flow]) -> Day {
        Day { is_protecting: true, has_hood: true, sinkhole: "192.0.2.80", contacts: Vec::new(), apps: apps.to_vec(), flows: flows.to_vec() }
    }

    fn octets(text: &str) -> Vec<u8> {
        match text.parse() {
            Ok(std::net::IpAddr::V4(ip)) => ip.octets().to_vec(),
            Ok(std::net::IpAddr::V6(ip)) => ip.octets().to_vec(),
            Err(_) => Vec::new(),
        }
    }

    impl Day {
        fn block(&self) -> Vec<u8> {
            let mut w = Writer::default();
            w.real(NOW);
            w.texts(&["dns.google"]);
            w.texts(&["cloudflare-dns.com"]);
            w.flag(self.is_protecting);
            w.bytes(&octets(self.sinkhole));
            w.list(&["192.168.1.1"], |w, ip| w.bytes(&octets(ip)));
            w.optional(self.has_hood.then_some(["pypi.org", "npmjs.org"]), |w, names| w.texts(&names));
            w.list(&[("ngrok", 3), ("chisel", 7), ("cmd.exe", 1)], |w, (name, entry)| {
                w.text(name);
                w.count(*entry);
            });
            w.texts(&["openai", "claude"]);
            w.texts(&self.contacts);
            let origin = |w: &mut Writer, (path, has_bundle, is_terminal): &(&str, bool, bool)| {
                w.text(path);
                w.flag(*has_bundle);
                w.flag(*is_terminal);
            };
            w.list(&self.apps, |w, app| {
                w.text(app.name);
                w.text(&app.name.to_lowercase());
                w.text(app.path);
                w.optional_text(app.helper);
                w.u8(app.flags);
                w.optional_text(app.started_by);
                w.optional(app.ancestors.as_ref(), |w, chain| w.list(chain, origin));
                w.optional(app.responsible.as_ref(), origin);
            });
            let mut index = 100;
            w.list(&self.flows, |w, flow| {
                index += 1;
                w.count(index);
                w.count(flow.app);
                w.raw(&flow.port.to_le_bytes());
                w.text(flow.host.unwrap_or(flow.ip));
                w.u8(flow.host.map_or(0, |host| if normalize(host) == host { 1 } else { 2 }));
                if let Some(host) = flow.host.filter(|host| normalize(host) != *host) {
                    w.text(&normalize(host));
                }
                w.flag(!flow.ip.is_empty());
                w.bytes(&octets(flow.ip));
                w.raw(&flow.uploaded.to_le_bytes());
                w.real(NOW - flow.ago - 5.0);
                w.real(NOW - flow.ago);
            });
            w.bytes
        }

        fn found(&self) -> Found {
            found(&self.block()).expect("a whole block")
        }
    }

    type Told = (u32, f64, u32, Vec<u32>, Vec<u32>);

    #[derive(Debug, Default, PartialEq)]
    struct Found {
        tools: Vec<Told>,
        keys: Vec<String>,
        contacts: Vec<(u32, u32, f64)>,
        export: Option<(u64, Vec<u32>)>,
        encrypted: Vec<Told>,
        packages: Vec<Told>,
        servers: Vec<Told>,
        sinkholed: Vec<Told>,
    }

    fn found(block: &[u8]) -> Option<Found> {
        let mut names = Writer::default();
        names.list(&["openai.com", "claude.ai"], |w, domain| {
            w.list(&[domain], |w, domain| {
                w.text(domain);
                w.text(domain);
            });
        });
        names.texts(&["cursor"]);
        let mut more = Domains::default();
        more.add(b"doh.test", 0);
        let known = Known { providers: &Providers::read(&names.bytes)?, suffixes: &PublicSuffixes::default(), doh: Some(&more) };
        let out = evaluate(block, &known)?;
        let mut r = Reader::new(out.bytes());
        let program = |r: &mut Reader| u32::try_from(r.u64()?).ok();
        let told = |r: &mut Reader| r.list(|r| Some((r.u32()?, NOW - r.f64()?, r.u32()?, r.list(program)?, r.list(Reader::u32)?)));
        let found = Found {
            tools: told(&mut r)?,
            keys: r.list(|r| text(r).map(String::from))?,
            contacts: r.list(|r| Some((program(r)?, r.u32()?, NOW - r.f64()?)))?,
            export: r.optional(|r| Some((r.u64()?, r.list(Reader::u32)?)))?,
            encrypted: told(&mut r)?,
            packages: told(&mut r)?,
            servers: told(&mut r)?,
            sinkholed: told(&mut r)?,
        };
        assert!(r.is_empty());
        Some(found)
    }

    #[test]
    fn abused_tools_by_file_name_name_and_helper() {
        for (name, path, helper, expected) in [
            ("x", "/usr/local/bin/ngrok", None, Some(3)), ("x", "/tmp/Chisel.app", None, Some(7)), ("x", " CHISEL ", None, Some(7)), ("x", "/tmp/chisel\n", None, Some(7)), ("cmd.exe", "/a/b", None, Some(1)),
            ("x", "/a/b", Some("ngrok"), Some(3)), ("ngrok", "/a/chisel", Some("cmd.exe"), Some(7)), ("ngrok", "/a/b", Some("chisel"), Some(3)), ("x", "/ngrok/b", None, None),
            ("x", "/a/ngrok-helper", None, None), ("", "/", None, None),
        ] {
            let tool = App { helper, ..app(name, path) };
            let told = day(&[tool], &[flow(0, 80, None, "203.0.113.5")]).found().tools;
            assert_eq!(told.first().map(|told| told.2), expected, "{name} {path}");
        }
    }

    #[test]
    fn a_tool_is_told_once_with_three_destinations() {
        let hosts = ["d.example", "a.example", "c.example", "a.example", "b.example"];
        let mut flows: Vec<Flow> = hosts.iter().map(|host| flow(0, 80, Some(host), "203.0.113.5")).collect();
        flows.push(Flow { ago: 3.0, ..flow(1, 80, Some("z.example"), "203.0.113.5") });
        flows.push(flow(0, 80, Some("0.example"), ""));
        let told = day(&[app("t", "/ngrok"), app("t", "/chisel")], &flows).found().tools;
        assert_eq!(told, [(101, 3.0, 7, vec![0], vec![102, 105, 103])], "the entry of the last connection, none without an address");
        let older = Flow { ago: 20.0, ..flow(0, 80, Some("d.example"), "203.0.113.5") };
        assert_eq!(day(&[app("t", "/ngrok"), app("t", "/chisel")], &[flow(1, 80, Some("d.example"), "203.0.113.5"), older]).found().tools, [(101, 10.0, 3, vec![1], vec![101])]);
    }

    #[test]
    fn first_contacts_with_ai_services() {
        let apps = [app("Tool", "/t"), app("Cursor", "/c"), App { flags: MCP, ..app("cursor-x", "/m") }, app("TOOL", "/t2")];
        let mut flows = [
            flow(0, 443, Some("claude.ai"), "203.0.113.5"), flow(0, 443, Some("API.openai.com"), "203.0.113.5"), flow(1, 443, Some("openai.com"), "203.0.113.5"),
            flow(2, 443, Some("openai.com"), "203.0.113.5"), flow(3, 443, Some("x.openai.com"), "203.0.113.5"), flow(0, 443, Some("example.org"), "203.0.113.5"),
            flow(0, 443, None, "203.0.113.5"), flow(0, 443, Some("claude.ai"), ""),
        ];
        flows[4].ago = 90.0;
        let mut today = day(&apps, &flows);
        let found = today.found();
        assert_eq!(found.keys, ["cursor|openai", "cursor-x|openai", "tool|openai", "tool|claude"]);
        assert_eq!(found.contacts, [(0, 0, 95.0), (0, 1, 15.0), (2, 0, 15.0)]);
        today.contacts = vec!["tool|openai".into(), "cursor-x|openai".into()];
        let found = today.found();
        assert_eq!((found.keys, found.contacts), (vec!["cursor|openai".into(), "tool|claude".into()], vec![(0, 1, 15.0)]));
        assert_eq!(day(&apps, &[flow(0, 443, Some("claude.ai"), "")]).found(), Found::default(), "never connected");
        let shared = [App { flags: MCP, ..app("CURSOR", "/m") }, app("Cursor", "/c")];
        let ask = |app| flow(app, 443, Some("openai.com"), "203.0.113.5");
        assert_eq!(day(&shared, &[ask(0), ask(1)]).found().contacts, [(0, 0, 15.0)], "a server for them, though a client of that name asked last");
    }

    #[test]
    fn contacts_to_remember_are_bounded_and_still_told() {
        let mut today = day(&[app("a", "/a"), app("b", "/b")], &[flow(0, 443, Some("openai.com"), "203.0.113.5"), flow(1, 443, Some("openai.com"), "203.0.113.5")]);
        today.contacts = (0..4_095).map(|n| format!("p{n}|openai")).collect();
        assert_eq!((today.found().keys, today.found().contacts.len()), (vec!["a|openai".into()], 2));
        today.contacts.push("q|openai".into());
        today.contacts.push("r|openai".into());
        assert_eq!((today.found().keys.len(), today.found().contacts.len()), (0, 2));
    }

    #[test]
    fn a_large_upload_to_ai_services() {
        let sent = |host, uploaded| Flow { uploaded, ..flow(0, 443, Some(host), "203.0.113.5") };
        let export = |flows: &[Flow]| day(&[app("Cursor", "/c")], flows).found().export;
        assert_eq!(export(&[sent("claude.ai", 49_999_999), sent("example.org", 90_000_000), sent("openai.com", 0)]), None);
        assert_eq!(export(&[sent("claude.ai", 49_999_999), sent("openai.com", 1)]), Some((50_000_000, vec![0, 1])));
        assert_eq!(export(&[sent("claude.ai", u64::MAX), sent("claude.ai", 9), sent("openai.com", 0)]), Some((u64::MAX, vec![1])));
    }

    #[test]
    fn encrypted_dns_by_name_and_address() {
        for (host, ip, expected) in [
            (Some("dns.google"), "203.0.113.5", true), (Some("DNS.google."), "", true), (Some("x.dns.google"), "203.0.113.5", false), (Some("cloudflare-dns.com"), "203.0.113.5", true),
            (Some("a.b.cloudflare-dns.com"), "203.0.113.5", true), (Some("xcloudflare-dns.com"), "203.0.113.5", false), (Some("a.doh.test"), "203.0.113.5", true),
            (Some("other.example"), "1.1.1.1", true), (None, "2620:fe::9", true), (Some(""), "8.8.4.4", true), (None, "203.0.113.5", false), (Some("other.example"), "", false),
        ] {
            assert_eq!(day(&[app("a", "/a")], &[flow(0, 443, host, ip)]).found().encrypted.len(), usize::from(expected), "{host:?} {ip}");
            assert_eq!(day(&[app("a", "/a")], &[flow(0, 80, host, ip)]).found().encrypted, [], "another port");
        }
        let two = [flow(0, 443, Some("other.example"), "1.1.1.1"), flow(0, 443, None, "1.1.1.1")];
        assert_eq!(day(&[app("a", "/a")], &two).found().encrypted.len(), 2, "by name, else by address");
    }

    #[test]
    fn browsers_are_told_apart_and_only_under_dns_protection() {
        let apps = [app("b", "/b"), App { flags: BROWSER, ..app("Browser", "/w") }, App { flags: OWN, ..app("own", "/o") }, app("a", "/a")];
        let google = |app| flow(app, 443, Some("dns.google"), "8.8.8.8");
        let mut today = day(&apps, &[google(0), google(1), google(2), Flow { ago: 2.0, ..google(3) }, flow(0, 443, None, "8.8.8.8"), flow(0, 80, Some("dns.google"), "8.8.8.8")]);
        let programs = (101, 2.0, 0, vec![3, 0], vec![]);
        let address = (105, 10.0, 0, vec![0], vec![]);
        assert_eq!(today.found().encrypted, [programs.clone(), (102, 10.0, 1, vec![1], vec![]), address.clone()]);
        today.is_protecting = false;
        assert_eq!(today.found().encrypted, [programs, address]);
    }

    #[test]
    fn dns_servers_a_program_chose_itself() {
        let apps = [app("dig", "/dig"), App { flags: OWN, ..app("mDNSResponder", "/m") }, App { flags: BROWSER, ..app("Browser", "/w") }];
        let ask = |app, port, ip, ago| Flow { ago, ..flow(app, port, None, ip) };
        let flows = [
            ask(0, 53, "9.9.9.9", 600.0), ask(0, 53, "8.8.8.8", 600.1), ask(1, 53, "8.8.8.8", 1.0), ask(0, 53, "192.168.1.1", 1.0), ask(0, 53, "127.0.0.1", 1.0), ask(0, 53, "", 1.0),
            ask(0, 443, "8.8.8.8", 1.0), ask(2, 853, "9.9.9.9", 4.0), ask(0, 853, "2620:fe::fe", 5.0), ask(0, 53, "::1", 5.0),
        ];
        assert_eq!(day(&apps, &flows).found().servers, [(101, 4.0, 3, vec![2, 0], vec![]), (109, 5.0, 2, vec![0], vec![])]);
    }

    #[test]
    fn names_answered_with_the_sinkhole() {
        let hole = |app, host| flow(app, 443, host, "192.0.2.80");
        let flows = [hole(0, Some("c2.example")), hole(1, Some("C2.example.")), hole(0, None), hole(0, Some("")), flow(0, 443, Some("c2.example"), "192.0.2.81"), flow(0, 443, Some("x"), "")];
        assert_eq!(day(&[app("b", "/b"), app("a", "/a")], &flows).found().sinkholed, [(101, 10.0, 0, vec![1, 0], vec![])]);
        let none = Day { sinkhole: "", ..day(&[app("b", "/b")], &[flow(0, 443, Some("c2.example"), "")]) };
        assert_eq!(none.found().sinkholed, []);
    }

    fn is_past_hood(app: App) -> bool {
        !day(&[app], &[flow(0, 443, Some("pypi.org"), "")]).found().packages.is_empty()
    }

    #[test]
    fn package_managers_at_a_registry() {
        let node = || app("node", "/opt/node");
        let flows = [flow(0, 443, Some("pypi.org"), "203.0.113.5"), flow(0, 443, Some("NPMjs.org"), "203.0.113.5"), flow(1, 443, Some("pypi.org"), "203.0.113.5"),
                     flow(0, 443, Some("a.pypi.org"), "203.0.113.5"), flow(0, 443, Some("pypi.org"), "203.0.113.5")];
        let mut today = day(&[node(), node()], &flows);
        assert_eq!(today.found().packages, [(101, 10.0, 0, vec![0], vec![102, 101])]);
        assert_eq!(day(&[node(), app("x", "/opt/node"), app("node", "/b/node")], &[flows[0], Flow { app: 1, ..flows[0] }, Flow { app: 2, ..flows[0] }]).found().packages.iter().map(|told| told.0).collect::<Vec<_>>(), [101, 103], "by path");
        today.has_hood = false;
        assert_eq!(today.found().packages, []);
        for (path, expected) in [("/a/Python", true), ("/a/python3.13", true), ("/a/NPM", true), ("/a/npm/", true), ("/a/npmx", false), ("/npm/a", false), ("ruby", true), ("", false)] {
            assert_eq!(is_past_hood(app("x", path)), expected, "{path}");
        }
    }

    #[test]
    fn what_hood_started_is_left_out() {
        let node = || app("node", "/opt/node");
        assert!(is_past_hood(App { started_by: Some("/bin/hoodie"), ..node() }));
        assert!(!is_past_hood(App { started_by: Some("/x/hood"), ..node() }));
        assert!(!is_past_hood(App { ancestors: Some(vec![("/bin/sh", false, false), ("/x/hood", false, false)]), ..node() }));
        assert!(!is_past_hood(App { responsible: Some(("/x/hood", false, false)), ..node() }));
    }

    #[test]
    fn an_applications_own_package_manager_is_none() {
        for (path, expected) in [
            ("/A/Some.app/Contents/node", false), ("/A/Python.framework/V/Python.app/Contents/Python", true), ("/A/Some.app/F/Python.framework/Python.app/Python", false),
            ("/A/Xcode.app/Contents/Developer/usr/bin/pip3", true), ("/A/iTerm.app/Contents/bun", true), ("/A/MyiTerm.app/Contents/bun", false), ("/A/x.app", false), ("/A/app/node", true),
        ] {
            assert_eq!(is_past_hood(app("x", path)), expected, "{path}");
        }
        let node = || app("node", "/opt/node");
        for (path, has_bundle, is_terminal, expected) in [
            ("/bin/zsh", false, false, true), ("/bin/zsh", true, false, false), ("/A/Some.app/x", false, false, false), ("/A/Some.app/x", true, true, true), ("/A/Warp.app/x", false, false, true),
        ] {
            assert_eq!(is_past_hood(App { responsible: Some((path, has_bundle, is_terminal)), ..node() }), expected, "{path}");
        }
        assert!(!is_past_hood(App { started_by: Some("/A/Some.app/x"), ..node() }) && is_past_hood(App { started_by: Some("/A/Terminal.app/x"), ..node() }));
    }

    #[test]
    fn a_command_typed_in_an_editor_is_the_persons() {
        const CODE: (&str, bool, bool) = ("/A/Code.app/Code", true, true);
        const HELPER: (&str, bool, bool) = ("/A/Code.app/F/Helper.app/Helper", true, false);
        const OTHER: (&str, bool, bool) = ("/A/Other.app/x", true, false);
        const SHELL: (&str, bool, bool) = ("/bin/bash", false, false);
        const MAKE: (&str, bool, bool) = ("/bin/make", false, false);
        for (chain, expected) in [
            (vec![SHELL, CODE], true), (vec![MAKE, SHELL, HELPER, CODE], true), (vec![HELPER, CODE], false), (vec![HELPER, SHELL, CODE], false), (vec![SHELL, OTHER, SHELL, CODE], false),
            (vec![MAKE, CODE], false), (vec![SHELL, HELPER], false), (vec![SHELL], false), (vec![], false),
        ] {
            assert_eq!(is_past_hood(App { started_by: Some("/A/Code.app/Code"), ancestors: Some(chain.clone()), ..app("node", "/opt/node") }), expected, "{chain:?}");
        }
    }

    #[test]
    fn a_damaged_block_gives_nothing() {
        let chain = App { ancestors: Some(vec![("/bin/sh", false, false)]), responsible: Some(("/a", true, false)), helper: Some("h"), ..app("node", "/opt/node") };
        let block = day(&[chain], &[flow(0, 443, Some("DNS.google"), "8.8.8.8"), flow(0, 53, None, "8.8.8.8")]).block();
        assert!(found(&block).is_some());
        for end in 0..block.len() {
            assert_eq!(found(&block[..end]), None, "{end}");
        }
        for place in 0..block.len() {
            for value in [0, 1, 3, 0x80, 0xff] {
                let mut odd = block.clone();
                odd[place] = value;
                let _ = found(&odd);
            }
        }
        let mut long = block;
        long.push(0);
        assert_eq!(found(&long), None);
        assert_eq!(found(&day(&[app("a", "/a")], &[flow(1, 443, None, "8.8.8.8")]).block()), None, "a program that is not there");
    }
}
