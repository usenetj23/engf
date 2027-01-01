
use super::objects::{has_patterns, networks, servers, Server};
use super::write::Write;
use crate::address::Range;
use crate::dns::{is_space, normalize};
use crate::ffi::saved::composed;
use crate::json::Value;
use crate::routing::{Id, Target};
use crate::rules::NO_EXPRESSION;
use crate::wire::{Reader, Writer};
use std::collections::HashMap;

pub const MANAGED_GROUP: Id = [0x6d, 0x61, 0x6e, 0x61, 0x67, 0x65, 0x64, 0x2d, 0x72, 0x75, 0x6c, 0x65, 0x73, 0, 0, 1];

const ALWAYS: u32 = u32::MAX;
const MISSING: u32 = u32::MAX - 1;
const SHORTEST_LOCAL: (u8, u8) = (8, 16);
const LONGEST_EXPRESSION: usize = 16 * 1_024;

const ACTIONS: &[&str] = &["allow", "deny", "ask", "pass"];
const TRANSPORTS: &[&str] = &["any", "tcp", "udp", "icmp"];
const DIRECTIONS: &[&str] = &["outgoing", "incoming", "both"];
const KINDS: &[&str] = &["wifi", "ethernet", "vpn", "loopback", "other"];
const NETWORKS: &[&str] = &["localNetwork", "multicast", "broadcast", "bonjour", "onLink"];
const CLASSES: &[&str] = &["background", "bestEffort", "interactiveVideo", "interactiveVoice", "responsiveData", "signaling"];

#[derive(Default)]
pub struct Managed {
    pub mode: Option<&'static str>,
    pub enforces: bool,
    pub rules: Vec<(Id, Box<[u8]>)>,
}

#[derive(Default)]
pub struct Now {
    pub is_outside_vpn: bool,
    pub is_unknown_network: bool,
    pub kinds: Option<u8>,
    pub is_strict: bool,
    pub managed: Option<Managed>,
}

impl Now {
    pub fn read(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes);
        let now = Self {
            is_outside_vpn: r.bool()?,
            is_unknown_network: r.bool()?,
            kinds: r.optional(Reader::u8)?,
            is_strict: r.bool()?,
            managed: r.optional(|r| {
                let mode = r.optional(|r| ["alert", "silentAllow", "silentDeny"].get(usize::from(r.u8()?)).copied())?;
                Some(Managed { mode, enforces: r.bool()?, rules: r.list(|r| Some((r.id()?, r.text()?)))? })
            })?,
        };
        r.is_empty().then_some(now)
    }
}

pub struct Blocks {
    pub rules: Vec<u8>,
    pub routes: Vec<u8>,
}

const LOCAL_MODEL_MARK: &str = "Blocks what a local AI model sends";

pub fn id(value: &Value) -> Option<Id> {
    let digits = value.text()?.bytes().filter(|byte| *byte != b'-').map(|byte| char::from(byte).to_digit(16)).collect::<Option<Vec<_>>>()?;
    let (pairs, []) = digits.as_chunks::<2>() else { return None };
    let bytes = pairs.iter().map(|[high, low]| u8::try_from(high << 4 | low).ok()).collect::<Option<Vec<_>>>()?;
    bytes.try_into().ok()
}

pub fn id_at(value: &Value, name: &str) -> Option<Id> {
    id(value.get(name)?)
}

pub fn list<'a>(value: &'a Value, name: &str) -> &'a [Value] {
    value.get(name).map(Value::list).unwrap_or_default()
}

pub fn is_on(value: &Value, name: &str) -> bool {
    value.get(name) == Some(&Value::Bool(true))
}

pub fn pairs<'a>(value: &'a Value, name: &str) -> impl Iterator<Item = (Id, &'a Value)> {
    list(value, name).as_chunks::<2>().0.iter().filter_map(|[key, value]| Some((id(key)?, value)))
}

pub fn case(value: &Value) -> Option<(&str, &Value)> {
    let [(name, inner)] = value.members()? else { return None };
    Some((name, inner))
}

pub fn expressions<'a>(rules: impl Iterator<Item = &'a Value>) -> Vec<String> {
    let mut found: Vec<(String, &str)> = rules.filter_map(expression).filter(|text| !is_too_long(text)).map(|text| (composed(text), text)).collect();
    found.sort_by(|a, b| a.0.cmp(&b.0));
    found.dedup_by(|a, b| a.0 == b.0);
    found.into_iter().map(|(_, text)| text.to_owned()).collect()
}

pub fn expression(rule: &Value) -> Option<&str> {
    let server = rule.get("condition")?.get("server")?;
    server.text_at("value").filter(|_| server.text_at("kind") == Some("regex"))
}

pub fn is_too_long(expression: &str) -> bool {
    expression.len() > LONGEST_EXPRESSION
}

pub fn networks_in_all(configuration: &Value) -> usize {
    networks(list(configuration, "hostGroups").iter().flat_map(|group| list(group, "entries")).filter_map(Value::text))
}

struct Places {
    schedules: HashMap<Id, u32>,
    expressions: HashMap<String, u32>,
    host_groups: HashMap<Id, u32>,
    port_groups: HashMap<Id, u32>,
    app_groups: HashMap<Id, u32>,
    tags: HashMap<String, Vec<u32>>,
}

fn numbered<T: std::hash::Hash + Eq>(items: impl Iterator<Item = Option<T>>) -> HashMap<T, u32> {
    let mut numbers = HashMap::new();
    for (number, item) in (0..).zip(items) {
        if let Some(item) = item {
            numbers.entry(item).or_insert(number);
        }
    }
    numbers
}

impl Places {
    fn of(configuration: &Value, expressions: &[String]) -> Self {
        let objects = |name| numbered(list(configuration, name).iter().map(|object| id_at(object, "id")));
        let mut tags: HashMap<String, Vec<u32>> = HashMap::new();
        for (number, group) in (0..).zip(list(configuration, "appGroups")) {
            for tag in list(group, "tags").iter().filter_map(Value::text) {
                tags.entry(composed(tag)).or_default().push(number);
            }
        }
        Self {
            schedules: objects("schedules"),
            expressions: numbered(expressions.iter().map(|text| Some(composed(text)))),
            host_groups: objects("hostGroups"),
            port_groups: objects("portGroups"),
            app_groups: objects("appGroups"),
            tags,
        }
    }

    fn schedule(&self, id: Option<Id>) -> u32 {
        id.map_or(ALWAYS, |id| self.schedules.get(&id).copied().unwrap_or(MISSING))
    }
}

fn number_of(numbers: &HashMap<Id, u32>, object: Option<Id>) -> u32 {
    object.and_then(|id| numbers.get(&id).copied()).unwrap_or(u32::MAX)
}

pub fn in_force<'a>(configuration: &'a Value, managed: Option<&Managed>) -> Vec<&'a Value> {
    let is_claimed = |id| managed.is_some_and(|managed| managed.rules.iter().any(|(managed, _)| *managed == id));
    let is_own = |rule: &&Value| id_at(rule, "groupID") != Some(MANAGED_GROUP) && !id_at(rule, "id").is_some_and(is_claimed);
    list(configuration, "rules").iter().filter(is_own).collect()
}

pub fn blocks(configuration: &Value, now: &Now) -> Option<Blocks> {
    let other = configuration.get("noVPNProfile").filter(|_| now.is_outside_vpn);
    let other = other.or_else(|| configuration.get("unknownNetworkProfile").filter(|_| now.is_unknown_network));
    let managed = now.managed.as_ref();
    let in_force = in_force(configuration, managed);
    let expressions = expressions(in_force.iter().copied());
    let block = Block {
        configuration,
        places: Places::of(configuration, &expressions),
        profile: other.or_else(|| configuration.get("profile")),
        mode: managed.and_then(|managed| managed.mode).or_else(|| other.unwrap_or(configuration).text_at("mode"))?,
        now,
        rules: in_force,
        managed,
    };
    let (mut rules, mut routes) = (Writer::default(), Writer::default());
    block.write(&mut rules)?;
    block.write_routes(&mut routes)?;
    Some(Blocks { rules: rules.bytes, routes: routes.bytes })
}

struct Block<'a> {
    configuration: &'a Value,
    places: Places,
    profile: Option<&'a Value>,
    mode: &'a str,
    now: &'a Now,
    rules: Vec<&'a Value>,
    managed: Option<&'a Managed>,
}

impl Block<'_> {
    fn write(&self, w: &mut Writer) -> Option<()> {
        let c = self.configuration;
        self.settings(w)?;
        w.try_optional(c.get("order"), |w, order| w.ids(order.list()))?;
        w.try_optional(self.profile, |w, profile| {
            w.word(ACTIONS, profile.text_at("incomingDefault")?)?;
            w.optional(profile.get("trustsLocalNetwork"), |w, trusts| w.flag(*trusts == Value::Bool(true)));
            w.ids(list(profile, "enabledGroupIDs"))?;
            w.ids(list(profile, "enabledBlocklistIDs"))
        })?;
        let groups: Vec<_> = list(c, "groups").iter().filter_map(|group| Some((id_at(group, "id")?, is_on(group, "isEnabled")))).collect();
        let managed = self.managed.map(|_| (MANAGED_GROUP, true));
        let groups: Vec<_> = groups.into_iter().filter(|(id, _)| *id != MANAGED_GROUP).chain(managed).collect();
        w.list(&groups, |w, (id, is_enabled)| {
            w.raw(id);
            w.flag(*is_enabled);
            w.flag(*id == MANAGED_GROUP);
        });
        w.each(list(c, "schedules"), |w, schedule| {
            let days = list(schedule, "weekdays").iter().map(|day| day.whole().filter(|day| (1..=7).contains(day)));
            w.u8(days.fold(0, |days, day| days | 1 << day.map_or(7, |day| day.saturating_sub(1))));
            w.each(list(schedule, "windows"), |w, window| {
                w.whole(window.get("start")?.whole()?);
                w.whole(window.get("end")?.whole()?);
                Some(())
            })
        })?;
        w.each(list(c, "portGroups"), |w, group| {
            w.ports(list(group, "entries"));
            Some(())
        })?;
        w.each(list(c, "hostGroups"), |w, group| {
            let entries: Vec<Server> = list(group, "entries").iter().filter_map(Value::text).flat_map(servers).collect();
            w.list(&entries, |w, server| match server {
                Server::Host(name) => w.named(1, &normalize(name)),
                Server::Domain(name) => w.named(2, &normalize(name)),
                Server::Range(range) => {
                    w.u8(3);
                    w.range(range);
                }
            });
            let ports = list(group, "ports");
            w.optional((group.text_at("kind") == Some("application") && !ports.is_empty()).then_some(ports), Writer::ports);
            w.flag(has_patterns(group));
            Some(())
        })?;
        w.each(list(c, "appGroups"), |w, group| {
            w.number(self.places.schedule(id_at(group, "scheduleID")));
            w.each(list(group, "members"), Writer::reference)
        })?;
        self.lists(w)?;
        w.each(list(c, "speedLimits"), |w, limit| {
            w.reference(limit.get("app")?)?;
            w.flag(limit.get("downBytesPerSecond").is_some() || limit.get("upBytesPerSecond").is_some());
            w.flag(is_on(limit, "includesOtherUDP"));
            Some(())
        })?;
        w.count(self.places.expressions.len());
        let managed = self.managed.map(|managed| managed.rules.as_slice()).unwrap_or_default();
        w.count(self.rules.len().saturating_add(managed.len()));
        self.rules.iter().try_for_each(|rule| self.rule(w, rule))?;
        managed.iter().for_each(|(_, rule)| w.raw(rule));
        Some(())
    }

    fn settings(&self, w: &mut Writer) -> Option<()> {
        let c = self.configuration;
        let is_enforced = self.managed.is_some_and(|managed| managed.enforces);
        w.flag(is_enforced || is_on(c, "filterEnabled"));
        w.try_optional(c.get("pause").filter(|_| !is_enforced), |w, pause| w.try_optional(pause.get("until"), Writer::time))?;
        w.flag(is_on(c, "lockdown"));
        w.flag(!is_enforced && is_on(c, "monitorOnly"));
        w.flag(self.now.is_strict);
        w.flag(is_on(c, "callMode"));
        w.each(list(c, "callModeApps"), Writer::reference)?;
        w.each(list(c, "dataLimited"), Writer::reference)?;
        w.try_optional(c.get("dataLimitUntil"), Writer::time)?;
        for name in ["vpnKillSwitch", "helpersAnyProgram", "allowIncomingFromLocalNetwork"] {
            w.flag(is_on(c, name));
        }
        w.u8(match self.mode {
            "silentAllow" => 0,
            "silentDeny" => 1,
            _ => 2,
        });
        w.flag(is_on(c, "blocklistsFollowAliases"));
        w.flag(is_on(c, "countsUnknownCountries"));
        w.flag(is_on(c, "routeViaVPN"));
        w.optional(self.now.kinds, Writer::u8);
        let is_local = |range: &Range| range.prefix >= if range.network.bytes().len() == 4 { SHORTEST_LOCAL.0 } else { SHORTEST_LOCAL.1 };
        let ranges = list(c, "localRanges").iter().filter_map(|text| Range::read(text.text()?.trim_matches(is_space)));
        w.list(&ranges.filter(is_local).collect::<Vec<_>>(), Writer::range);
        Some(())
    }

    fn lists(&self, w: &mut Writer) -> Option<()> {
        let schedules = |name| pairs(self.configuration, name).filter_map(|(list, schedule)| Some((list, id(schedule)?))).collect::<HashMap<_, _>>();
        let (own, of_group) = (schedules("listSchedules"), schedules("listGroupSchedules"));
        w.each(list(self.configuration, "blocklists"), |w, list| {
            let id = id_at(list, "id")?;
            w.raw(&id);
            w.u8(if is_on(list, "isEnabled") { 1 } else if is_on(list, "reportsOnly") { 2 } else { 0 });
            w.flag(list.text_at("scope") != Some("allApps"));
            w.number(self.places.schedule(own.get(&id).copied()));
            w.number(self.places.schedule(of_group.get(&id).copied()));
            Some(())
        })
    }

    fn rule(&self, w: &mut Writer, rule: &Value) -> Option<()> {
        w.raw(&id_at(rule, "id")?);
        w.raw(&id_at(rule, "groupID")?);
        w.flag(is_on(rule, "isEnabled"));
        w.word(ACTIONS, rule.text_at("action")?)?;
        w.try_optional(rule.text_at("scheduledAction"), |w, action| w.word(ACTIONS, action))?;
        w.number(self.places.schedule(id_at(rule, "scheduleID")));
        w.number(self.places.schedule(id_at(rule, "sectionScheduleID")));
        w.try_optional(rule.get("lifetime")?.get("date"), Writer::time)?;
        w.time(rule.get("createdAt")?)?;
        w.flag(is_on(rule, "isPriority"));
        w.flag(is_on(rule, "coversHelpers"));
        w.u8(match rule.text_at("vpn") {
            None => 0,
            Some("required") => 1,
            Some(_) => 2,
        });
        w.optional(rule.get("exitCountry"), |w, exit| {
            w.values(list(exit, "countries"), |w, country| w.letters(country));
            w.flag(exit.text_at("whenUnknown") == Some("allow"));
        });
        let has_extras = |extras: &Value| {
            ["hostGroupID", "appGroupID", "sound"].iter().any(|name| extras.get(name).is_some()) || is_on(extras, "capture") || is_on(extras, "alert")
        };
        w.flag(rule.get("extras").is_some_and(has_extras));
        w.flag(is_on(rule, "blocksUnlessAllowed"));
        w.u8(u8::from(asks_for_relay(rule)) | u8::from(is_kill_switch(rule)) << 1 | u8::from(is_through_vpn(rule)) << 2);
        w.flag(rule.get("exceptionForBlocklistID").is_some());
        w.flag(rule.text_at("notes") == Some(LOCAL_MODEL_MARK));
        w.flag(rule.get("lifetime")?.text_at("kind")? != "forever");
        self.condition(w, rule.get("condition")?)
    }

    fn condition(&self, w: &mut Writer, condition: &Value) -> Option<()> {
        let app = condition.get("app")?;
        match app.text_at("kind")? {
            "any" => w.u8(0),
            "app" => {
                w.u8(1);
                w.reference(app.get("app")?)?;
            }
            "group" => {
                w.u8(2);
                w.number(number_of(&self.places.app_groups, id_at(app, "group")));
            }
            "tag" => {
                w.u8(3);
                w.list(self.places.tags.get(&composed(app.text_at("tag")?)).map(Vec::as_slice).unwrap_or_default(), |w, number| w.number(*number));
            }
            "appleServices" => w.u8(4),
            "developer" => w.named(5, app.get("developer")?.text_at("teamID")?),
            _ => return None,
        }
        self.server(w, condition.get("server")?)?;
        let (ports, inner) = case(condition.get("port")?)?;
        let port = |name| u16::try_from(inner.get(name)?.whole()?).ok();
        match ports {
            "any" => w.u8(0),
            "single" => {
                w.u8(1);
                w.port(port("_0")?);
            }
            "range" => {
                let (one, other) = (port("_0")?, port("_1")?);
                w.u8(2);
                w.port(one.min(other));
                w.port(one.max(other));
            }
            _ => {
                w.u8(3);
                w.number(number_of(&self.places.port_groups, id_at(inner, "_0")));
            }
        }
        w.word(TRANSPORTS, condition.text_at("transport")?)?;
        w.word(DIRECTIONS, condition.text_at("direction")?)?;
        let interface = condition.get("interface")?;
        match interface.text_at("kind")? {
            "any" => w.u8(0),
            "kind" => {
                w.u8(1);
                w.word(KINDS, interface.text_at("value")?)?;
            }
            _ => w.named(2, interface.text_at("value")?),
        }
        let (countries, inner) = case(condition.get("geo")?)?;
        w.optional((countries != "any").then(|| list(inner, "_0")), |w, codes| {
            w.flag(countries == "except");
            w.values(codes, |w, code| w.letters(&Value::Text(code.text().unwrap_or_default().to_uppercase())));
        });
        w.try_optional(condition.get("via"), Writer::reference)?;
        w.flag(is_on(condition, "viaAnyDepth"));
        w.try_optional(condition.get("script"), |w, script| {
            w.letters(script.get("path")?);
            w.optional(script.get("sha256"), Writer::letters);
            w.optional(script.get("stamp"), Writer::letters);
            Some(())
        })?;
        w.try_optional(condition.get("owner"), |w, owner| {
            let (owner, inner) = case(owner)?;
            w.flag(owner == "user");
            if owner == "user" {
                w.number(u32::try_from(inner.get("_0")?.whole()?).ok()?);
            }
            Some(())
        })?;
        w.try_optional(condition.get("whileInterface"), |w, activity| {
            w.flag(activity.text_at("state")? == "active");
            w.word(KINDS, activity.text_at("kind")?)
        })?;
        w.flag(is_on(condition, "verifiedOnly"));
        Some(())
    }

    fn server(&self, w: &mut Writer, server: &Value) -> Option<()> {
        const UNSUPPORTED: u8 = 11;
        let (kind, value) = (server.text_at("kind")?, server.text_at("value"));
        match (kind, value) {
            ("any", _) => w.u8(0),
            ("host", Some(name)) => w.named(1, &normalize(name)),
            ("domain", Some(name)) => w.named(2, &normalize(name)),
            ("cidr", Some(range)) => {
                w.u8(3);
                w.range(&Range::read(range)?);
            }
            ("network", Some(network)) => {
                let number = NETWORKS.iter().position(|name| *name == network).and_then(|number| u8::try_from(number).ok());
                w.u8(number.map_or(UNSUPPORTED, |number| number.saturating_add(4)));
            }
            ("regex", Some(text)) => {
                w.u8(9);
                let number = Some(text).filter(|text| !is_too_long(text)).and_then(|text| self.places.expressions.get(&composed(text)).copied());
                w.number(number.unwrap_or(NO_EXPRESSION));
            }
            ("group", Some(_)) => {
                w.u8(10);
                w.number(number_of(&self.places.host_groups, id_at(server, "value")));
            }
            _ => w.u8(UNSUPPORTED),
        }
        Some(())
    }

    fn write_routes(&self, w: &mut Writer) -> Option<()> {
        let c = self.configuration;
        w.flag(is_on(c, "routingEnabled"));
        w.flag(self.rules.iter().any(|rule| is_through_vpn(rule)));
        let networks: Vec<_> = pairs(c, "routeNetworks").collect();
        w.list(&networks, |w, (profile, networks)| {
            w.raw(profile);
            w.values(networks.list(), |w, network| {
                let range = network.text_at("subnet").and_then(Range::read);
                let mut signature = range.map(|range| [&[range.prefix], range.network.bytes()].concat()).unwrap_or_default();
                signature.extend(network.text_at("gatewayMAC").unwrap_or_default().bytes());
                w.bytes(&signature);
            });
        });
        w.each(list(c, "speedLimits"), |w, limit| {
            for name in ["downBytesPerSecond", "upBytesPerSecond"] {
                w.optional(limit.get(name).and_then(Value::whole), Writer::whole);
            }
            Some(())
        })?;
        let fallbacks: std::collections::HashSet<Id> = list(c, "linkFallbacks").iter().filter_map(id).collect();
        w.count(self.rules.len().saturating_add(self.managed.map_or(0, |managed| managed.rules.len())));
        for rule in &self.rules {
            let route = rule.get("routeVia");
            w.try_optional((asks_for_relay(rule) || route.is_some()).then_some(rule), |w, rule| {
                w.try_optional(route, Writer::target)?;
                w.flag(is_kill_switch(rule));
                let class = rule.text_at("serviceClass").and_then(|class| CLASSES.iter().position(|name| *name == class));
                w.u8(class.and_then(|class| u8::try_from(class).ok()).map_or(0, |class| class.saturating_add(1)));
                let fallback = fallback(rule).filter(|_| id_at(rule, "id").is_some_and(|id| fallbacks.contains(&id)));
                w.optional(fallback, Writer::letters);
                w.flag(is_on(rule, "isPriority"));
                Some(())
            })?;
        }
        self.managed.iter().flat_map(|managed| &managed.rules).for_each(|_| w.flag(false));
        Some(())
    }
}

pub fn asks_for_relay(rule: &Value) -> bool {
    [rule.text_at("action"), rule.text_at("scheduledAction")].contains(&Some("allow")) && (rule.get("routeVia").is_some() || rule.get("serviceClass").is_some())
}

fn is_kill_switch(rule: &Value) -> bool {
    rule.get("routeVia").is_some() && rule.text_at("routeIfUnavailable") == Some("block")
}

fn is_through_vpn(rule: &Value) -> bool {
    rule.get("routeVia").is_some_and(|route| match route.text_at("kind") {
        Some("vpn") => route.get("service").is_some(),
        kind => kind == Some("anyVPN"),
    })
}

fn fallback(rule: &Value) -> Option<&Value> {
    let (route, fallback) = (rule.get("routeVia")?, rule.get("routeFallback")?);
    let primary = route.text_at("name").filter(|_| route.text_at("kind") == Some("interface"))?;
    let interface = fallback.text_at("interface")?;
    let limit = |name| fallback.get(name).and_then(Value::whole);
    let (latency, loss) = (limit("maxLatencyMilliseconds"), limit("maxLossPercent"));
    let is_fit = Target::Interface(interface.as_bytes().into()).problem() == crate::routing::Problem::None
        && (latency.is_some() || loss.is_some())
        && latency.is_none_or(|latency| (10..=5_000).contains(&latency))
        && loss.is_none_or(|loss| (1..=99).contains(&loss));
    fallback.get("interface").filter(|_| is_fit && interface != primary)
}
