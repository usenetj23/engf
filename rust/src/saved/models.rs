
use super::text::{address, any, host, id, moved_list, pattern, range, tag, tags, trimmed};
use super::Need::{Blank, Gone, Loose, Maybe, Must, Or, OrNow};
use super::Shape::{Date, FirstCase, Flag, Kind, List, Object, One, Real, Set, Text, Then, Whole, Word, WordOr};
use super::{detection, Case, Field, Need, Otherwise, Shape};
use crate::json::Value;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Model {
    Rule,
    RuleGroup,
    AppGroup,
    HostGroup,
    PortGroup,
    Schedule,
    Profile,
    Blocklist,
    Settings,
    Configuration,
    Update,
    Offenses,
    Feedback,
    Reviews,
    Policies,
    LanBaseline,
    Volumes,
    LaunchItems,
    CustomRule,
    RuleSeparator,
}

impl Model {
    pub const ALL: [Model; 20] = [
        Model::Rule, Model::RuleGroup, Model::AppGroup, Model::HostGroup, Model::PortGroup, Model::Schedule, Model::Profile, Model::Blocklist,
        Model::Settings, Model::Configuration, Model::Update, Model::Offenses, Model::Feedback, Model::Reviews, Model::Policies, Model::LanBaseline,
        Model::Volumes, Model::LaunchItems, Model::CustomRule, Model::RuleSeparator,
    ];

    pub fn numbered(number: u8) -> Option<Model> {
        Model::ALL.get(usize::from(number)).copied()
    }

    pub fn outline(self) -> super::Outline {
        super::Outline(super::Inside::Shape(self.shape()))
    }

    pub(super) fn shape(self) -> &'static Shape {
        match self {
            Model::Rule => &RULE,
            Model::RuleGroup => &RULE_GROUP,
            Model::AppGroup => &APP_GROUP,
            Model::HostGroup => &HOST_GROUP,
            Model::PortGroup => &PORT_GROUP,
            Model::Schedule => &SCHEDULE,
            Model::Profile => &PROFILE,
            Model::Blocklist => &BLOCKLIST,
            Model::Settings => &super::settings::SHAPE,
            Model::Configuration => &super::filter::CONFIGURATION,
            Model::Update => &super::filter::UPDATE,
            Model::Offenses => &detection::OFFENSES,
            Model::Feedback => &detection::FEEDBACK,
            Model::Reviews => &detection::REVIEWS,
            Model::Policies => &detection::POLICIES,
            Model::LanBaseline => &detection::LAN_BASELINE,
            Model::Volumes => &detection::VOLUMES,
            Model::LaunchItems => &detection::LAUNCH_ITEMS,
            Model::CustomRule => &detection::CUSTOM_RULE,
            Model::RuleSeparator => &RULE_SEPARATOR,
        }
    }
}

pub(super) const fn field(name: &'static str, need: Need, shape: Shape) -> Field {
    Field { name, shape, need, is_detail: false }
}

pub(super) const fn detail(name: &'static str, need: Need, shape: Shape) -> Field {
    Field { is_detail: true, ..field(name, need, shape) }
}

const fn case(name: &'static str, fields: &'static [Field]) -> Case {
    Case { name, written: name, fields }
}

pub(super) const ANY: Shape = Text(any);
pub(super) const ID: Shape = Text(id);
pub(super) const INT: Shape = Whole(i64::MIN as i128, i64::MAX as i128);
const PORT: Shape = Whole(0, u16::MAX as i128);

pub(super) const MODE: Shape = Word(&["alert", "silentAllow", "silentDeny"]);
const ACTION: Shape = Word(&["allow", "deny", "ask", "pass"]);
const INTERFACE_KIND: Shape = Word(&["wifi", "ethernet", "vpn", "loopback", "other"]);

pub(super) static APP_REF: [Field; 9] = [
    detail("name", Must, ANY),
    detail("letter", Must, ANY),
    detail("tileHex", Must, ANY),
    field("bundleID", Maybe, ANY),
    field("teamID", Maybe, ANY),
    field("path", Maybe, ANY),
    field("identifyBy", Must, Word(&["signature", "path"])),
    field("pinnedHash", Maybe, ANY),
    field("signingIdentifier", Maybe, ANY),
];

static APP: [Case; 6] = [
    case("any", &[]),
    case("appleServices", &[]),
    case("app", &[field("app", Must, One(&APP_REF))]),
    case("group", &[field("group", Must, ID)]),
    case("tag", &[field("tag", Must, Text(tag))]),
    case("developer", &[field("developer", Must, One(&[field("teamID", Must, ANY), detail("name", Must, ANY)]))]),
];

static SERVER: [Case; 7] = [
    case("any", &[]),
    case("host", &[field("value", Maybe, Text(host))]),
    case("domain", &[field("value", Maybe, Text(host))]),
    case("cidr", &[field("value", Maybe, Text(range))]),
    case("group", &[field("value", Maybe, ID)]),
    case("network", &[field("value", Maybe, ANY)]),
    case("regex", &[field("value", Maybe, ANY)]),
];

static PORTS: [Case; 4] = [
    case("any", &[]),
    case("single", &[field("_0", Must, PORT)]),
    case("range", &[field("_0", Must, PORT), field("_1", Must, PORT)]),
    case("group", &[field("_0", Must, ID)]),
];

static INTERFACE: [Case; 3] =
    [case("any", &[]), case("kind", &[field("value", Must, INTERFACE_KIND)]), case("named", &[field("value", Must, ANY)])];

static GEO: [Case; 3] =
    [case("any", &[]), case("countries", &[field("_0", Must, List(&ANY))]), case("except", &[field("_0", Must, List(&ANY))])];

static CONDITION: [Field; 13] = [
    field("app", Must, Kind(&APP, Otherwise::Refused)),
    field("server", Must, Kind(&SERVER, Otherwise::WithValue)),
    field("port", Must, Shape::Case(&PORTS)),
    field("transport", Must, Word(&["any", "tcp", "udp", "icmp"])),
    field("direction", Or(r#""outgoing""#), Word(&["outgoing", "incoming", "both"])),
    field("interface", Or(r#"{"kind":"any"}"#), Kind(&INTERFACE, Otherwise::Refused)),
    field("geo", Or(r#"{"any":{}}"#), Shape::Case(&GEO)),
    field("via", Maybe, One(&APP_REF)),
    field("viaAnyDepth", Maybe, Flag),
    field("script", Maybe, One(&[field("path", Must, ANY), field("sha256", Maybe, ANY), field("stamp", Maybe, ANY)])),
    field("owner", Maybe, Shape::Case(&[case("system", &[]), case("user", &[field("_0", Must, Whole(0, u32::MAX as i128))])])),
    field("whileInterface", Maybe, One(&[field("state", Must, Word(&["active", "inactive"])), field("kind", Must, INTERFACE_KIND)])),
    field("verifiedOnly", Or("false"), Flag),
];

static LIFETIME: [Case; 5] = [
    case("forever", &[]),
    case("untilQuit", &[]),
    case("untilRestart", &[]),
    case("untilLogout", &[]),
    case("until", &[field("date", Must, Date)]),
];

static EXTRAS: [Field; 5] = [
    field("hostGroupID", Maybe, ID),
    field("appGroupID", Maybe, ID),
    field("capture", Must, Flag),
    field("alert", Must, Flag),
    field("sound", Maybe, ANY),
];

static ROUTE: [Case; 7] = [
    case("interface", &[field("name", Must, ANY)]),
    case("socks5", &[field("host", Must, ANY), field("port", Must, PORT)]),
    case("httpConnect", &[field("host", Must, ANY), field("port", Must, PORT)]),
    case("profileNetwork", &[field("profile", Must, ID)]),
    case("vpn", &[field("service", Must, ANY)]),
    case("anyVPN", &[]),
    case("endpoint", &[field("host", Must, ANY), field("port", Maybe, PORT)]),
];

pub(super) static RULE: Shape = Then(&RULE_FIELDS, narrowed);

static RULE_FIELDS: Shape = Object(&[
    field("id", Must, ID),
    field("name", Must, ANY),
    field("notes", Must, ANY),
    field("action", Must, ACTION),
    field("condition", Must, Object(&CONDITION)),
    field("isEnabled", Must, Flag),
    field("createdAt", Must, Date),
    field("modifiedAt", Maybe, Date),
    field("lastMatchedAt", Maybe, Date),
    field("matchCount", Must, INT),
    field("lifetime", Must, Kind(&LIFETIME, Otherwise::Refused)),
    field("groupID", Must, ID),
    field("sortOrder", Must, INT),
    field("exceptionForBlocklistID", Maybe, ID),
    field("isPriority", Or("false"), Flag),
    field("isUnapproved", Or("false"), Flag),
    field("isAutomaticBlock", Maybe, Flag),
    field("extras", Maybe, Object(&EXTRAS)),
    field("scheduleID", Maybe, ID),
    field("scheduledAction", Maybe, ACTION),
    field("blocksUnlessAllowed", Maybe, Flag),
    field("coversHelpers", Maybe, Flag),
    field("vpn", Maybe, Word(&["required", "exempt"])),
    field("exitCountry", Loose, One(&[field("countries", Must, List(&ANY)), detail("whenUnknown", Must, Word(&["block", "allow"]))])),
    field("sectionScheduleID", Maybe, ID),
    field("machineID", Maybe, ANY),
    field("routeVia", Maybe, Kind(&ROUTE, Otherwise::Bare)),
    field("routeIfUnavailable", Loose, Word(&["direct", "block"])),
    field(
        "routeFallback",
        Loose,
        One(&[field("interface", Must, ANY), detail("maxLatencyMilliseconds", Maybe, INT), detail("maxLossPercent", Maybe, INT)]),
    ),
    field("serviceClass", Loose, Word(&["background", "bestEffort", "interactiveVideo", "interactiveVoice", "responsiveData", "signaling"])),
    field(NARROWED, Maybe, Flag),
]);

pub(crate) const NARROWED: &str = "hasUnknownCondition";

pub(super) fn is_unknown(condition: &Value) -> bool {
    Object(&CONDITION).has_unknown(condition)
}

pub fn is_narrowed(rule: &Value) -> bool {
    rule.get(NARROWED) == Some(&Value::Bool(true)) || rule.get("condition").is_some_and(is_unknown)
}

fn narrowed(saved: &Value, rule: Value) -> Option<Value> {
    let Value::Object(mut members) = rule else { return None };
    if is_narrowed(saved) {
        members.retain(|(name, _)| name != NARROWED);
        let place = members.partition_point(|(name, _)| name.as_str() < NARROWED);
        members.insert(place, (NARROWED.to_owned(), Value::Bool(true)));
    }
    Some(Value::Object(members))
}

pub(super) const COLORS: [&str; 20] = [
    "blue", "purple", "orange", "gray", "green", "red", "teal", "pink", "indigo", "yellow", "mint", "cyan", "brown", "coral", "lime", "navy", "maroon",
    "lavender", "olive", "sand",
];

pub(super) static RULE_GROUP: Shape = Object(&[
    field("id", Must, ID),
    field("name", Must, ANY),
    field("color", Must, WordOr(&COLORS, "gray")),
    field("isEnabled", Must, Flag),
    field("sortOrder", Must, INT),
    field("machineID", Maybe, ANY),
    field("keepsAtBottom", Maybe, Flag),
]);

static RULE_SEPARATOR: Shape = Object(&[
    field("id", Must, ID),
    field("name", Must, ANY),
    field("color", Must, WordOr(&COLORS, "gray")),
    field("members", Must, Set(&ID)),
    field("isCollapsed", Must, Flag),
    field("isBelow", Maybe, Flag),
    field("groups", Maybe, Set(&ID)),
    field("excluded", Maybe, Set(&ID)),
    field("isOff", Maybe, Flag),
    field("automatic", Maybe, Word(&["temporary", "unapproved"])),
    field("scheduleID", Maybe, ID),
    field("keepsAtBottom", Maybe, Flag),
]);

pub(super) static APP_GROUP: Shape = Object(&[
    field("id", Must, ID),
    field("name", Must, ANY),
    field("members", Must, List(&One(&APP_REF))),
    field("scheduleID", Maybe, ID),
    field("machineID", Maybe, ANY),
    field("category", Blank(r#""""#), Text(trimmed)),
    field("tags", Blank("[]"), Then(&List(&Text(tag)), tags)),
]);

pub(super) static HOST_GROUP: Shape = Object(&[
    field("id", Must, ID),
    field("name", Must, ANY),
    field("entries", Must, List(&ANY)),
    field("kind", Or(r#""group""#), Word(&["group", "host", "network", "range", "application"])),
    field("machineID", Maybe, ANY),
    field("ports", Blank("[]"), List(&ANY)),
    field(
        "patterns",
        Blank("[]"),
        List(&One(&[
            field("hex", Must, Text(pattern)),
            field("offset", Blank("0"), INT),
            field("offsetEnd", Maybe, INT),
            field("direction", Must, Word(&["outbound", "inbound"])),
        ])),
    ),
]);

pub(super) static PORT_GROUP: Shape =
    Object(&[field("id", Must, ID), field("name", Must, ANY), field("entries", Must, List(&ANY)), field("machineID", Maybe, ANY)]);

pub(super) static SCHEDULE: Shape = Object(&[
    field("id", Must, ID),
    field("name", Must, ANY),
    field("weekdays", Must, Set(&INT)),
    field("windows", Must, List(&One(&[field("start", Must, INT), field("end", Must, INT)]))),
]);

pub(super) static PROFILE: Shape = Object(&[
    field("id", Must, ID),
    field("name", Must, ANY),
    field("symbolName", Must, ANY),
    field("mode", Must, MODE),
    field("incomingDefault", Must, Word(&["allow", "deny"])),
    field("wifiNetworks", Must, List(&ANY)),
    field("activatesOnEthernet", Must, Flag),
    field("activatesOnHotspot", Maybe, Flag),
    field("activatesWithoutVPN", Maybe, Flag),
    field("activatesWithVPN", Maybe, Flag),
    field("isFallback", Must, Flag),
    field("autoSwitch", Must, Flag),
    field("enabledGroupIDs", Must, Set(&ID)),
    field("enabledBlocklistIDs", Must, Set(&ID)),
    field("sortOrder", Must, INT),
    field("scheduleID", Maybe, ID),
    field("isSchedulePaused", Maybe, Flag),
    field("activatesAtDailyBytes", Maybe, Whole(0, u64::MAX as i128)),
    field("machineID", Maybe, ANY),
    field("trustsLocalNetwork", Maybe, Flag),
    field("dnsDomainResolvers", Maybe, List(&ANY)),
]);

static REMOTE: [Field; 1] = [field("url", Must, Text(address))];
static SOURCE: [Case; 4] = [
    case("imported", &[field("path", Must, ANY)]),
    case("remote", &REMOTE),
    case("builtIn", &[field("version", Must, INT)]),
    Case { name: "subscribed", written: "remote", fields: &REMOTE },
];

pub(super) static BLOCKLIST: Shape = Then(
    &Object(&[
        field("id", Must, ID),
        field("name", Must, ANY),
        field("summary", Or(r#""""#), ANY),
        field("source", Must, FirstCase(&SOURCE)),
        field("isEnabled", Or("true"), Flag),
        field("entries", Or("[]"), Shape::Entries),
        field("blockedToday", Or("0"), INT),
        field("updatedAt", OrNow, Date),
        field("sortOrder", Or("0"), INT),
        field("checkedAt", Maybe, Date),
        field("lastError", Maybe, ANY),
        field("heldUpdateCount", Maybe, INT),
        field("skippedLines", Maybe, INT),
        field("subscriptionInterval", Maybe, Real),
        field("chosenInterval", Maybe, Real),
        field("scope", Or(r#""allApps""#), Word(&["allApps", "browsersOnly"])),
        field("feedAuth", Maybe, One(&[field("username", Or(r#""""#), ANY), field("apiKey", Gone, ANY)])),
        field("feedCsvColumn", Maybe, INT),
        field("machineID", Maybe, ANY),
        field("etag", Maybe, ANY),
        field("lastModified", Maybe, ANY),
        field("reportsOnly", Or("false"), Flag),
        field("dnsAnswer", Loose, Word(&["nxdomain", "noData", "sinkhole", "reportOnly"])),
    ]),
    moved_list,
);

pub fn early_feed_key(list: &Value) -> Option<&str> {
    list.get("feedAuth")?.text_at("apiKey").filter(|key| !key.is_empty())
}
