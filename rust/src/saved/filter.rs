
use super::models::{
    field, ANY, APP_GROUP, APP_REF, BLOCKLIST, HOST_GROUP, ID, INT, MODE, PORT_GROUP, PROFILE, RULE, RULE_GROUP, SCHEDULE,
};
use super::number::exact;
use super::text::{mac, range_v4};
use super::Need::{Fallback, Maybe, Must, Or};
use super::Shape::{Date, Entries, Flag, List, Map, Object, One, Pairs, Readable, Set, Text, Then, Word};
use super::{number, Form, Shape};
use crate::json::Value;

const APPS: Shape = List(&One(&APP_REF));
const RISKY: Shape = Set(&Word(&["lockdown", "silentDeny", "denyAll", "vpnKillSwitch", "routeKillSwitch"]));

static PLAN: Shape = Object(&[
    field("kinds", Must, RISKY),
    field("lockdown", Maybe, Flag),
    field("mode", Maybe, MODE),
    field("vpnKillSwitch", Maybe, Flag),
    field("rules", Must, List(&RULE)),
    field("disabledRules", Must, List(&ID)),
]);

static INSPECTION: Shape = Then(
    &Object(&[
        field("identifies", Or("false"), Flag),
        field("detects", Or("false"), Flag),
        field("prevents", Or("false"), Flag),
        field("rules", Fallback("[]"), Readable(&ANY)),
        field("dropSIDs", Fallback("[]"), Readable(&INT)),
        field("blocksMismatch", Or("false"), Flag),
        field("keepsEvidence", Or("false"), Flag),
        field("readsTlsPosture", Or("false"), Flag),
        field("exemptApps", Fallback("[]"), APPS),
        field("blocksWeakTls", Fallback("false"), Flag),
    ]),
    bounded,
);
const NO_INSPECTION: &str = r#"{"blocksMismatch":false,"blocksWeakTls":false,"detects":false,"dropSIDs":[],"exemptApps":[],"identifies":false,"keepsEvidence":false,"prevents":false,"readsTlsPosture":false,"rules":[]}"#;

const MOST_RULES: usize = 2_000;
const LONGEST_RULE: usize = 4_096;
const MOST_RULE_BYTES: usize = 512 * 1_024;
const MOST_DROPPED: usize = 2_000;
const MOST_EXEMPT: usize = 500;

const FASTEST: i64 = 1 << 36;

pub(super) static CONFIGURATION: Shape = Object(&[
    field("rules", Must, List(&RULE)),
    field("groups", Must, List(&RULE_GROUP)),
    field("blocklists", Must, List(&BLOCKLIST)),
    field("appGroups", Must, List(&APP_GROUP)),
    field("mode", Must, MODE),
    field("filterEnabled", Must, Flag),
    field("profile", Maybe, PROFILE),
    field("allowIncomingFromLocalNetwork", Or("true"), Flag),
    field("pause", Maybe, Object(&[field("until", Maybe, Date), field("bootTime", Must, Date)])),
    field("lockdown", Or("false"), Flag),
    field("monitorOnly", Or("false"), Flag),
    field("order", Maybe, List(&ID)),
    field("hostGroups", Or("[]"), List(&HOST_GROUP)),
    field("portGroups", Or("[]"), List(&PORT_GROUP)),
    field("alertTimeout", Or("120"), INT),
    field("allowUnanswered", Or("false"), Flag),
    field("readServerNames", Or("false"), Flag),
    field("blocklistsFollowAliases", Fallback("false"), Flag),
    field("deniesWithoutApp", Fallback("false"), Flag),
    field("countsUnknownCountries", Fallback("false"), Flag),
    field("schedules", Or("[]"), List(&SCHEDULE)),
    field("listSchedules", Or("[]"), Pairs(&ID, &ID)),
    field("listGroupSchedules", Maybe, Pairs(&ID, &ID)),
    field("helpersAnyProgram", Or("false"), Flag),
    field("vpnKillSwitch", Or("false"), Flag),
    field("noVPNProfile", Maybe, PROFILE),
    field("unknownNetworkProfile", Maybe, PROFILE),
    field("profileNetwork", Maybe, ANY),
    field("localRanges", Or("[]"), List(&ANY)),
    field("encryptsSavedCopy", Or("true"), Flag),
    field("routingEnabled", Or("false"), Flag),
    field("linkFallbacks", Or("[]"), Set(&ID)),
    field("routeNetworks", Fallback("[]"), Pairs(&ID, &Set(&One(&[field("subnet", Must, Text(range_v4)), field("gatewayMAC", Must, Text(mac))])))),
    field("routeViaVPN", Fallback("false"), Flag),
    field("callMode", Or("false"), Flag),
    field("callModeApps", Or("[]"), APPS),
    field("dataLimited", Or("[]"), APPS),
    field("dataLimitUntil", Maybe, Date),
    field("speedLimits", Or("[]"), List(&Then(&One(&SPEED_LIMIT), rates))),
    field("exitCountries", Or("{}"), Map),
    field("exitReadAt", Maybe, Date),
    field("inspection", Or(NO_INSPECTION), INSPECTION),
    field(
        "revertWindow",
        Maybe,
        Object(&[field("id", Must, ID), field("deadline", Must, Date), field("kinds", Must, RISKY), field("plan", Maybe, PLAN)]),
    ),
    field("newServerWatches", Fallback("[]"), List(&One(&[field("path", Must, ANY), field("known", Must, Set(&ANY))]))),
]);

static SPEED_LIMIT: [super::Field; 4] = [
    field("app", Must, One(&APP_REF)),
    field("downBytesPerSecond", Maybe, INT),
    field("upBytesPerSecond", Maybe, INT),
    field("includesOtherUDP", Or("false"), Flag),
];

pub static CONTENT: Shape = Object(&[
    field("version", Must, Object(&[field("id", Must, ID), field("updatedAt", Must, Date), field("count", Must, INT)])),
    field("entries", Must, Entries),
]);

pub(super) static UPDATE: Shape = Object(&[field("configuration", Must, CONFIGURATION), field("contents", Must, List(&CONTENT))]);

fn rates(_: &Value, limit: Value) -> Option<Value> {
    let Value::Object(members) = limit else { return None };
    let clean = |(name, value): (String, Value)| match (name.as_str(), exact(&value)) {
        ("downBytesPerSecond" | "upBytesPerSecond", Some(rate)) => (rate >= 1).then(|| (name, number::whole(rate.min(i128::from(FASTEST))))),
        _ => Some((name, value)),
    };
    Some(Value::Object(members.into_iter().filter_map(clean).collect()))
}

fn bounded(_: &Value, settings: Value) -> Option<Value> {
    let Value::Object(mut members) = settings else { return None };
    for (name, value) in &mut members {
        let Value::List(items) = value else { continue };
        match name.as_str() {
            "rules" => {
                let mut room = MOST_RULE_BYTES;
                items.retain(|line| line.text().is_some_and(|line| line.len() <= LONGEST_RULE));
                items.truncate(MOST_RULES);
                let fits = items.iter().take_while(|line| {
                    let left = room.checked_sub(line.text().map_or(0, str::len));
                    room = left.unwrap_or(0);
                    left.is_some()
                });
                let count = fits.count();
                items.truncate(count);
                items.retain(|line| !line.text().is_some_and(|line| line.contains(['\n', '\u{b}', '\u{c}', '\r', '\u{85}', '\u{2028}', '\u{2029}'])));
            }
            "dropSIDs" => {
                let mut seen = std::collections::HashSet::new();
                items.retain(|number| seen.len() < MOST_DROPPED && exact(number).is_some_and(|number| seen.insert(number)));
                items.sort_by_key(exact);
            }
            "exemptApps" => items.truncate(MOST_EXEMPT),
            _ => {}
        }
    }
    Some(Value::Object(members))
}

pub fn content(value: &Value) -> Option<Value> {
    CONTENT.read(value, Form { since_1970: false, now: 0.0 })
}

pub fn content_outline() -> super::Outline {
    super::Outline(super::Inside::Shape(&CONTENT))
}
