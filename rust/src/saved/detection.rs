
use super::models::{field, ANY, ID, INT};
use super::text::trimmed_line;
use super::Need::{Blank, Fallback, Maybe, Must, Or};
use super::Shape::{Date, Flag, Items, List, Named, Object, One, Real, Stamp, Text, Word};
use super::Shape;

const SEVERITY: Shape = Word(&["info", "warning", "critical"]);

pub(super) static OFFENSES: Shape = Object(&[
    field(
        "policy",
        Or(r#"{"lookback":604800,"escalationFactor":2,"maxTtlSeconds":604800}"#),
        Object(&[field("lookback", Must, Real), field("escalationFactor", Must, Real), field("maxTtlSeconds", Must, Real)]),
    ),
    field("offenses", Or("{}"), Named(&OFFENSE)),
]);

static OFFENSE: Shape = Object(&[
    field("kind", Must, ANY),
    field("entity", Must, ANY),
    field("count", Must, INT),
    field("floorProtected", Must, Flag),
    field("firstSeen", Must, Date),
    field("lastSeen", Must, Date),
]);

pub(super) static FEEDBACK: Shape = Object(&[field("version", Or("1"), INT), field("marks", Or("{}"), Named(&MARK))]);

static MARK: Shape = Object(&[
    field("kind", Must, ANY),
    field("entity", Must, ANY),
    field("count", Must, INT),
    field("firstMarkedAt", Must, Date),
    field("lastMarkedAt", Must, Date),
]);

pub(super) static REVIEWS: Shape = Object(&[field("marks", Fallback("{}"), Named(&REVIEW))]);

static REVIEW: Shape = Object(&[field("state", Must, Word(&["open", "reviewed", "resolved"])), field("at", Must, Date)]);

pub(super) static POLICIES: Shape = Named(&Object(&[
    field("priority", Maybe, SEVERITY),
    field("block", Must, Word(&["none", "day", "forever"])),
    field("notify", Must, Flag),
    field("webhook", Must, Flag),
    field("capture", Or("false"), Flag),
]));

pub(super) static LAN_BASELINE: Shape = Object(&[field("records", Must, Items(&DEVICE))]);

static DEVICE: Shape = Object(&[
    field("id", Must, ID),
    field("address", Must, ANY),
    field("mac", Maybe, ANY),
    field("vendor", Maybe, ANY),
    field("hostname", Maybe, ANY),
    field("label", Maybe, ANY),
    field("blessed", Must, Flag),
    field("firstSeen", Must, Date),
    field("lastSeen", Must, Date),
    field("source", Must, ANY),
]);

pub(super) static VOLUMES: Shape = Object(&[field("baselines", Or("{}"), Named(&BASELINE)), field("lastBucket", Or("0"), INT)]);

static BASELINE: Shape =
    Object(&[field("mean", Or("0"), Real), field("spread", Or("0"), Real), field("samples", Or("0"), INT), field("peak", Or("0"), Real)]);

pub(super) static LAUNCH_ITEMS: Shape = Object(&[field("known", Must, Shape::Map)]);

pub(super) static CUSTOM_RULE: Shape = Object(&[
    field("id", Maybe, ID),
    field("title", Must, ANY),
    field("notes", Or(r#""""#), ANY),
    field("isEnabled", Or("true"), Flag),
    field("severity", Or(r#""warning""#), SEVERITY),
    field("matchMode", Or(r#""all""#), Word(&["all", "any"])),
    field("clauses", Must, List(&CLAUSE)),
    field("sigmaID", Maybe, ANY),
    field("createdAt", Or(r#""1970-01-01T00:00:00Z""#), Stamp),
    field("hitCount", Or("0"), INT),
    field("lastHitAt", Maybe, Stamp),
]);

pub(super) const FIELDS: [&str; 8] = ["remoteIP", "remotePort", "processName", "domainOrSNI", "protocol", "direction", "sizeBytes", "ja3"];
pub(super) const OPERATORS: [&str; 10] =
    ["equals", "notEquals", "contains", "startsWith", "endsWith", "domainSuffix", "cidr", "greaterThan", "lessThan", "between"];

static CLAUSE: Shape = One(&[
    field("field", Must, Word(&FIELDS)),
    field("op", Must, Word(&OPERATORS)),
    field("values", Or("[]"), List(&Text(trimmed_line))),
    field("upperValues", Blank("[]"), List(&Text(trimmed_line))),
]);
