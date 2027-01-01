
use super::models::{detail, field, ANY, APP_REF, ID, INT};
use super::settings_values::{base64, between, choice, earlier, revert_seconds, sections, server_scope, widgets};
use super::Need::{Fallback, Fixed, Gone, Maybe, Must, Or};
use super::Shape::{self, Date, Flag, List, Map, Object, One, Readable, Real, Set, Text, Then, Whole, Word};
use super::{Field, Form, Need};
use Strict::{Denied, Joined, Off, On, Rates, Union};
use crate::json::Value;
use std::sync::LazyLock;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Class {
    Travels,
    Stays,
    OnlyHere,
    Key,
    Protects(Strict),
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Strict {
    On,
    Off,
    Union,
    Joined,
    Rates,
    Denied,
}

pub struct Setting {
    pub field: Field,
    pub class: Class,
}

const fn classed(class: Class, name: &'static str, need: Need, shape: Shape) -> Setting {
    Setting { field: field(name, need, shape), class }
}

const fn travels(name: &'static str, need: Need, shape: Shape) -> Setting {
    classed(Class::Travels, name, need, shape)
}

const fn stays(name: &'static str, need: Need, shape: Shape) -> Setting {
    classed(Class::Stays, name, need, shape)
}

const fn only_here(name: &'static str, need: Need, shape: Shape) -> Setting {
    classed(Class::OnlyHere, name, need, shape)
}

const fn key(name: &'static str, need: Need, shape: Shape) -> Setting {
    classed(Class::Key, name, need, shape)
}

const fn protects(name: &'static str, strict: Strict, need: Need, shape: Shape) -> Setting {
    classed(Class::Protects(strict), name, need, shape)
}

const MODE: Shape = Word(&["off", "monitor", "enforce"]);
const PROVIDER: Shape = Word(&["none", "abuseipdb", "otx", "virustotal", "opencti"]);
const COLOR: Shape = Word(&["colored", "monochrome"]);
const MARK: Shape = Word(&["off", "monochrome", "colored"]);

pub const WIDGETS: &str = r#"{"items":[{"figure":"denied","size":"large"},{"figure":"traffic","size":"small"},{"figure":"dnsEncryption","size":"small"}]}"#;
const SECTIONS: &str = "{}";
const RATES: &str = r#"{"blockMinutes":10,"detectsScans":false,"maxConnections":300,"mode":"off","windowSeconds":60}"#;
pub const CATALOG: &str = "[1000001,1000002,1000003,1000004,1000005,1000016,1000020,1000021,1000022,1000023,1000024,1000025,1000026,1000027,1000028,1000029,1000030,1000031]";

static ITEM_STYLE: [Field; 21] = [
    field("speed", Or("false"), Flag),
    field("graph", Fallback(r#""none""#), Word(&["none", "bars", "line", "fiveMinutes", "meter"])),
    field("mode", Or("false"), Flag),
    field("blocked", Or("false"), Flag),
    field("icon", Fallback(r#""mark""#), Word(&["mark", "shield", "flame", "network"])),
    field("iconWithValues", Or("false"), Flag),
    field("colorByState", Or("false"), Flag),
    field("speedDirection", Fallback(r#""both""#), Word(&["both", "upload", "download"])),
    field("speedLayout", Fallback(r#""stacked""#), Word(&["stacked", "inline"])),
    field("fixedWidth", Or("true"), Flag),
    field("updateSeconds", Fallback("1"), Then(&INT, |_, seconds| choice(seconds, &[1, 2, 5, 10, 30, 60], 1))),
    field("alertBadge", Or("false"), Flag),
    field("profileName", Or("false"), Flag),
    field("graphColor", Fallback(r#""colored""#), COLOR),
    field("graphScale", Fallback(r#""peak""#), Word(&["peak", "average"])),
    field("graphRows", Fallback(r#""split""#), Word(&["split", "combined"])),
    field("sampling", Fallback(r#""lastSecond""#), Word(&["lastSecond", "intervalAverage"])),
    field("speedColor", Fallback(r#""monochrome""#), COLOR),
    field("blockedFlash", Fallback(r#""off""#), MARK),
    field("silentMark", Fallback(r#""off""#), MARK),
    field("filterOffMark", Fallback(r#""off""#), MARK),
];

pub const FIGURES: Shape =
    Word(&["denied", "allowed", "traffic", "connections", "rules", "dnsEncryption", "sent", "received", "rate", "gauges"]);
static WIDGET: Shape = One(&[field("figure", Must, FIGURES), detail("size", Must, Word(&["small", "large"]))]);

static SECTION: Shape = One(&[
    field("section", Must, Word(&["activity", "recentDenials", "figures", "profile", "topApps", "findings", "link", "blockedToday"])),
    detail("isEnabled", Must, Flag),
]);

pub(super) static CONNECTION_RATES: [Field; 5] = [
    field("mode", Fallback(r#""off""#), Word(&["off", "warn", "block"])),
    field("maxConnections", Or("300"), Then(&INT, |_, count| between(count, 10, 10_000))),
    field("windowSeconds", Or("60"), Then(&INT, |_, seconds| choice(seconds, &[10, 30, 60, 300], 60))),
    field("blockMinutes", Or("10"), Then(&INT, |_, minutes| between(minutes, 1, 1_440))),
    field("detectsScans", Or("false"), Flag),
];

static APP_LIMIT: Shape = One(&[
    field("appID", Must, ANY),
    field("app", Must, One(&APP_REF)),
    detail("dailyBytes", Maybe, Whole(0, u64::MAX as i128)),
    detail("downBytesPerSecond", Maybe, INT),
    detail("upBytesPerSecond", Maybe, INT),
    detail("limitsOtherUDP", Or("false"), Flag),
    detail("liftedDay", Maybe, INT),
]);

static ACCESS_RULE: Shape = One(&[
    detail("id", Must, ID),
    field("signingID", Maybe, ANY),
    field("teamID", Maybe, ANY),
    field("path", Maybe, ANY),
    field("allow", Must, Flag),
    field("place", Maybe, ANY),
]);

static LAUNCH_RULE: Shape = One(&[
    detail("id", Must, ID),
    field("kind", Must, Word(&["codeHash", "signingID", "team"])),
    field("value", Must, ANY),
    field("teamID", Maybe, ANY),
    detail("name", Must, ANY),
    field("allow", Must, Flag),
]);

static LAUNCH_ALLOWANCE: Shape = One(&[
    detail("id", Must, ID),
    field("kind", Must, Word(&["program", "file", "stamp"])),
    field("value", Must, ANY),
    field("sha256", Maybe, ANY),
    field("stamp", Maybe, ANY),
    detail("name", Must, ANY),
]);

static ACCOUNT: Shape = One(&[
    field("id", Must, ID),
    field("provider", Must, PROVIDER),
    detail("apiKey", Must, ANY),
    field("baseURL", Must, ANY),
    detail("dailyLimit", Maybe, INT),
]);

static SYNC_CARD: Shape = One(&[
    field("id", Must, ANY),
    detail("name", Must, ANY),
    field("agreementKey", Must, Text(base64)),
    field("signingKey", Must, Text(base64)),
    field("signature", Must, Text(base64)),
]);

pub static SETTINGS: [Setting; 178] = [
    travels("showMenuBarIcon", Or("true"), Flag),
    travels("menuBarItem", Maybe, Object(&ITEM_STYLE)),
    travels("panelRates", Fallback(r#""never""#), Word(&["automatic", "always", "never"])),
    travels("monitorActivityStyle", Fallback(r#""chart""#), Word(&["chart", "meter"])),
    travels("showDockIcon", Or("false"), Flag),
    stays("launchAtLogin", Or("false"), Flag),
    travels("showAlerts", Or("true"), Flag),
    travels("playAlertSound", Or("false"), Flag),
    stays("historyRetentionDays", Or("90"), INT),
    travels("switchProfilesAutomatically", Or("true"), Flag),
    travels("askOnUnknownNetwork", Or("false"), Flag),
    only_here("callProfileID", Maybe, ID),
    travels("menuBarWidgets", Fallback(WIDGETS), Object(&[field("items", Must, Then(&Readable(&WIDGET), widgets))])),
    travels("menuBarSections", Fallback(SECTIONS), Object(&[field("items", Fallback("[]"), Then(&Readable(&SECTION), sections))])),
    travels("showLocations", Or("true"), Flag),
    travels("ratesInBits", Or("false"), Flag),
    stays("appearance", Fallback(r#""system""#), Word(&["system", "light", "dark"])),
    stays("reviewsAIRequests", Or("true"), Flag),
    stays("aiIncludesCommandLine", Or("false"), Flag),
    stays("monitorHidesListening", Or("false"), Flag),
    travels("keepAlertsMinimized", Or("false"), Flag),
    travels("appNotes", Or("{}"), Map),
    stays("monitorHidesLoopback", Or("false"), Flag),
    stays("defaultAlertScope", Or(r#""domain""#), Text(server_scope)),
    stays("defaultAlertRemember", Or(r#""forever""#), Word(&["once", "minute1", "minutes5", "minutes10", "minutes15", "minutes30", "hour", "hours2", "day", "week", "days30", "untilLogout", "untilRestart", "untilQuit", "forever"])),
    stays("resolveHostNames", Or("false"), Flag),
    stays("lookUpPorts", Or("false"), Flag),
    stays("lookUpPopularity", Or("false"), Flag),
    stays("lookUpPrograms", Or("false"), Flag),
    protects("allowIncomingFromLocalNetwork", Off, Or("true"), Flag),
    stays("updateCityDatabaseMonthly", Or("false"), Flag),
    stays("updateCountryDatabaseMonthly", Or("false"), Flag),
    stays("homeLocationSource", Fallback(r#""region""#), Word(&["region", "locationServices", "pinned"])),
    stays("pinnedHomeLocation", Maybe, One(&[field("longitude", Must, Real), field("latitude", Must, Real)])),
    travels("askBeforeQuitting", Or("true"), Flag),
    travels("autoUpdateBlocklists", Or("true"), Flag),
    travels("reviewBlocklistUpdates", Or("false"), Flag),
    travels("alertTimeout", Or("120"), INT),
    stays("allowUnanswered", Or("false"), Flag),
    stays("blocksWhenClosed", Or("false"), Flag),
    protects("readServerNames", On, Or("false"), Flag),
    protects("blocklistsFollowAliases", On, Or("false"), Flag),
    protects("countsUnknownCountries", On, Or("false"), Flag),
    protects("helpersAnyProgram", Off, Or("false"), Flag),
    protects("vpnKillSwitch", On, Or("false"), Flag),
    stays("revertRiskyChanges", Fallback("true"), Flag),
    stays("revertSeconds", Fallback("60"), Then(&INT, revert_seconds)),
    stays("exitLookupSource", Fallback(r#""openDNS""#), Word(&["openDNS", "https"])),
    stays("exitLookupURL", Or(r#""""#), ANY),
    stays("routingEnabled", Or("true"), Flag),
    stays("callModeOn", Or("false"), Flag),
    stays("callModeApps", Or("[]"), List(&One(&APP_REF))),
    travels("appLimits", Or("[]"), List(&APP_LIMIT)),
    travels("dataLimitWarningPercent", Or("80"), Then(&INT, |_, percent| between(percent, 50, 95))),
    protects("inspectionEnabled", On, Or("false"), Flag),
    protects("intrusionDetection", On, Or("false"), Flag),
    protects("intrusionPrevention", On, Or("false"), Flag),
    protects("inspectionBlocksMismatch", On, Or("false"), Flag),
    protects("inspectionBlocksWeakTls", On, Fallback("false"), Flag),
    travels("keepsEvidence", Or("false"), Flag),
    travels("recordsTlsPosture", Or("false"), Flag),
    stays("evidenceRetentionDays", Or("7"), Then(&INT, |_, days| between(days, 1, 30))),
    protects("connectionRates", Rates, Fallback(RATES), Object(&CONNECTION_RATES)),
    protects("inspectionCatalogRules", Union, Or(CATALOG), Set(&INT)),
    only_here("inspectionCatalogRevision", Fixed("2"), Shape::Any),
    protects("inspectionUsesImportedRules", On, Or("true"), Flag),
    protects("inspectionDropRules", Union, Or("[]"), Set(&INT)),
    stays("inspectionExemptApps", Or("[]"), List(&One(&APP_REF))),
    stays("ruleSyncFolders", Or("[]"), List(&ANY)),
    only_here("ruleSyncID", Or(r#""""#), ANY),
    stays("localRanges", Or("[]"), List(&ANY)),
    stays("hiddenApps", Or("[]"), List(&One(&[field("id", Must, ANY), detail("name", Must, ANY)]))),
    stays("encryptSavedConfiguration", Or("true"), Flag),
    stays("ruleSyncIncludesSettings", Or("false"), Flag),
    stays("ruleSyncSealed", Or("false"), Flag),
    stays("ruleSyncTrustedPeers", Or("[]"), List(&SYNC_CARD)),
    stays("hostsGuardEnabled", Or("false"), Flag),
    stays("threatIntelProvider", Or(r#""none""#), PROVIDER),
    stays("checkNewAddressesAutomatically", Or("false"), Flag),
    key("threatIntelAPIKey", Or(r#""""#), ANY),
    key("threatIntelParkedKeys", Fallback("{}"), Map),
    stays("threatIntelBaseURL", Or(r#""""#), ANY),
    key("shodanAPIKey", Or(r#""""#), ANY),
    key("censysToken", Or(r#""""#), ANY),
    stays("censysOrganizationID", Or(r#""""#), ANY),
    key("urlscanAPIKey", Or(r#""""#), ANY),
    key("openHashToken", Or(r#""""#), ANY),
    key("threatIntelBackups", Or("[]"), List(&ACCOUNT)),
    stays("abuseIPDBDailyLimit", Or("1000"), INT),
    stays("aiExplanationsEnabled", Or("false"), Flag),
    stays("aiEndpointURL", Or(r#""http://127.0.0.1:8000/v1""#), ANY),
    stays("aiModel", Or(r#""""#), ANY),
    stays("aiProvider", Fallback(r#""custom""#), Word(&["custom", "apple", "ollama", "openai", "anthropic", "gemini", "openrouter"])),
    stays("aiProviderModels", Or("{}"), Map),
    stays("alertsIgnoredKinds", Or("[]"), List(&ANY)),
    stays("alertsIgnoredHosts", Or("[]"), List(&ANY)),
    protects("volumeBaselineEnabled", On, Or("true"), Flag),
    travels("notificationsEnabled", Or("true"), Flag),
    travels("notifyOnPrompts", Or("true"), Flag),
    travels("notifyOnThreats", Or("true"), Flag),
    travels("notifyOnDevices", Or("true"), Flag),
    travels("windowStaysOnTop", Or("false"), Flag),
    stays("monitorShortcut", Or("false"), Flag),
    stays("panelShortcut", Fallback(r#""off""#), Word(&["off", "controlOptionCommandN", "controlOptionCommandE", "controlOptionSpace"])),
    stays("keepDailyBackups", Or("true"), Flag),
    stays("reportSchedule", Or(r#""off""#), Word(&["off", "daily", "weekly"])),
    only_here("reportFolderBookmark", Maybe, Text(base64)),
    only_here("reportLastRun", Maybe, Date),
    travels("notifyOnProfileSwitch", Or("true"), Flag),
    travels("notifyOnSyncOffers", Or("true"), Flag),
    travels("notifyOnTimeouts", Or("true"), Flag),
    travels("notifyOnListFailures", Or("true"), Flag),
    travels("notifyOnSilentDecisions", Or("false"), Flag),
    stays("settingsEditingProtected", Or("false"), Flag),
    stays("hasCompletedOnboarding", Or("false"), Flag),
    only_here("learningUntil", Maybe, Date),
    only_here("learningReviewSince", Maybe, Date),
    stays("newAppReportDays", Or("3"), INT),
    stays("newAppsLetThrough", Or("false"), Flag),
    travels("newAppsHeld", Or("false"), Flag),
    stays("shortcutsMayLowerProtection", Or("false"), Flag),
    stays("shortcutsMayReadConnections", Or("false"), Flag),
    travels("widgetsEnabled", Or("true"), Flag),
    stays("dnsProtectionEnabled", Or("false"), Flag),
    stays("dnsUpstreamURL", Or(r#""""#), ANY),
    stays("dnsAppResolvers", Or("[]"), List(&ANY)),
    protects("dnsBlockedSuffixes", Joined, Or("[]"), List(&ANY)),
    protects("dnsBlockedTypes", Joined, Or("[]"), List(&INT)),
    stays("dnsOverrides", Or("[]"), List(&ANY)),
    stays("dnsSinkholeAddress", Or(r#""""#), ANY),
    stays("syslogTarget", Or(r#""""#), ANY),
    protects("dnsSinkholeBlocklists", On, Or("false"), Flag),
    stays("detonationAnalyzerPath", Or(r#""""#), ANY),
    stays("commandLineEnabled", Or("false"), Flag),
    stays("commandLineMayChange", Or("false"), Flag),
    stays("commandLineAsksFirst", Or("true"), Flag),
    stays("aiAppsMayAsk", Or("false"), Flag),
    travels("syslogFormat", Or(r#""rfc3164""#), Word(&["rfc3164", "cef"])),
    stays("syslogTransport", Fallback(r#""udp""#), Word(&["udp", "tcp", "tls"])),
    stays("syslogPinnedSHA256", Or(r#""""#), ANY),
    stays("syslogAuditRecords", Or("false"), Flag),
    protects("markAutoRulesUnapproved", On, Or("true"), Flag),
    protects("attackPatternAutoBlockEnabled", On, Or("false"), Flag),
    travels("attackPatternAutoBlockTTLMinutes", Or("15"), INT),
    protects("autoLockdownOnCritical", On, Or("false"), Flag),
    key("webhookURL", Or(r#""""#), ANY),
    stays("webhookTelegramChatID", Or(r#""""#), ANY),
    stays("alertsClearedAt", Maybe, Date),
    stays("tripwireCanariesEnabled", Or("false"), Flag),
    stays("tripwireCanaryLocation", Fallback(r#""documentsAndDesktop""#), Word(&["documentsAndDesktop", "documents", "desktop"])),
    stays("honeyPortEnabled", Or("false"), Flag),
    stays("captureAccessMode", Fallback(r#""off""#), MODE),
    protects("captureAccessRules", Denied, Fallback("[]"), List(&ACCESS_RULE)),
    stays("fileProtectionMode", Fallback(r#""off""#), MODE),
    stays("systemNoticesEnabled", Or("false"), Flag),
    stays("processTreeEnabled", Or("false"), Flag),
    stays("secretAccessMode", Fallback(r#""off""#), MODE),
    protects("secretAccessRules", Denied, Fallback("[]"), List(&ACCESS_RULE)),
    stays("envFileMode", Fallback(r#""off""#), MODE),
    protects("envFileRules", Denied, Fallback("[]"), List(&ACCESS_RULE)),
    stays("asksAfterSecretRead", Or("false"), Flag),
    stays("canaryWatchEnabled", Or("false"), Flag),
    stays("autostartWatchEnabled", Or("false"), Flag),
    stays("tellingLaunchesEnabled", Or("false"), Flag),
    stays("encryptionMode", Fallback(r#""off""#), MODE),
    protects("encryptionRules", Denied, Fallback("[]"), List(&ACCESS_RULE)),
    stays("launchBlockingEnabled", Or("false"), Flag),
    protects("launchRules", Denied, Fallback("[]"), List(&LAUNCH_RULE)),
    stays("launchAskEnabled", Or("false"), Flag),
    stays("launchAllowances", Fallback("[]"), List(&LAUNCH_ALLOWANCE)),
    protects("spoofDetectionEnabled", On, Or("true"), Flag),
    stays("updatesDoHList", Or("false"), Flag),
    stays("checksKnownFlaws", Or("false"), Flag),
    stays("asksNewServersOfFlawed", Or("false"), Flag),
    travels("unusedRuleDays", Or("90"), INT),
    stays("ignoreSyntheticInput", Or("false"), Flag),
    stays("lockHidesContent", Or("false"), Flag),
    stays("lockAfterMinutes", Or("0"), INT),
];

static EARLIER: [Field; 3] =
    [field("menuBarDisplay", Gone, Shape::Any), field("showNetworkSpeed", Gone, Shape::Any), field("menuBarFigures", Gone, Shape::Any)];

static FIELDS: LazyLock<Vec<Field>> = LazyLock::new(|| SETTINGS.iter().map(|setting| setting.field).chain(EARLIER).collect());
static TABLE: LazyLock<Shape> = LazyLock::new(|| Shape::Object(&FIELDS));
pub static SHAPE: LazyLock<Shape> = LazyLock::new(|| Then(&TABLE, earlier));

pub fn item_style(value: &Value) -> Option<Value> {
    Object(&ITEM_STYLE).read(value, Form { since_1970: true, now: 0.0 })
}
