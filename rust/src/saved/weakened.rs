
use super::settings_values::is_same;
use crate::json::Value;
use crate::pcap::block::Block;
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq)]
#[repr(u8)]
pub enum How {
    On,
    Off,
    Weaker,
    Fewer,
    Shorter,
    Gone,
    Sends,
    Added,
    Changed,
}

#[derive(Debug, PartialEq)]
pub struct Weakened<'a> {
    pub setting: &'static str,
    pub how: How,
    pub number: u64,
    pub text: Option<&'a str>,
}

const BEFORE_HOLDING: &[(&str, How)] = &[
    ("commandLineEnabled", How::On), ("commandLineMayChange", How::On), ("aiAppsMayAsk", How::On), ("commandLineAsksFirst", How::Off),
    ("shortcutsMayLowerProtection", How::On), ("shortcutsMayReadConnections", How::On), ("allowUnanswered", How::On), ("newAppsLetThrough", How::On),
    ("allowIncomingFromLocalNetwork", How::On), ("markAutoRulesUnapproved", How::Off), ("settingsEditingProtected", How::Off),
    ("ignoreSyntheticInput", How::Off), ("aiIncludesCommandLine", How::On), ("reviewsAIRequests", How::Off), ("helpersAnyProgram", How::On),
    ("inspectionEnabled", How::Off), ("intrusionDetection", How::Off), ("intrusionPrevention", How::Off), ("inspectionBlocksMismatch", How::Off),
    ("inspectionBlocksWeakTls", How::Off), ("spoofDetectionEnabled", How::Off), ("volumeBaselineEnabled", How::Off), ("vpnKillSwitch", How::Off),
    ("inspectionUsesImportedRules", How::Off), ("attackPatternAutoBlockEnabled", How::Off), ("autoLockdownOnCritical", How::Off),
    ("readServerNames", How::Off), ("blocksWhenClosed", How::Off), ("blocklistsFollowAliases", How::Off),
    ("countsUnknownCountries", How::Off),
];
const BEFORE_NOTICES: &[(&str, How)] = &[
    ("callModeOn", How::Off), ("keepsEvidence", How::Off), ("recordsTlsPosture", How::Off), ("showAlerts", How::Off), ("notificationsEnabled", How::Off),
    ("notifyOnThreats", How::Off),
];
const NOTICES: [&str; 6] = ["notifyOnPrompts", "notifyOnDevices", "notifyOnTimeouts", "notifyOnListFailures", "notifyOnSilentDecisions", "notifyOnProfileSwitch"];
const AFTER_NOTICES: &[(&str, How)] = &[
    ("autoUpdateBlocklists", How::Off), ("switchProfilesAutomatically", How::Off), ("switchProfilesAutomatically", How::On),
    ("askOnUnknownNetwork", How::Off), ("reviewBlocklistUpdates", How::Off),
];
const AFTER_BLOCKS: &[(&str, How)] = &[
    ("dnsSinkholeBlocklists", How::Off), ("dnsProtectionEnabled", How::Off), ("hostsGuardEnabled", How::Off), ("tripwireCanariesEnabled", How::Off),
    ("honeyPortEnabled", How::Off), ("canaryWatchEnabled", How::Off), ("autostartWatchEnabled", How::Off), ("processTreeEnabled", How::Off),
    ("asksAfterSecretRead", How::Off), ("launchBlockingEnabled", How::Off), ("launchAskEnabled", How::Off), ("checksKnownFlaws", How::Off),
    ("asksNewServersOfFlawed", How::Off), ("lockHidesContent", How::Off), ("revertRiskyChanges", How::Off), ("encryptSavedConfiguration", How::Off),
    ("ruleSyncSealed", How::Off),
];
const MODES: [&str; 5] = ["captureAccessMode", "fileProtectionMode", "secretAccessMode", "envFileMode", "encryptionMode"];
const LISTS: [&str; 5] = ["inspectionCatalogRules", "inspectionDropRules", "dnsBlockedSuffixes", "dnsBlockedTypes", "callModeApps"];
const ACCESS: [&str; 4] = ["captureAccessRules", "secretAccessRules", "encryptionRules", "envFileRules"];

struct Both<'a> {
    old: &'a Value,
    new: &'a Value,
    found: Vec<Weakened<'a>>,
}

pub(super) fn is_on(settings: &Value, name: &str) -> bool {
    settings.get(name) == Some(&Value::Bool(true))
}

fn number(value: &Value, name: &str) -> Option<i64> {
    value.get(name).and_then(Value::whole)
}

fn real(value: &Value, name: &str) -> Option<f64> {
    value.get(name).and_then(super::number::real)
}

pub(super) fn items<'a>(settings: &'a Value, name: &str) -> &'a [Value] {
    settings.get(name).and_then(Value::items).unwrap_or_default()
}

pub(super) fn with(item: &Value, name: &str, value: Option<Value>) -> Value {
    let rest = item.members().unwrap_or_default().iter().filter(|(other, _)| other != name).cloned();
    Value::Object(rest.chain(value.map(|value| (name.to_owned(), value))).collect())
}

fn text<'a>(settings: &'a Value, name: &str) -> &'a str {
    settings.text_at(name).unwrap_or_default()
}

fn allows(rule: &Value) -> bool {
    rule.get("allow") == Some(&Value::Bool(true))
}

fn is_same_rule(one: &Value, other: &Value) -> bool {
    allows(one) == allows(other) && ["signingID", "teamID", "path", "place", "kind", "value"].iter().all(|name| is_same(one.text_at(name), other.text_at(name)))
}

impl<'a> Both<'a> {
    fn tell(&mut self, setting: &'static str, how: How) {
        self.found.push(Weakened { setting, how, number: 0, text: None });
    }

    fn tell_number(&mut self, setting: &'static str, how: How, number: i64) {
        self.found.push(Weakened { setting, how, number: number.unsigned_abs(), text: None });
    }

    fn tell_count(&mut self, setting: &'static str, how: How, count: usize) {
        if count > 0 {
            self.found.push(Weakened { setting, how, number: count.try_into().unwrap_or(u64::MAX), text: None });
        }
    }

    fn tell_text(&mut self, setting: &'static str, how: How, text: Option<&'a str>) {
        self.found.push(Weakened { setting, how, number: 0, text });
    }

    fn switches(&mut self, switches: &[(&'static str, How)]) {
        for (name, how) in switches {
            if is_on(self.new, name) != is_on(self.old, name) && is_on(self.new, name) == (*how == How::On) {
                self.tell(name, *how);
            }
        }
    }

    fn denies_lost(&self, name: &str) -> usize {
        let kept = items(self.new, name);
        items(self.old, name).iter().filter(|rule| !allows(rule) && !kept.iter().any(|kept| is_same_rule(kept, rule))).count()
    }

    fn added(&self, name: &str) -> impl Iterator<Item = &'a Value> + 'a {
        let (old, new) = (self.old, self.new);
        let old: BTreeSet<String> = items(old, name).iter().map(Value::write).collect();
        items(new, name).iter().filter(move |item| !old.contains(&item.write()))
    }

    fn sends(&mut self, name: &'static str) {
        let place = text(self.new, name);
        if !place.is_empty() && place != text(self.old, name) {
            self.tell_text(name, How::Sends, Some(place));
        }
    }
}

pub fn weakened<'a>(old: &'a Value, new: &'a Value) -> Vec<Weakened<'a>> {
    let mut both = Both { old, new, found: Vec::new() };
    both.switches(BEFORE_HOLDING);
    new_apps(&mut both);
    both.switches(BEFORE_NOTICES);
    let silenced = NOTICES.iter().filter(|name| is_on(old, name) && !is_on(new, name)).count();
    both.tell_count("notifications", How::Fewer, silenced);
    both.switches(AFTER_NOTICES);
    if is_on(old, "attackPatternAutoBlockEnabled") && number(new, "attackPatternAutoBlockTTLMinutes") < number(old, "attackPatternAutoBlockTTLMinutes") {
        both.tell("attackPatternAutoBlockTTLMinutes", How::Shorter);
    }
    both.switches(AFTER_BLOCKS);
    for name in MODES {
        let (mine, theirs) = (text(old, name), text(new, name));
        if theirs != mine && (mine == "enforce" || theirs == "off") {
            both.tell(name, How::Weaker);
        }
    }
    connection_rates(&mut both);
    lists(&mut both);
    times(&mut both);
    places(&mut both);
    openings(&mut both);
    peers(&mut both);
    both.found
}

fn new_apps(both: &mut Both) {
    let watches = |settings: &Value| number(settings, "newAppReportDays").is_some_and(|days| days > 0);
    let holds = |settings: &Value| watches(settings) && is_on(settings, "newAppsHeld");
    if holds(both.old) && !holds(both.new) {
        both.tell("newAppsHeld", How::Off);
    } else if watches(both.old) && !watches(both.new) {
        both.tell("newAppReportDays", How::Off);
    }
}

fn connection_rates(both: &mut Both) {
    let (Some(old), Some(new)) = (both.old.get("connectionRates"), both.new.get("connectionRates")) else { return };
    let strictness = |policy: &Value| ["off", "warn", "block"].iter().position(|mode| policy.text_at("mode") == Some(mode)).unwrap_or(0);
    let of = |policy: &Value, name: &str| i128::from(number(policy, name).unwrap_or(0));
    let is_higher = of(new, "maxConnections").saturating_mul(of(old, "windowSeconds")) > of(old, "maxConnections").saturating_mul(of(new, "windowSeconds"));
    let is_shorter = strictness(old) == 2 && of(new, "blockMinutes") < of(old, "blockMinutes");
    if strictness(old) > 0 && (strictness(new) < strictness(old) || is_higher || is_shorter) {
        both.tell("connectionRates", How::Weaker);
    }
    if is_on(old, "detectsScans") && !is_on(new, "detectsScans") {
        both.tell("connectionRates", How::Off);
    }
}

fn lists(both: &mut Both) {
    for name in LISTS {
        let written = |settings| items(settings, name).iter().map(Value::write).collect::<BTreeSet<_>>();
        both.tell_count(name, How::Fewer, written(both.old).difference(&written(both.new)).count());
    }
    both.tell_count("launchRules", How::Fewer, both.denies_lost("launchRules"));
    let (mine, theirs) = (items(both.old, "appLimits"), items(both.new, "appLimits"));
    let looser = if mine == theirs { 0 } else { mine.iter().filter(|limit| is_loosened(limit, theirs, mine)).count() };
    both.tell_count("appLimits", How::Weaker, looser);
    let denied = ACCESS.iter().map(|name| both.denies_lost(name)).fold(0, usize::saturating_add);
    both.tell_count("accessRules", How::Fewer, denied);
    for rule in items(both.new, "launchRules") {
        if allows(rule) && !items(both.old, "launchRules").iter().any(|mine| is_same_rule(mine, rule)) {
            both.tell_text("launchRules", How::Added, rule.text_at("value"));
        }
    }
}

fn times(both: &mut Both) {
    let (old, new) = (both.old, both.new);
    if real(new, "alertsClearedAt").is_some_and(|cleared| real(old, "alertsClearedAt").is_none_or(|before| cleared > before)) {
        both.tell("alertsClearedAt", How::Changed);
    }
    for name in ["historyRetentionDays", "evidenceRetentionDays"] {
        if let Some(days) = number(new, name).filter(|days| number(old, name).is_some_and(|before| *days < before)) {
            both.tell_number(name, How::Shorter, days);
        }
    }
    let waits = |settings| real(settings, "alertTimeout").unwrap_or(0.0);
    if is_on(old, "allowUnanswered") && is_on(new, "allowUnanswered") && waits(new) < waits(old) {
        both.tell("alertTimeout", How::Shorter);
    }
}

fn places(both: &mut Both) {
    let (old, new) = (both.old, both.new);
    let has = |settings, name| !text(settings, name).is_empty();
    if has(old, "syslogTarget") && !has(new, "syslogTarget") {
        both.tell("syslogTarget", How::Gone);
    }
    if text(old, "syslogTransport") == "tls" && text(new, "syslogTransport") != "tls" && has(new, "syslogTarget") {
        both.tell("syslogTransport", How::Weaker);
    }
    if has(old, "webhookURL") && !has(new, "webhookURL") {
        both.tell("webhookURL", How::Gone);
    }
    if has(old, "syslogPinnedSHA256") && text(old, "syslogPinnedSHA256") != text(new, "syslogPinnedSHA256") {
        both.tell("syslogPinnedSHA256", How::Changed);
    }
    for name in ["detonationAnalyzerPath", "webhookURL", "syslogTarget"] {
        both.sends(name);
    }
    both.switches(&[("syslogAuditRecords", How::On)]);
    for name in ["dnsUpstreamURL", "exitLookupURL", "aiEndpointURL", "threatIntelBaseURL", "dnsSinkholeAddress"] {
        both.sends(name);
    }
}

fn openings(both: &mut Both) {
    for name in ["dnsAppResolvers", "dnsOverrides"] {
        if both.added(name).next().is_some() {
            both.tell(name, How::Added);
        }
    }
    for item in both.added("inspectionExemptApps") {
        both.tell_text("inspectionExemptApps", How::Added, item.text_at("name"));
    }
    for name in ["alertsIgnoredHosts", "alertsIgnoredKinds", "localRanges"] {
        for item in both.added(name) {
            both.tell_text(name, How::Added, item.text());
        }
    }
    for name in ["encryptionRules", "captureAccessRules", "envFileRules", "secretAccessRules"] {
        for rule in both.added(name).filter(|rule| allows(rule)) {
            both.tell_text(name, How::Added, rule.text_at("path").or(rule.text_at("signingID")));
        }
    }
    for item in both.added("launchAllowances") {
        both.tell_text("launchAllowances", How::Added, item.text_at("name"));
    }
    for item in both.added("ruleSyncFolders") {
        both.tell_text("ruleSyncFolders", How::Added, item.text());
    }
}

fn peers(both: &mut Both) {
    let mine = items(both.old, "ruleSyncTrustedPeers");
    for card in items(both.new, "ruleSyncTrustedPeers") {
        let known = mine.iter().find(|known| is_same(known.text_at("id"), card.text_at("id")));
        let is_known = known.is_some_and(|known| ["signingKey", "agreementKey"].iter().all(|key| known.get(key) == card.get(key)));
        if !is_known {
            both.tell_text("ruleSyncTrustedPeers", if known.is_some() { How::Changed } else { How::Added }, card.text_at("name"));
        }
    }
}

struct Limit<'a> {
    program: &'a Value,
    down: Option<i64>,
    up: Option<i64>,
    holds_udp: bool,
}

impl<'a> Limit<'a> {
    fn of(limit: &'a Value) -> Option<Self> {
        let rate = |name| number(limit, name).filter(|rate| *rate > 0);
        Some(Self { program: limit.get("app")?, down: rate("downBytesPerSecond"), up: rate("upBytesPerSecond"), holds_udp: is_on(limit, "limitsOtherUDP") })
            .filter(|limit| limit.down.is_some() || limit.up.is_some())
    }

    fn is_same(&self, other: &Self) -> bool {
        self.program == other.program && self.down == other.down && self.up == other.up && self.holds_udp == other.holds_udp
    }

    fn lets_more_than(&self, mine: &Self) -> bool {
        let rises = |theirs: Option<i64>, mine: Option<i64>| mine.is_some_and(|mine| theirs.is_none_or(|theirs| theirs > mine));
        rises(self.down, mine.down) || rises(self.up, mine.up) || (mine.holds_udp && !self.holds_udp)
    }
}

fn names_same_program(one: &Value, other: &Value) -> bool {
    ["identifyBy", "bundleID", "teamID", "path", "pinnedHash"].iter().all(|name| is_same(one.text_at(name), other.text_at(name)))
}

fn may_name_same_program(one: &Value, other: &Value) -> bool {
    let is_helper = one.text_at("bundleID").zip(other.text_at("bundleID"))
        .is_some_and(|(one, other)| one.strip_prefix(other).is_some_and(|rest| rest.is_empty() || rest.starts_with('.')));
    let has_same_path = one.text_at("path").is_some() && is_same(one.text_at("path"), other.text_at("path"));
    is_helper || has_same_path || names_same_program(one, other)
}

fn is_loosened(limit: &Value, theirs: &[Value], own: &[Value]) -> bool {
    let daily = |limit: &Value| number(limit, "dailyBytes").filter(|bytes| *bytes > 0);
    let is_same_app = |other: &Value| other.get("app").zip(limit.get("app")).is_some_and(|(one, other)| names_same_program(one, other));
    if let Some(mine) = daily(limit) {
        let is_held = |other: &Value| is_same(other.text_at("appID"), limit.text_at("appID")) && is_same_app(other) && daily(other).is_some_and(|bytes| bytes <= mine);
        if !theirs.iter().any(is_held) {
            return true;
        }
    }
    let Some(mine) = Limit::of(limit) else { return false };
    let own: Vec<Limit> = own.iter().filter_map(Limit::of).collect();
    let theirs: Vec<Limit> = theirs.iter().filter_map(Limit::of).collect();
    let is_same_one = |other: &Limit| names_same_program(other.program, mine.program);
    !theirs.iter().any(is_same_one) || theirs.iter().any(|other| {
        let counts = is_same_one(other) || (may_name_same_program(other.program, mine.program) && !own.iter().any(|own| own.is_same(other)));
        counts && other.lets_more_than(&mine)
    })
}

pub fn left_out(file: &Value, taken: &Value) -> usize {
    let is_same_program = |one: &Value, other: &Value| ["signingID", "teamID", "path", "place", "kind", "value"].iter().all(|name| is_same(one.text_at(name), other.text_at(name)));
    ACCESS.iter().chain(&["launchRules"])
        .map(|name| items(file, name).iter().filter(|rule| !allows(rule) && !items(taken, name).iter().any(|taken| is_same_program(taken, rule))).count())
        .fold(0, usize::saturating_add)
}

impl Weakened<'_> {
    pub fn write(&self, out: &mut Block) {
        out.text(self.setting);
        out.u8(self.how as u8);
        out.u64(self.number);
        out.optional(self.text, Block::text);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::saved::{read, Form, Model};

    fn settings(json: &str) -> Value {
        let saved = Value::read_saved(json.as_bytes()).unwrap();
        read(Model::Settings, &saved, Form { since_1970: false, now: 0.0 }).unwrap()
    }

    fn told(old: &str, new: &str) -> Vec<String> {
        let (old, new) = (settings(old), settings(new));
        assert_eq!(weakened(&new, &new), []);
        weakened(&old, &new).iter().map(|one| {
            let number = if one.number > 0 { format!(" {}", one.number) } else { String::new() };
            format!("{} {:?}{number}{}", one.setting, one.how, one.text.map(|text| format!(" {text}")).unwrap_or_default())
        }).collect()
    }

    fn only(old: &str, new: &str, wanted: &[&str]) {
        assert_eq!(told(old, new), wanted, "{old} {new}");
        assert_eq!(told(new, old), Vec::<String>::new(), "{new} {old}");
    }

    #[test]
    fn every_switch_is_told_on_its_weaker_side() {
        for (name, how) in [BEFORE_HOLDING, BEFORE_NOTICES, AFTER_BLOCKS, &[("syslogAuditRecords", How::On)]].concat() {
            let (off, on) = (format!(r#"{{"{name}":false}}"#), format!(r#"{{"{name}":true}}"#));
            let (strict, weak) = if how == How::On { (off, on) } else { (on, off) };
            only(&strict, &weak, &[&format!("{name} {how:?}")]);
        }
        let (off, on) = (r#"{"switchProfilesAutomatically":false}"#, r#"{"switchProfilesAutomatically":true}"#);
        assert_eq!((told(off, on), told(on, off)), (vec!["switchProfilesAutomatically On".to_owned()], vec!["switchProfilesAutomatically Off".to_owned()]));
        only(r#"{"notifyOnDevices":true,"notifyOnTimeouts":true}"#, r#"{"notifyOnDevices":false,"notifyOnTimeouts":false}"#, &["notifications Fewer 2"]);
    }

    #[test]
    fn times_and_modes() {
        let apps = |days, held| format!(r#"{{"newAppReportDays":{days},"newAppsHeld":{held}}}"#);
        only(&apps(7, true), &apps(7, false), &["newAppsHeld Off"]);
        only(&apps(7, true), &apps(0, true), &["newAppsHeld Off"]);
        only(&apps(7, false), &apps(0, true), &["newAppReportDays Off"]);
        only(&apps(0, true), &apps(0, false), &[]);
        let blocks = |on, minutes| format!(r#"{{"attackPatternAutoBlockEnabled":{on},"attackPatternAutoBlockTTLMinutes":{minutes}}}"#);
        only(&blocks(true, 60), &blocks(true, 15), &["attackPatternAutoBlockTTLMinutes Shorter"]);
        only(&blocks(false, 60), &blocks(false, 15), &[]);
        let waits = |allows, seconds| format!(r#"{{"allowUnanswered":{allows},"alertTimeout":{seconds}}}"#);
        only(&waits(true, 60), &waits(true, 30), &["alertTimeout Shorter"]);
        only(&waits(false, 60), &waits(false, 30), &[]);
        assert_eq!(told(&waits(true, 60), &waits(false, 30)), Vec::<String>::new());
        assert_eq!(told(&waits(false, 60), &waits(true, 30)), ["allowUnanswered On"]);
        only(r#"{"historyRetentionDays":30}"#, r#"{"historyRetentionDays":7}"#, &["historyRetentionDays Shorter 7"]);
        only(r#"{"evidenceRetentionDays":30}"#, r#"{"evidenceRetentionDays":7}"#, &["evidenceRetentionDays Shorter 7"]);
        only("{}", r#"{"alertsClearedAt":-5.5}"#, &["alertsClearedAt Changed"]);
        only(r#"{"alertsClearedAt":5.5}"#, r#"{"alertsClearedAt":6}"#, &["alertsClearedAt Changed"]);
        for name in MODES {
            let mode = |mode| format!(r#"{{"{name}":"{mode}"}}"#);
            let wanted = format!("{name} Weaker");
            only(&mode("enforce"), &mode("monitor"), &[&wanted]);
            only(&mode("monitor"), &mode("off"), &[&wanted]);
        }
    }

    #[test]
    fn rates() {
        let rates = |mode, most, seconds, minutes, scans| {
            format!(r#"{{"connectionRates":{{"mode":"{mode}","maxConnections":{most},"windowSeconds":{seconds},"blockMinutes":{minutes},"detectsScans":{scans}}}}}"#)
        };
        let block = rates("block", 100, 60, 10, true);
        for weaker in [rates("warn", 100, 60, 10, true), rates("off", 100, 60, 10, true), rates("block", 101, 60, 10, true), rates("block", 50, 10, 10, true), rates("block", 100, 60, 9, true)] {
            only(&block, &weaker, &["connectionRates Weaker"]);
        }
        only(&block, &rates("block", 100, 60, 10, false), &["connectionRates Off"]);
        only(&rates("warn", 100, 60, 10, false), &rates("warn", 100, 60, 5, false), &[]);
        only(&rates("off", 100, 60, 10, false), &rates("off", 900, 60, 5, false), &[]);
    }

    #[test]
    fn lists_that_protect() {
        for (name, one, other) in [("inspectionDropRules", "1", "2"), ("dnsBlockedSuffixes", r#""a.com""#, r#""b.com""#), ("dnsBlockedTypes", "28", "65")] {
            only(&format!(r#"{{"{name}":[{one},{other}]}}"#), &format!(r#"{{"{name}":[{other}]}}"#), &[&format!("{name} Fewer 1")]);
        }
        let launch = |rules: &[(&str, bool)]| {
            let rules: Vec<String> = rules.iter().enumerate().map(|(place, (value, allow))| {
                format!(r#"{{"id":"00000000-0000-0000-0000-00000000000{place}","kind":"signingID","value":"{value}","teamID":"T","name":"n{place}","allow":{allow}}}"#)
            }).collect();
            format!(r#"{{"launchRules":[{}]}}"#, rules.join(","))
        };
        only(&launch(&[("a", false), ("b", false)]), &launch(&[("b", false)]), &["launchRules Fewer 1"]);
        only("{}", &launch(&[("a", true)]), &["launchRules Added a"]);
        for (part, other) in [(r#""teamID":"T""#, r#""teamID":"U""#), (r#""kind":"signingID""#, r#""kind":"codeHash""#)] {
            assert_eq!(told(&launch(&[("a", false)]), &launch(&[("a", false)]).replace(part, other)), ["launchRules Fewer 1"], "{other}");
        }
        assert_eq!(told(&launch(&[("a", false)]), &launch(&[("a", true)])), ["launchRules Fewer 1", "launchRules Added a"]);
        let access = |name: &str, path: &str, allow: bool| {
            format!(r#"{{"{name}":[{{"id":"00000000-0000-0000-0000-000000000001","allow":{allow},"signingID":"s"{path}}}]}}"#)
        };
        for name in ACCESS {
            only(&access(name, "", false), "{}", &["accessRules Fewer 1"]);
            assert_eq!(told(&access(name, "", false), &access(name, r#","place":"p""#, false)), ["accessRules Fewer 1"]);
            only("{}", &access(name, r#","path":"/x""#, true), &[&format!("{name} Added /x")]);
            only("{}", &access(name, "", true), &[&format!("{name} Added s")]);
        }
    }

    #[test]
    fn where_data_goes() {
        let of = |old: &str, new: &str| told(old, new);
        for name in ["detonationAnalyzerPath", "webhookURL", "syslogTarget", "dnsUpstreamURL", "exitLookupURL", "aiEndpointURL", "threatIntelBaseURL", "dnsSinkholeAddress"] {
            let (none, one, other) = (format!(r#"{{"{name}":""}}"#), format!(r#"{{"{name}":"https://a.example"}}"#), format!(r#"{{"{name}":"https://b.example"}}"#));
            assert_eq!((of(&none, &one), of(&other, &one)), (vec![format!("{name} Sends https://a.example")], vec![format!("{name} Sends https://a.example")]));
            let gone = if ["webhookURL", "syslogTarget"].contains(&name) { vec![format!("{name} Gone")] } else { vec![] };
            assert_eq!(of(&one, &none), gone);
        }
        let log = |target, transport, pin| format!(r#"{{"syslogTarget":"{target}","syslogTransport":"{transport}","syslogPinnedSHA256":"{pin}"}}"#);
        only(&log("a", "tls", ""), &log("a", "udp", ""), &["syslogTransport Weaker"]);
        only(&log("", "tls", ""), &log("", "udp", ""), &[]);
        only(&log("a", "tls", "aa"), &log("a", "tls", ""), &["syslogPinnedSHA256 Changed"]);
        for (name, item, text) in [
            ("dnsAppResolvers", r#""com.a 9.9.9.9""#, ""), ("dnsOverrides", r#""a.example 1.2.3.4""#, ""), ("alertsIgnoredHosts", r#""h""#, " h"), ("alertsIgnoredKinds", r#""beacon""#, " beacon"),
            ("localRanges", r#""10.0.0.0/8""#, " 10.0.0.0/8"), ("ruleSyncFolders", r#""/f""#, " /f"),
            ("inspectionExemptApps", r#"{"name":"A","letter":"A","tileHex":"","identifyBy":"signature"}"#, " A"),
            ("launchAllowances", r#"{"id":"00000000-0000-0000-0000-000000000001","kind":"stamp","value":"/l","stamp":"1","name":"S"}"#, " S"),
        ] {
            only("{}", &format!(r#"{{"{name}":[{item}]}}"#), &[&format!("{name} Added{text}")]);
        }
    }

    #[test]
    fn limits() {
        let limit = |id: &str, app: &str, rest: &str| format!(r#"{{"appID":"{id}","app":{{"name":"A","letter":"A","tileHex":"","identifyBy":"signature"{app}}},"limitsOtherUDP":false{rest}}}"#);
        let of = |limits: &[&String]| format!(r#"{{"appLimits":[{}]}}"#, limits.iter().map(|limit| limit.as_str()).collect::<Vec<_>>().join(","));
        let app = r#","bundleID":"com.a""#;
        let slow = limit("a", app, r#","downBytesPerSecond":100"#);
        for weaker in [
            limit("a", app, ""), limit("a", app, r#","downBytesPerSecond":101"#), limit("a", app, r#","downBytesPerSecond":0"#), limit("a", app, r#","upBytesPerSecond":5"#),
            limit("a", r#","bundleID":"com.b""#, r#","downBytesPerSecond":100"#),
        ] {
            assert_eq!(told(&of(&[&slow]), &of(&[&weaker])), ["appLimits Weaker 1"], "{weaker}");
        }
        only(&of(&[&slow]), "{}", &["appLimits Weaker 1"]);
        assert_eq!(told(&of(&[&slow]), &of(&[&limit("b", app, r#","downBytesPerSecond":99"#)])), Vec::<String>::new());
        let (helper, other) = (limit("h", r#","bundleID":"com.a.h""#, r#","downBytesPerSecond":900"#), limit("h", r#","bundleID":"com.ab""#, r#","downBytesPerSecond":900"#));
        assert_eq!(told(&of(&[&slow]), &of(&[&helper, &slow])), ["appLimits Weaker 1"]);
        assert_eq!(told(&of(&[&slow]), &of(&[&other, &slow])), Vec::<String>::new());
        assert_eq!(told(&of(&[&slow, &helper]), &of(&[&helper, &slow])), Vec::<String>::new());
        let fast = limit("a", app, r#","downBytesPerSecond":900"#);
        assert_eq!(told(&of(&[&slow, &fast]), &of(&[&fast, &slow])), ["appLimits Weaker 1"]);
        let up = |rate: u32| limit("a", app, &format!(r#","upBytesPerSecond":{rate}"#));
        only(&of(&[&up(5)]), &of(&[&up(6)]), &["appLimits Weaker 1"]);
        let at = |team: &str, rate: u32| limit("p", &format!(r#","teamID":"{team}","path":"/p""#), &format!(r#","downBytesPerSecond":{rate}"#));
        assert_eq!(told(&of(&[&at("T", 5)]), &of(&[&at("U", 9), &at("T", 5)])), ["appLimits Weaker 1"]);
        let daily = |id, bytes: u32| limit(id, app, &format!(r#","dailyBytes":{bytes}"#));
        only(&of(&[&daily("a", 5)]), &of(&[&daily("a", 6)]), &["appLimits Weaker 1"]);
        assert_eq!(told(&of(&[&daily("a", 5)]), &of(&[&daily("a", 0)])), ["appLimits Weaker 1"]);
        assert_eq!(told(&of(&[&daily("a", 5)]), &of(&[&daily("b", 5)])), ["appLimits Weaker 1"]);
        assert_eq!(told(&of(&[&daily("a", 5)]), &of(&[&daily("a", 5), &daily("b", 5)])), Vec::<String>::new());
        assert_eq!(told(&of(&[&daily("a", 5)]), &of(&[&daily("a", 5).replace("com.a", "com.b")])), ["appLimits Weaker 1"]);
        for (part, other) in [(r#""identifyBy":"signature""#, r#""identifyBy":"path""#), (r#","bundleID":"com.a""#, r#","bundleID":"com.a","teamID":"T""#), (r#","bundleID":"com.a""#, r#","bundleID":"com.a","pinnedHash":"h""#)] {
            assert_eq!(told(&of(&[&daily("a", 5)]), &of(&[&daily("a", 5).replace(part, other)])), ["appLimits Weaker 1"], "{other}");
        }
        let udp = slow.replace(r#""limitsOtherUDP":false"#, r#""limitsOtherUDP":true"#);
        only(&of(&[&udp]), &of(&[&slow]), &["appLimits Weaker 1"]);
    }

    #[test]
    fn denies_without_room_are_counted() {
        let rule = |value: &str, allow: bool| format!(r#"{{"kind":"signingID","value":"{value}","name":"n","allow":{allow}}}"#);
        let of = |rules: &[String]| settings(&format!(r#"{{"launchRules":[{}]}}"#, rules.iter().enumerate().map(|(place, rule)| {
            rule.replacen('{', &format!(r#"{{"id":"00000000-0000-0000-0000-00000000000{place}","#), 1)
        }).collect::<Vec<_>>().join(",")));
        let file = of(&[rule("a", false), rule("b", false), rule("c", true)]);
        assert_eq!(left_out(&file, &of(&[])), 2);
        assert_eq!(left_out(&file, &of(&[rule("a", true)])), 1);
        let access = |name: &str, team: &str| settings(&format!(r#"{{"{name}":[{{"id":"00000000-0000-0000-0000-000000000001","allow":false,"signingID":"s","teamID":"{team}"}}]}}"#));
        for name in ACCESS {
            assert_eq!((left_out(&access(name, "T"), &settings("{}")), left_out(&access(name, "T"), &access(name, "U")), left_out(&access(name, "T"), &access(name, "T"))), (1, 1, 0));
        }
    }

    #[test]
    fn a_trusted_mac_with_other_keys_is_another() {
        let peer = |id: &str, agreement: &str, signing: &str| format!(r#"{{"ruleSyncTrustedPeers":[{{"id":"{id}","name":"Mac","agreementKey":"{agreement}","signingKey":"{signing}","signature":"AAAA"}}]}}"#);
        let known = peer("a", "AAAA", "BBBB");
        only("{}", &known, &["ruleSyncTrustedPeers Added Mac"]);
        assert_eq!(told(&known, &peer("a", "AAAA", "CCCC")), ["ruleSyncTrustedPeers Changed Mac"]);
        assert_eq!(told(&known, &peer("a", "CCCC", "BBBB")), ["ruleSyncTrustedPeers Changed Mac"]);
        assert_eq!(told(&known, &peer("b", "AAAA", "BBBB")), ["ruleSyncTrustedPeers Added Mac"]);
    }
}
