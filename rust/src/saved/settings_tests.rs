
use super::restore::{everything, restored, shared, synced};
use super::settings::{Class, Strict, SETTINGS};
use super::{read, Form, Model};
use crate::json::Value;

const FORM: Form = Form { since_1970: false, now: 0.0 };
const RECORD: &str = include_str!("settings_recorded.txt");

fn rows(kind: &str) -> Vec<Vec<&'static str>> {
    RECORD.lines().map(|line| line.split('\t').collect::<Vec<_>>()).filter(|row| row[0] == kind).collect()
}

fn setup(text: &str) -> Option<Value> {
    read(Model::Settings, &Value::read_saved(text.as_bytes()).unwrap(), FORM)
}

fn one(name: &str, value: &str) -> Option<Value> {
    setup(&format!("{{\"{name}\":{value}}}"))
}

fn plain(text: &str) -> String {
    Value::read_saved(text.as_bytes()).unwrap().write()
}

#[test]
fn every_setting_is_recorded() {
    let recorded: Vec<_> = rows("setting").iter().map(|row| row[1]).collect();
    assert_eq!(recorded, SETTINGS.iter().map(|setting| setting.field.name).collect::<Vec<_>>());
}

#[test]
fn defaults_and_leniency_are_those_recorded() {
    let standard = setup("{}").unwrap();
    for row in rows("setting") {
        let of = |settings: &Value| settings.get(row[1]).map_or("-".to_owned(), Value::write);
        assert_eq!(of(&standard), if row[2] == "-" { "-".to_owned() } else { plain(row[2]) }, "{}", row[1]);
        for (value, expected) in [r#"{"later":1}"#, r#""later""#, "[{}]"].into_iter().zip(&row[3..6]) {
            let taken = one(row[1], value).map_or("refused", |read| if of(&read) == of(&standard) { "default" } else { "taken" });
            assert_eq!(taken, *expected, "{} {value}", row[1]);
        }
    }
}

#[test]
fn restores_are_those_recorded() {
    for row in rows("setting") {
        let (name, a, b) = (row[1], row[6], row[7]);
        let (one, other) = (one(name, a).unwrap(), one(name, b).unwrap());
        let results = [
            one.clone(),
            other.clone(),
            restored(&one, &other),
            restored(&other, &one),
            shared(&one, FORM).unwrap(),
            shared(&other, FORM).unwrap(),
            everything(&one, &other),
            everything(&other, &one),
        ];
        for (place, (result, expected)) in results.iter().zip(&row[8..]).enumerate() {
            let expected = match *expected {
                "-" => "-".to_owned(),
                "A" => plain(a),
                "B" => plain(b),
                other => plain(other),
            };
            assert_eq!(result.get(name).map_or("-".to_owned(), Value::write), expected, "{name} {place}");
        }
    }
}

#[test]
fn earlier_and_later_forms_read_as_recorded() {
    let standard = setup("{}").unwrap();
    for row in rows("form") {
        let Some(settings) = setup(&format!("{{{}}}", row[1])) else {
            assert_eq!(row[2], "refused", "{}", row[1]);
            continue;
        };
        let changed = settings.members().unwrap().iter().filter(|(name, value)| standard.get(name) != Some(value)).cloned().collect();
        assert_eq!(Value::Object(changed).write(), plain(row[2]), "{}", row[1]);
        assert!(standard.members().unwrap().iter().all(|(name, _)| settings.get(name).is_some()), "{}", row[1]);
    }
}

#[test]
fn keys_and_what_names_this_mac_are_told_apart() {
    let of = |class| SETTINGS.iter().filter(|setting| setting.class == class).map(|setting| setting.field.name).collect::<Vec<_>>();
    let keys = ["threatIntelAPIKey", "threatIntelParkedKeys", "shodanAPIKey", "censysToken", "urlscanAPIKey", "openHashToken", "threatIntelBackups", "webhookURL"];
    assert_eq!(of(Class::Key), keys);
    assert_eq!(of(Class::OnlyHere), ["callProfileID", "inspectionCatalogRevision", "ruleSyncID", "reportFolderBookmark", "reportLastRun", "learningUntil", "learningReviewSince"]);
    assert_eq!(of(Class::Protects(Strict::Off)), ["allowIncomingFromLocalNetwork", "helpersAnyProgram"]);
}

#[test]
fn access_rules_share_the_room_of_the_extension() {
    let rules = |name: &str, count: usize, length: usize| {
        let rule = |number| format!(r#"{{"allow":false,"id":"11111111-1111-4111-8111-111111111111","path":"/{name}{number}{}"}}"#, "a".repeat(length));
        format!("[{}]", (0..count).map(rule).collect::<Vec<_>>().join(","))
    };
    let count = |settings: &Value, name| settings.get(name).map_or(0, |rules| rules.list().len());
    let after = |mine: usize, theirs: usize, length: usize| {
        let local = one("captureAccessRules", &rules("m", mine, length)).unwrap();
        let file = setup(&format!(r#"{{"captureAccessRules":{},"envFileRules":{}}}"#, rules("t", theirs, length), rules("e", theirs, length))).unwrap();
        let result = restored(&file, &local);
        (count(&result, "captureAccessRules"), count(&result, "envFileRules"))
    };
    assert_eq!(after(499, 3, 0), (500, 3));
    assert_eq!(after(501, 3, 0), (501, 3), "none of this Mac goes");
    assert_eq!(after(2, 4, 100_000), (6, 2));
    assert_eq!(after(9, 4, 100_000), (9, 0));
    let long = "a".repeat(899_900);
    let launch = format!(r#"[{{"allow":false,"id":"11111111-1111-4111-8111-111111111111","kind":"team","name":"","value":"{long}"}}]"#);
    let allowance = format!(r#"[{{"id":"11111111-1111-4111-8111-111111111111","kind":"file","name":"","value":"{long}"}}]"#);
    let left = |name: &str, value: &str| {
        let file = setup(&format!(r#"{{"captureAccessRules":{}}}"#, rules("t", 3, 0))).unwrap();
        count(&restored(&file, &one(name, value).unwrap()), "captureAccessRules")
    };
    assert_eq!((left("launchRules", "[]"), left("launchRules", &launch), left("launchAllowances", &allowance)), (3, 0, 0));
}

#[test]
fn rules_for_two_places_are_two() {
    let rules = |allow: bool, places: &[&str]| {
        let rule = |place| format!(r#"{{"allow":{allow},"id":"11111111-1111-4111-8111-111111111111","path":"/a","place":"{place}"}}"#);
        one("envFileRules", &format!("[{}]", places.iter().map(rule).collect::<Vec<_>>().join(","))).unwrap()
    };
    let result = restored(&rules(false, &["/one", "/two"]), &rules(true, &["/one"]));
    let kept: Vec<_> = result.get("envFileRules").unwrap().list().iter().map(|rule| (rule.text_at("place"), rule.get("allow") == Some(&Value::Bool(true)))).collect();
    assert_eq!(kept, [(Some("/one"), true), (Some("/two"), false)]);
}

#[test]
fn the_rates_of_a_file_come_whole_where_there_are_none() {
    let policy = |mode: &str, most: u32| format!(r#"{{"blockMinutes":5,"detectsScans":false,"maxConnections":{most},"mode":"{mode}","windowSeconds":60}}"#);
    let after = |file: &str, local: &str| restored(&one("connectionRates", file).unwrap(), &one("connectionRates", local).unwrap()).get("connectionRates").unwrap().write();
    assert_eq!(after(&policy("warn", 20), &policy("off", 900)), policy("warn", 20));
    assert_eq!(after(&policy("off", 20), &policy("warn", 900)), policy("warn", 900));
    assert_eq!(after(&policy("block", 20), &policy("warn", 900)), policy("block", 900));
}

#[test]
fn in_sync_nothing_that_holds_or_keeps_is_turned_off() {
    let strict = setup(r#"{"newAppsHeld":true,"keepsEvidence":true,"reviewBlocklistUpdates":true,"showAlerts":true}"#).unwrap();
    let loose = setup(r#"{"showAlerts":false}"#).unwrap();
    let on = |settings: &Value| ["newAppsHeld", "keepsEvidence", "reviewBlocklistUpdates", "showAlerts"].map(|name| settings.get(name) == Some(&Value::Bool(true)));
    assert_eq!(on(&synced(&loose, &strict)), [true, true, true, false]);
    assert_eq!(on(&synced(&strict, &loose)), [true, true, true, true]);
    assert_eq!(on(&restored(&loose, &strict)), [false; 4]);
}
