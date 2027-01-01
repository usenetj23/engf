use super::one_by_one::{goes, read_settings, saved_again, Goes, Settings};
use super::settings::{Class, Strict, SETTINGS};
use super::{read, Form, Model};
use crate::json::Value;

const FORM: Form = Form { since_1970: true, now: 0.0 };

fn settings(saved: &str) -> Settings {
    read_settings(saved).unwrap()
}

fn value(settings: &Settings, name: &str) -> Option<String> {
    settings.values.get(name).map(Value::write)
}

fn defaults() -> Value {
    read(Model::Settings, &Value::Object(vec![]), FORM).unwrap()
}

const NONSENSE: &str = r#"{"later":[1.50,"x\/y"]}"#;

#[test]
fn settings_that_can_be_read_read_as_before() {
    for text in ["{}", r#"{"showAlerts":false,"later":1.50,"alertTimeout":30,"menuBarDisplay":"rates"}"#, r#"{"connectionRates":{"mode":"block","maxConnections":20,"later":1}}"#] {
        let read = settings(text);
        assert_eq!(Some(&read.values), super::read(Model::Settings, &Value::read_saved(text.as_bytes()).unwrap(), FORM).as_ref());
        assert_eq!(read.damaged, [""; 0]);
        assert!(!read.holds(Goes::Filter) && !read.holds(Goes::Endpoint));
    }
    for text in ["", "[]", "{", "null"] {
        assert_eq!(read_settings(text), None);
    }
}

#[test]
fn each_one_that_cannot_be_read_costs_no_other() {
    let mut count = 0;
    for setting in &SETTINGS {
        let name = setting.field.name;
        if ["inspectionCatalogRevision", "connectionRates"].contains(&name) {
            continue;
        }
        let nonsense = if ["menuBarItem", "menuBarWidgets", "menuBarSections", "threatIntelParkedKeys", "appNotes", "aiProviderModels", "pinnedHomeLocation"].contains(&name) { "[1.50]" } else { NONSENSE };
        let text = format!(r#"{{"{name}":{nonsense},"later":1.50}}"#);
        let read = settings(&text);
        assert_eq!(read.damaged, [name]);
        let strict = match setting.class {
            Class::Protects(Strict::On) => Some(Value::Bool(true)),
            Class::Protects(Strict::Off) => Some(Value::Bool(false)),
            _ => None,
        };
        if strict.is_some() {
            assert_eq!(goes(name), Goes::Nowhere, "{name}: it is strict, so nothing is held for it");
        }
        for (other, expected) in defaults().members().unwrap() {
            let expected = strict.as_ref().filter(|_| other == name).unwrap_or(expected);
            assert_eq!(read.values.get(other), Some(expected), "{name}: {other}");
        }
        let again = saved_again(&text, &read.values);
        assert!(again.contains(r#""later":1.50"#), "{again}");
        let is_key = matches!(setting.class, Class::Key);
        assert_eq!(again.contains(&format!(r#""{name}":{nonsense}"#)), !is_key, "{again}");
        if !is_key {
            assert_eq!(settings(&again), read);
        }
        assert_eq!(read.holds(Goes::Filter), goes(name) == Goes::Filter);
        count += 1;
    }
    assert_eq!(count, 176);
}

#[test]
fn what_can_be_read_of_a_list_counts() {
    let rule = r#"{"allow":false,"id":"11111111-1111-4111-8111-111111111111","path":"/usr/bin/tcpdump"}"#;
    let text = format!(
        r#"{{"inspectionDropRules":[7,"x",3],"inspectionCatalogRules":[1000001,1.5],"captureAccessRules":[{rule},{{"allow":"no"}}],"launchRules":7,"dnsBlockedSuffixes":["a.example",1]}}"#
    );
    let read = settings(&text);
    assert_eq!(value(&read, "inspectionDropRules").unwrap(), "[3,7]");
    assert_eq!(value(&read, "inspectionCatalogRules").unwrap(), "[1000001]");
    assert_eq!(value(&read, "captureAccessRules").unwrap(), format!("[{rule}]"));
    assert_eq!(value(&read, "launchRules").unwrap(), "[]");
    assert_eq!(value(&read, "dnsBlockedSuffixes").unwrap(), r#"["a.example"]"#);
    assert_eq!(read.damaged, ["inspectionDropRules", "inspectionCatalogRules", "captureAccessRules", "launchRules", "dnsBlockedSuffixes"]);
    assert!(read.holds(Goes::Filter) && read.holds(Goes::Endpoint));
}

#[test]
fn the_rates_are_read_field_by_field() {
    let read = settings(r#"{"connectionRates":{"mode":"block","maxConnections":"many","windowSeconds":10,"detectsScans":true}}"#);
    assert_eq!(value(&read, "connectionRates").unwrap(), r#"{"blockMinutes":10,"detectsScans":true,"maxConnections":300,"mode":"block","windowSeconds":10}"#);
    assert_eq!(read.damaged, ["connectionRates"]);
    assert!(!read.holds(Goes::Filter) && !read.holds(Goes::Endpoint));
    let read = settings(r#"{"connectionRates":{"mode":"strict","maxConnections":20}}"#);
    assert_eq!((value(&read, "connectionRates").unwrap().contains(r#""maxConnections":20,"mode":"off""#), read.damaged), (true, vec!["connectionRates"]));
    let read = settings(r#"{"connectionRates":5}"#);
    assert_eq!((value(&read, "connectionRates").unwrap().contains(r#""mode":"off""#), read.damaged), (true, vec!["connectionRates"]));
}

#[test]
fn a_damaged_one_keeps_its_text_until_it_is_set_anew() {
    let text = r#"{"alertTimeout":"soon","inspectionDropRules":[7,"x\/y"],"later":[1.0],"showAlerts":true,"callProfileID":5}"#;
    let read = settings(text);
    let set = |name: &str, value: Value| {
        let mut members = read.values.members().unwrap().to_vec();
        members.retain(|(other, _)| other != name);
        members.push((name.to_owned(), value));
        saved_again(text, &Value::Object(members))
    };
    let same = saved_again(text, &read.values);
    for kept in [r#""alertTimeout":"soon""#, r#""inspectionDropRules":[7,"x\/y"]"#, r#""later":[1.0]"#, r#""callProfileID":5"#] {
        assert!(same.contains(kept), "{same}");
    }
    let changed = set("showAlerts", Value::Bool(false));
    assert!(changed.contains(r#""alertTimeout":"soon""#) && changed.contains(r#""showAlerts":false"#));
    let anew = set("alertTimeout", Value::Whole(60));
    assert!(anew.contains(r#""alertTimeout":60"#) && anew.contains(r#"[7,"x\/y"]"#) && !anew.contains("soon"));
    assert_eq!(settings(&anew).damaged, ["callProfileID", "inspectionDropRules"]);
    assert_eq!(saved_again("{", &read.values), read.values.write_with_slashes());
}

#[test]
fn damage_of_any_kind_stays_with_its_setting() {
    let deep = "[".repeat(300) + &"]".repeat(300);
    let text = format!(r#"{{"later":{deep},"alertTimeout":{deep},"ratesInBits":tru,"inspectionCatalogRevision":x,"showAlerts":false,"showAlerts":7}}"#);
    let read = settings(&text);
    assert_eq!(read.damaged, ["alertTimeout", "ratesInBits", "inspectionCatalogRevision"]);
    assert_eq!((value(&read, "alertTimeout").unwrap(), value(&read, "showAlerts").unwrap()), ("120".to_owned(), "false".to_owned()));
    let again = saved_again(&text, &read.values);
    assert_eq!(again.matches(&deep).count(), 2);
    assert!(again.contains(r#""ratesInBits":tru,"#));
    let read = settings(r#"{"menuBarDisplay":3,"showNetworkSpeed":true}"#);
    assert_eq!(read.damaged, ["menuBarItem"]);
    assert_eq!(read.values.get("menuBarItem").unwrap().get("speed"), Some(&Value::Bool(true)));
}
