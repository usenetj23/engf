
use super::ordered::ordered;
use super::Model;
use crate::ffi::saved::composed;
use crate::json::Value;
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Kind {
    Rule,
    Group,
    Section,
    AppGroup,
    HostGroup,
    PortGroup,
    Schedule,
    Profile,
    Blocklist,
    Settings,
}

impl Kind {
    pub const ALL: [Kind; 10] = [
        Kind::Rule, Kind::Group, Kind::Section, Kind::AppGroup, Kind::HostGroup, Kind::PortGroup, Kind::Schedule, Kind::Profile, Kind::Blocklist, Kind::Settings,
    ];

    pub fn numbered(number: u8) -> Option<Kind> {
        Kind::ALL.get(usize::from(number)).copied()
    }

    fn model(self) -> Option<Model> {
        Some(match self {
            Kind::Rule => Model::Rule,
            Kind::Group => Model::RuleGroup,
            Kind::Section => return None,
            Kind::AppGroup => Model::AppGroup,
            Kind::HostGroup => Model::HostGroup,
            Kind::PortGroup => Model::PortGroup,
            Kind::Schedule => Model::Schedule,
            Kind::Profile => Model::Profile,
            Kind::Blocklist => Model::Blocklist,
            Kind::Settings => Model::Settings,
        })
    }

    pub fn harmless(self) -> &'static [&'static str] {
        match self {
            Kind::Rule => &[
                "notes",
                "lastMatchedAt", "matchCount",
                "modifiedAt",
                "sortOrder",
                "sectionScheduleID",
            ],
            Kind::Group => &["color"],
            Kind::Section => &["color", "isCollapsed"],
            Kind::AppGroup => &["category"],
            Kind::HostGroup | Kind::PortGroup | Kind::Schedule => &[],
            Kind::Profile => &["symbolName"],
            Kind::Blocklist => &[
                "summary",
                "blockedToday", "lastError", "heldUpdateCount", "skippedLines",
                "updatedAt",
                "checkedAt", "etag", "lastModified",
            ],
            Kind::Settings => &[
                "appNotes",
                "menuBarItem", "menuBarSections", "menuBarWidgets",
                "hasCompletedOnboarding",
            ],
        }
    }
}

fn in_order(kind: Kind, item: &Value) -> Value {
    let Some(model) = kind.model() else {
        let members = item.members().unwrap_or_default().iter().map(|(name, value)| match (name.as_str(), value) {
            ("members" | "groups" | "excluded", Value::List(ids)) => {
                let ids: BTreeSet<&str> = ids.iter().filter_map(Value::text).collect();
                (name.clone(), Value::texts(ids))
            }
            _ => (name.clone(), value.clone()),
        });
        return Value::Object(members.collect());
    };
    ordered(model, item)
}

pub fn is_same_value(one: Option<&Value>, other: Option<&Value>) -> bool {
    let present = |value: Option<&'_ Value>| value.filter(|value| **value != Value::Null).cloned();
    let (one, other) = (present(one), present(other));
    one == other || matches!((one, other), (Some(one), Some(other)) if composed(&one.write()) == composed(&other.write()))
}

pub fn differing(kind: Kind, old: &Value, new: &Value) -> Vec<String> {
    let (old, new) = (in_order(kind, old), in_order(kind, new));
    let names: BTreeSet<&str> = [&old, &new].iter().flat_map(|item| item.members().unwrap_or_default()).map(|(name, _)| name.as_str()).collect();
    names.into_iter().filter(|name| !kind.harmless().contains(name) && !is_same_value(old.get(name), new.get(name))).map(str::to_owned).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(kind: Kind, old: &str, new: &str) -> Vec<String> {
        let [old, new] = [old, new].map(|text| Value::read_saved(text.as_bytes()).unwrap());
        assert_eq!(differing(kind, &old, &old), Vec::<String>::new());
        assert_eq!(differing(kind, &old, &new), differing(kind, &new, &old));
        differing(kind, &old, &new)
    }

    #[test]
    fn only_these_differ_without_a_word() {
        let harmless: Vec<String> = Kind::ALL.iter().flat_map(|kind| kind.harmless().iter().map(move |name| format!("{kind:?}.{name}"))).collect();
        assert_eq!(harmless, [
            "Rule.notes", "Rule.lastMatchedAt", "Rule.matchCount", "Rule.modifiedAt", "Rule.sortOrder", "Rule.sectionScheduleID", "Group.color", "Section.color", "Section.isCollapsed",
            "AppGroup.category", "Profile.symbolName", "Blocklist.summary", "Blocklist.blockedToday", "Blocklist.lastError", "Blocklist.heldUpdateCount", "Blocklist.skippedLines",
            "Blocklist.updatedAt", "Blocklist.checkedAt", "Blocklist.etag", "Blocklist.lastModified", "Settings.appNotes", "Settings.menuBarItem", "Settings.menuBarSections",
            "Settings.menuBarWidgets", "Settings.hasCompletedOnboarding",
        ]);
        for kind in Kind::ALL {
            for name in kind.harmless() {
                assert_eq!(found(kind, &format!(r#"{{"{name}":1}}"#), "{}"), Vec::<String>::new());
            }
        }
        assert_eq!((found(Kind::Group, r#"{"notes":1}"#, "{}"), found(Kind::Rule, r#"{"color":1}"#, "{}")), (vec!["notes".into()], vec!["color".into()]));
    }

    #[test]
    fn every_other_field_is_named() {
        for kind in Kind::ALL {
            assert_eq!(found(kind, r#"{"name":"a","soon":1}"#, r#"{"name":"b","soon":2}"#), ["name", "soon"], "{kind:?}");
            assert_eq!(found(kind, r#"{"soon":1}"#, "{}"), ["soon"], "{kind:?}");
            assert_eq!(found(kind, r#"{"soon":false}"#, r#"{"soon":null}"#), ["soon"], "{kind:?}");
            assert_eq!(found(kind, r#"{"soon":null}"#, "{}"), Vec::<String>::new(), "{kind:?}");
        }
    }

    #[test]
    fn a_set_has_no_order_and_a_list_has_one() {
        for name in ["enabledGroupIDs", "enabledBlocklistIDs"] {
            assert_eq!(found(Kind::Profile, &format!(r#"{{"{name}":["a","b"]}}"#), &format!(r#"{{"{name}":["b","a"]}}"#)), Vec::<String>::new());
            assert_eq!(found(Kind::Profile, &format!(r#"{{"{name}":["a","b"]}}"#), &format!(r#"{{"{name}":["a"]}}"#)), [name]);
        }
        for name in ["members", "groups", "excluded"] {
            assert_eq!(found(Kind::Section, &format!(r#"{{"{name}":["a","b"]}}"#), &format!(r#"{{"{name}":["b","a"]}}"#)), Vec::<String>::new());
            assert_eq!(found(Kind::Section, &format!(r#"{{"{name}":["a","b"]}}"#), &format!(r#"{{"{name}":["b","c"]}}"#)), [name]);
        }
        assert_eq!(found(Kind::Schedule, r#"{"weekdays":[1,2]}"#, r#"{"weekdays":[2,1]}"#), Vec::<String>::new());
        assert_eq!(found(Kind::Profile, r#"{"wifiNetworks":["a","b"]}"#, r#"{"wifiNetworks":["b","a"]}"#), ["wifiNetworks"]);
        assert_eq!(found(Kind::Profile, "{\"name\":\"\u{17c}\"}", "{\"name\":\"z\u{307}\"}"), Vec::<String>::new());
    }
}
