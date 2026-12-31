
use super::{writing, Trouble};
use crate::ffi::sqlite::keeper::Keeper;
use crate::ffi::sqlite::statements::*;
use crate::ffi::sqlite::Bound;
use crate::json::Value;
use crate::saved::listed::{self, listed, saved_again};
use crate::saved::settings::{Class, SETTINGS};
use crate::saved::{custom_rules, keep, one_by_one, read, Form, Model};

const FORM: Form = Form { since_1970: true, now: 0.0 };

#[derive(Clone, Copy, PartialEq)]
pub enum Move {
    Delete,
    Aside,
    Back,
    Accept,
}

impl Move {
    pub fn numbered(number: u8) -> Option<Move> {
        [Move::Delete, Move::Aside, Move::Back, Move::Accept].get(usize::from(number)).copied()
    }
}

pub fn save_setting(keeper: &mut Keeper, key: &str, value: &str) -> Result<(), Trouble> {
    writing(keeper, |keeper| {
        let mut saved = None;
        if model(key).is_some() {
            keeper.with(SETTING, &[Bound::Text(key)], |row| saved = row.text(0))?;
        }
        let kept = saved.and_then(|saved| kept(model(key)?, &saved, value));
        keeper.with(SAVE_SETTING, &[Bound::Text(key), Bound::Text(kept.as_deref().unwrap_or(value))], |_| ())
    })
}

pub fn move_setting(keeper: &mut Keeper, change: Move, key: &str) -> Result<(), Trouble> {
    let copy = format!("{key}.unreadable");
    let (key, copy) = (Bound::Text(key), Bound::Text(&copy));
    writing(keeper, |keeper| match change {
        Move::Delete => keeper.with(DELETE_SETTING, &[key], |_| ()),
        Move::Aside => keeper.with(COPY_ASIDE, &[key, copy], |_| ()),
        Move::Accept => {
            let mut saved = None;
            keeper.with(SETTING, &[key], |row| saved = row.text(0))?;
            let accepted = saved.as_deref().and_then(one_by_one::accepted);
            accepted.map_or(Ok(()), |text| keeper.with(SAVE_SETTING, &[key, Bound::Text(&text)], |_| ()))
        }
        Move::Back => keeper.with(COPY_ASIDE, &[copy, key], |_| ()).and_then(|()| keeper.with(DELETE_SETTING, &[copy], |_| ())),
    })
}

fn model(key: &str) -> Option<Model> {
    match key {
        "appSettings" => Some(Model::Settings),
        "hostGroups" => Some(Model::HostGroup),
        "portGroups" => Some(Model::PortGroup),
        "schedules" => Some(Model::Schedule),
        "customAlertRules" => Some(Model::CustomRule),
        "detectionPolicies" => Some(Model::Policies),
        "offenseLedger" => Some(Model::Offenses),
        "alertFeedback" => Some(Model::Feedback),
        "findingReviews" => Some(Model::Reviews),
        "lanBaseline" => Some(Model::LanBaseline),
        "volumeBaselines" => Some(Model::Volumes),
        "launchItems" => Some(Model::LaunchItems),
        _ => None,
    }
}

fn kept(model: Model, saved: &str, new: &str) -> Option<String> {
    if model == Model::Settings {
        let new = read(model, &Value::read_saved(new.as_bytes())?, FORM)?;
        let Some(before) = Value::read_saved(saved.as_bytes()).filter(|saved| read(model, saved, FORM).is_some()) else {
            one_by_one::read_settings(saved)?;
            return Some(one_by_one::saved_again(saved, &new)).filter(|text| *text != new.write_with_slashes());
        };
        let Value::Object(mut members) = keep(model, &before, new.clone(), FORM) else { return None };
        for (name, value) in &mut members {
            let is_key = SETTINGS.iter().any(|setting| setting.field.name == name && matches!(setting.class, Class::Key));
            if let Some(new) = new.get(name).filter(|_| is_key) {
                *value = new.clone();
            }
        }
        let kept = Value::Object(members);
        return (kept != new).then(|| kept.write_with_slashes());
    }
    match model {
        Model::CustomRule => return custom_rules::kept(saved, new),
        Model::Policies | Model::Offenses | Model::Feedback | Model::Reviews | Model::LanBaseline | Model::Volumes | Model::LaunchItems => {
            let value = |text: &str| Value::read_saved(text.as_bytes()).and_then(|value| Some((read(model, &value, listed::FORM)?, value)));
            let ((_, before), (new, _)) = (value(saved)?, value(new)?);
            let kept = keep(model, &before, new.clone(), listed::FORM);
            return (kept != new).then(|| kept.write_with_slashes());
        }
        _ => {}
    }
    let whole = |text| listed(model, text).filter(|list| list.refused.is_empty());
    let (_, new) = (whole(saved)?, whole(new)?);
    let kept = saved_again(model, saved, &new.items);
    (kept != saved_again(model, "[]", &new.items)).then_some(kept)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GROUP: &str = r#"{"id":"11111111-1111-4111-8111-111111111111","name":"G"MORE}"#;

    #[test]
    fn a_text_that_loses_nothing_is_saved_as_it_is() {
        for (model, saved, new) in [
            (Model::Settings, r#"{"alertTimeout":40}"#, r#"{ "showAlerts":true, "alertTimeout":50 }"#),
            (Model::Settings, r#"{"menuBarDisplay":"icon","alertTimeout":40}"#, r#"{"alertTimeout":50}"#),
            (Model::Settings, r#"{"alertTimeout":"soon"}"#, r#"{"alertTimeout":50}"#),
            (Model::Settings, "{", r#"{"alertTimeout":50}"#),
            (Model::Settings, r#"{"later":1}"#, "no settings"),
            (Model::Schedule, "[]", "[]"),
            (Model::Schedule, r#"[{"id":1,"later":2}]"#, "[]"),
        ] {
            assert_eq!(kept(model, saved, new), None, "{saved} {new}");
        }
    }

    #[test]
    fn a_damaged_setting_stays_until_it_is_set_anew() {
        let saved = r#"{"alertTimeout":"soon","later":1,"showAlerts":false}"#;
        let default = one_by_one::read_settings(saved).unwrap().values;
        let with = |name: &str, value: Value| {
            let Value::Object(mut members) = default.clone() else { panic!() };
            members.iter_mut().filter(|(other, _)| other == name).for_each(|(_, old)| *old = value.clone());
            Value::Object(members).write()
        };
        let again = kept(Model::Settings, saved, &with("showAlerts", Value::Bool(true))).unwrap();
        assert!(again.contains(r#""alertTimeout":"soon""#) && again.contains(r#""showAlerts":true"#) && again.contains(r#""later":1"#), "{again}");
        let anew = kept(Model::Settings, &again, &with("alertTimeout", Value::Whole(50))).unwrap();
        assert!(anew.contains(r#""alertTimeout":50"#) && anew.contains(r#""later":1"#), "{anew}");
        let accepted = one_by_one::accepted(&again).unwrap();
        let read = one_by_one::read_settings(&accepted).unwrap();
        assert!(read.damaged.is_empty() && read.values.get("alertTimeout") == default.get("alertTimeout") && accepted.contains(r#""later":1"#), "{accepted}");
        assert_eq!((one_by_one::accepted("{"), one_by_one::accepted("[]")), (None, None));
    }

    #[test]
    fn what_a_later_version_saved_stays() {
        let again = kept(Model::Settings, r#"{"alertTimeout":40,"later":{"a":1.50}}"#, r#"{"alertTimeout":50}"#).unwrap();
        assert!(again.contains(r#""alertTimeout":50"#) && again.contains(r#""later":{"a":1.50}"#), "{again}");
        let later = kept(Model::Settings, &again.replacen('{', r#"{"menuBarDisplay":"icon","#, 1), r#"{"alertTimeout":60}"#).unwrap();
        assert_eq!(later, again.replace("\"alertTimeout\":50", "\"alertTimeout\":60"));
        let empty = GROUP.replace("MORE", r#","weekdays":[1],"windows":[]"#);
        let later = empty.replace("\"name\"", "\"later\":1,\"name\"");
        let again = kept(Model::Schedule, &format!("[{later}]"), &format!("[{}]", empty.replace("\"G\"", "\"H\""))).unwrap();
        assert!(again.contains(r#""later":1"#) && again.contains(r#""H""#), "{again}");
        let again = kept(Model::Settings, r#"{"fileProtectionMode":"later","threatIntelParkedKeys":{"a":5}}"#, "{}").unwrap();
        assert!(again.contains(r#""fileProtectionMode":"later""#) && again.contains(r#""threatIntelParkedKeys":{}"#), "{again}");
        assert_eq!(kept(Model::Schedule, &format!("[{later}]"), "[]"), None);
    }
}
