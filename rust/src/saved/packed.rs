
use super::listed::FORM;
use super::{number, read as understood, Field, Model, Need, Shape};
use crate::archives::iso;
use crate::json::Value;
use crate::wire::{Reader, Writer};

const TO_2001: f64 = 978_307_200.0;

pub fn read(model: Model, saved: &str) -> Option<Vec<u8>> {
    let value = understood(model, &Value::read_saved(saved.as_bytes())?, FORM)?;
    let mut w = Writer::default();
    pack(model, &value, &mut w)?;
    Some(w.bytes)
}

pub fn write(model: Model, r: &mut Reader) -> Option<String> {
    unpack(model, r).map(|value| value.write_with_slashes())
}

pub(super) fn pack(model: Model, value: &Value, w: &mut Writer) -> Option<()> {
    model.shape().pack(value, w)
}

pub(super) fn unpack(model: Model, r: &mut Reader) -> Option<Value> {
    let value = model.shape().unpack(r)?;
    understood(model, &value, FORM)
}

impl Field {
    fn may_be_missing(&self) -> bool {
        matches!(self.need, Need::Maybe | Need::Loose)
    }
}

impl Shape {
    fn pack(&self, value: &Value, w: &mut Writer) -> Option<()> {
        match self {
            Shape::Text(_) | Shape::Word(_) | Shape::WordOr(..) => w.text(value.text()?),
            Shape::Flag => w.flag(*value == Value::Bool(true)),
            Shape::Whole(..) => w.whole(value.whole()?),
            Shape::Real | Shape::Date => w.real(number::real(value)?),
            Shape::Stamp => w.real(iso::read(value.text()?)? - TO_2001),
            Shape::List(item) | Shape::Items(item) => {
                w.count(value.list().len());
                return value.list().iter().try_for_each(|value| item.pack(value, w));
            }
            Shape::Map => return pack_named(&super::models::ANY, value, w),
            Shape::Named(item) => return pack_named(item, value, w),
            Shape::Object(fields) | Shape::One(fields) => {
                for field in *fields {
                    let found = value.get(field.name);
                    if field.may_be_missing() {
                        w.flag(found.is_some());
                    }
                    match (found, field.need) {
                        (Some(value), _) => field.shape.pack(value, w)?,
                        (None, Need::Blank(blank)) => field.shape.pack(&Value::read_saved(blank.as_bytes())?, w)?,
                        (None, _) => {}
                    }
                }
            }
            _ => return None,
        }
        Some(())
    }

    fn unpack(&self, r: &mut Reader) -> Option<Value> {
        let text = |r: &mut Reader| std::str::from_utf8(r.bytes()?).ok().map(Value::from);
        let real = |r: &mut Reader| r.f64().filter(|number| number.is_finite());
        Some(match self {
            Shape::Text(_) | Shape::Word(_) | Shape::WordOr(..) => text(r)?,
            Shape::Flag => Value::Bool(r.bool()?),
            Shape::Whole(..) => Value::Whole(r.i64()?),
            Shape::Real | Shape::Date => number::written(real(r)?),
            Shape::Stamp => Value::Text(iso::write(real(r)? + TO_2001)),
            Shape::List(item) | Shape::Items(item) => Value::List(r.list(|r| item.unpack(r))?),
            Shape::Map => unpack_named(&super::models::ANY, r)?,
            Shape::Named(item) => unpack_named(item, r)?,
            Shape::Object(fields) | Shape::One(fields) => {
                let mut members = Vec::with_capacity(fields.len());
                for field in *fields {
                    if !field.may_be_missing() || r.bool()? {
                        members.push((field.name.to_owned(), field.shape.unpack(r)?));
                    }
                }
                Value::Object(members)
            }
            _ => return None,
        })
    }
}

fn pack_named(item: &Shape, value: &Value, w: &mut Writer) -> Option<()> {
    let members = value.members()?;
    w.count(members.len());
    members.iter().try_for_each(|(name, value)| {
        w.text(name);
        item.pack(value, w)
    })
}

fn unpack_named(item: &Shape, r: &mut Reader) -> Option<Value> {
    r.list(|r| Some((std::str::from_utf8(r.bytes()?).ok()?.to_owned(), item.unpack(r)?))).map(Value::Object)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAVED: [(Model, &str); 8] = [
        (Model::Offenses, r#"{"offenses":{"k|a\/b":{"count":3,"entity":"a\/b","firstSeen":1.5,"floorProtected":true,"kind":"k","lastSeen":2}},"policy":{"escalationFactor":2,"lookback":604800,"maxTtlSeconds":604800}}"#),
        (Model::Feedback, r#"{"marks":{"k|e":{"count":1,"entity":"e","firstMarkedAt":0,"kind":"k","lastMarkedAt":-1}},"version":1}"#),
        (Model::Reviews, r#"{"marks":{"finding|x":{"at":7.25,"state":"resolved"}}}"#),
        (Model::Policies, r#"{"beacon":{"block":"day","capture":false,"notify":true,"priority":"critical","webhook":false},"scan":{"block":"none","capture":true,"notify":false,"webhook":true}}"#),
        (Model::LanBaseline, r#"{"records":[{"address":"10.0.0.2","blessed":true,"firstSeen":1,"id":"11111111-1111-4111-8111-111111111111","label":"P","lastSeen":2,"source":"arp"}]}"#),
        (Model::Volumes, r#"{"baselines":{"a":{"mean":0.1,"peak":5,"samples":9,"spread":2}},"lastBucket":60}"#),
        (Model::LaunchItems, r#"{"known":{"\/a.plist":"\/bin\/b"}}"#),
        (Model::CustomRule, r#"{"clauses":[{"field":"remotePort","op":"between","upperValues":["9"],"values":["1"]},{"field":"ja3","op":"equals","values":[]}],"createdAt":"2026-12-30T07:00:00Z","hitCount":2,"id":"11111111-1111-4111-8111-111111111111","isEnabled":false,"lastHitAt":"2001-01-01T00:00:00Z","matchMode":"any","notes":"n","severity":"info","sigmaID":"s","title":"T"}"#),
    ];

    #[test]
    fn what_was_saved_comes_back() {
        for (model, saved) in SAVED {
            let block = read(model, saved).unwrap();
            assert_eq!(write(model, &mut Reader::new(&block)).as_deref(), Some(saved));
            for cut in 0..block.len() {
                assert_eq!(write(model, &mut Reader::new(&block[..cut])), None, "{model:?} {cut}");
            }
        }
    }

    #[test]
    fn a_number_that_is_none_is_not_saved() {
        let (model, saved) = SAVED[2];
        let mut block = read(model, saved).unwrap();
        let place = block.len() - 8;
        block[place..].copy_from_slice(&f64::NAN.to_le_bytes());
        assert_eq!(write(model, &mut Reader::new(&block)), None);
    }

    #[test]
    fn what_a_later_version_added_stays() {
        for (model, saved) in SAVED.into_iter().filter(|(model, _)| *model != Model::CustomRule) {
            let later = Value::read_saved(saved.replace("\"count\"", "\"later\":1.50,\"count\"").replace("\"address\"", "\"later\":{\"a\":1},\"address\"").replace("\"at\"", "\"later\":[1],\"at\"").replace("\"block\"", "\"later\":1,\"block\"").replace("\"mean\"", "\"later\":1,\"mean\"").as_bytes()).unwrap();
            let new = understood(model, &later, FORM).unwrap();
            assert_eq!(new.write_with_slashes(), saved);
            assert_eq!(super::super::keep(model, &later, new, FORM).write_with_slashes(), later.write_with_slashes());
        }
        let later = Value::read_saved(br#"{"a":{"block":"day","notify":true,"webhook":false,"later":1}}"#).unwrap();
        assert_eq!(super::super::keep(Model::Policies, &later, Value::object([]), FORM), Value::object([]));
        let device = |id: u8, more: &str| format!(r#"{{"address":"a","blessed":false,"firstSeen":1,"id":"{id}1111111-1111-4111-8111-111111111111","lastSeen":1{more},"source":"arp"}}"#);
        let list = |items: &[String]| Value::read_saved(format!(r#"{{"records":[{}]}}"#, items.join(",")).as_bytes()).unwrap();
        let kept = super::super::keep(Model::LanBaseline, &list(&[device(1, r#","later":1"#), device(2, "")]), list(&[device(3, ""), device(2, ""), device(1, "")]), FORM);
        assert_eq!(kept, list(&[device(3, ""), device(2, ""), device(1, r#","later":1"#)]));
    }
}
