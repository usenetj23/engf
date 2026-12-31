
use super::number::exact;
use super::settings::{CATALOG, FIGURES, WIDGETS};
use super::Form;
use crate::address::is_host_name;
use crate::dns::normalize;
use crate::json::Value;
use crate::masking::names::is_uuid;

pub fn between(value: Value, low: i64, high: i64) -> Option<Value> {
    let Value::Whole(number) = value else { return None };
    Some(Value::Whole(number.clamp(low, high)))
}

pub fn choice(value: Value, choices: &[i64], other: i64) -> Option<Value> {
    Some(Value::Whole(value.whole().filter(|number| choices.contains(number)).unwrap_or(other)))
}

pub fn revert_seconds(_: &Value, seconds: Value) -> Option<Value> {
    let seconds = seconds.whole()?;
    [300, 120, 60].into_iter().find(|choice| *choice <= seconds).or(Some(30)).map(Value::Whole)
}

pub fn server_scope(text: &str) -> Option<String> {
    if matches!(text, "host" | "domain" | "any" | "subnet" | "localNetwork") {
        return Some(text.to_owned());
    }
    if let Some(name) = text.strip_prefix("within:") {
        let name = normalize(name);
        return (is_host_name(name.as_bytes()) && name.contains('.')).then(|| format!("within:{name}"));
    }
    let id = text.strip_prefix("group:").filter(|id| is_uuid(id))?;
    Some(format!("group:{}", id.to_ascii_uppercase()))
}

pub fn base64(text: &str) -> Option<String> {
    const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if text.len().is_multiple_of(4) && text.bytes().all(|byte| byte == b'=') {
        return Some(if text.is_empty() { String::new() } else { "AA==".to_owned() });
    }
    let letters = text.strip_suffix("==").or_else(|| text.strip_suffix('=')).unwrap_or(text);
    let place = |byte: u8| LETTERS.iter().position(|letter| *letter == byte);
    if !text.len().is_multiple_of(4) || !letters.bytes().all(|byte| place(byte).is_some()) {
        return None;
    }
    let unused = match text.len().saturating_sub(letters.len()) {
        0 => return Some(text.to_owned()),
        1 => 0b11,
        _ => 0b1111,
    };
    let (last, start) = letters.as_bytes().split_last()?;
    let last = LETTERS.get(place(*last)? & !unused)?;
    let padding = text.get(letters.len()..)?;
    Some(format!("{}{}{padding}", letters.get(..start.len())?, char::from(*last)))
}

pub fn widgets(_: &Value, items: Value) -> Option<Value> {
    let mut kept: Vec<Value> = Vec::new();
    for item in items.items()? {
        let figure = item.text_at("figure")?;
        if !kept.iter().any(|kept| kept.text_at("figure") == Some(figure)) {
            kept.push(widget(figure, if figure == "gauges" { "large" } else { item.text_at("size")? }));
        }
    }
    Some(Value::List(kept))
}

fn widget(figure: &str, size: &str) -> Value {
    Value::object([("figure", figure.into()), ("size", size.into())])
}

pub fn sections(_: &Value, items: Value) -> Option<Value> {
    const STANDARD: [(&str, bool); 8] = [
        ("activity", true), ("recentDenials", true), ("figures", true), ("profile", true), ("topApps", false), ("findings", false), ("link", false),
        ("blockedToday", false),
    ];
    let mut kept: Vec<Value> = Vec::new();
    let more = STANDARD.map(|(name, is_on)| Value::object([("isEnabled", Value::Bool(is_on)), ("section", name.into())]));
    for item in items.items()?.iter().chain(&more) {
        if !kept.iter().any(|kept| kept.text_at("section") == item.text_at("section")) {
            kept.push(item.clone());
        }
    }
    Some(Value::List(kept))
}

pub fn earlier(saved: &Value, settings: Value) -> Option<Value> {
    const EARLIER_CATALOG: &str = "[1000001,1000002,1000003,1000004,1000005,1000016,1000020]";
    let Value::Object(mut settings) = settings else { return None };
    let is_set = |name: &str| saved.get(name).is_some_and(|value| *value != Value::Null);
    if !is_set("menuBarItem") {
        let display = saved.get("menuBarDisplay").filter(|_| is_set("menuBarDisplay")).map_or(Some(""), Value::text)?;
        let speed = match saved.get("showNetworkSpeed") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(is_on)) => *is_on,
            Some(_) => return None,
        };
        let style = Value::object([("blocked", Value::Bool(display == "blocked")), ("speed", Value::Bool(speed || display == "rates"))]);
        settings.push(("menuBarItem".to_owned(), super::settings::item_style(&style)?));
    }
    for (name, value) in &mut settings {
        if name == "menuBarWidgets" && *value == Value::read_saved(WIDGETS.as_bytes())? && !saved.get(name).is_some_and(|saved| saved.get("items").is_some_and(|items| items.items().is_some())) {
            let form = Form { since_1970: true, now: 0.0 };
            let tiles = saved.get("menuBarFigures").and_then(Value::items).unwrap_or_default();
            let tiles: Option<Vec<Value>> = tiles.iter().map(|tile| FIGURES.read(tile, form)).collect();
            if let Some([large, one, two]) = tiles.as_deref() {
                let tiles = [(large, "large"), (one, "small"), (two, "small")];
                let items = tiles.iter().map(|(tile, size)| Some(widget(tile.text()?, size))).collect::<Option<_>>()?;
                *value = Value::Object(vec![("items".to_owned(), widgets(saved, Value::List(items))?)]);
            }
        }
        if name == "inspectionCatalogRules" && saved.get("inspectionCatalogRevision").is_none() && value.write() == EARLIER_CATALOG {
            *value = Value::read_saved(CATALOG.as_bytes())?;
        }
    }
    settings.sort_by(|a, b| a.0.cmp(&b.0));
    Some(Value::Object(settings))
}

pub fn is_same(one: Option<&str>, other: Option<&str>) -> bool {
    one == other || one.map(crate::ffi::saved::composed) == other.map(crate::ffi::saved::composed)
}

pub fn numbers(value: Option<&Value>) -> impl Iterator<Item = i128> + '_ {
    value.and_then(Value::items).unwrap_or_default().iter().filter_map(exact)
}
