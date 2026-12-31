
use super::Form;
use crate::json::Value;

const UNTIL_2001: f64 = 978_307_200.0;

const LAST_IN_FULL: f64 = 9_007_199_254_740_992.0;
const FIRST_IN_FULL: f64 = 1e-4;

pub fn real(value: &Value) -> Option<f64> {
    match value {
        Value::Whole(number) => Some(*number as f64),
        Value::Raw(text) if !text.starts_with('"') => {
            let digits = text.split(['e', 'E']).next().filter(|digits| !digits.ends_with('.'))?;
            let is_zero = !digits.contains(|c: char| matches!(c, '1'..='9'));
            let Value::Number(number) = Value::read(text.as_bytes())? else { return None };
            (is_zero || number != 0.0).then_some(number)
        }
        _ => None,
    }
}

pub fn exact(value: &Value) -> Option<i128> {
    if let Value::Whole(number) = value {
        return Some(i128::from(*number));
    }
    let number = real(value)?;
    match value {
        Value::Raw(text) if !text.contains(['.', 'e', 'E']) => text.parse().ok(),
        _ => (number.fract() == 0.0 && number.abs() < LAST_IN_FULL).then_some(number as i128),
    }
}

pub fn whole(number: i128) -> Value {
    i64::try_from(number).map_or_else(|_| Value::Raw(number.to_string()), Value::Whole)
}

pub fn date(number: f64, form: Form) -> Option<f64> {
    let date = if form.since_1970 { (number - UNTIL_2001) + UNTIL_2001 } else { number };
    date.is_finite().then_some(date)
}

pub fn written(number: f64) -> Value {
    let size = number.abs();
    let is_in_full = number == 0.0 || (FIRST_IN_FULL..=LAST_IN_FULL).contains(&size);
    let shortest = if is_in_full { number.to_string() } else { format!("{number:e}") };
    let places = shortest.split('e').next().and_then(|digits| digits.split_once('.')).map_or(0, |(_, places)| places.len());
    let even = if is_in_full { format!("{number:.places$}") } else { format!("{number:.places$e}") };
    let text = if even.parse() == Ok(number) { even } else { shortest };
    let text = if is_in_full {
        text
    } else {
        let (digits, exponent) = text.split_once('e').unwrap_or((&text, "0"));
        let (sign, exponent) = exponent.strip_prefix('-').map_or(('+', exponent), |exponent| ('-', exponent));
        format!("{digits}e{sign}{exponent:0>2}")
    };
    Value::read_saved(text.as_bytes()).unwrap_or(Value::Null)
}
