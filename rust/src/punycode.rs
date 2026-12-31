
const BASE: u32 = 36;
const T_MIN: u32 = 1;
const T_MAX: u32 = 26;
const SKEW: u32 = 38;
const DAMP: u32 = 700;
const FIRST_BIAS: u32 = 72;
const FIRST_CODE: u32 = 128;
const LONGEST_LABEL: usize = 63;

fn digit(byte: u8) -> Option<u32> {
    match byte {
        b'a'..=b'z' => Some(u32::from(byte.wrapping_sub(b'a'))),
        b'0'..=b'9' => Some(u32::from(byte.wrapping_sub(b'0')).saturating_add(26)),
        _ => None,
    }
}

fn adapt(delta: u32, length: u32, is_first: bool) -> Option<u32> {
    let mut delta = if is_first { delta / DAMP } else { delta / 2 };
    delta = delta.checked_add(delta.checked_div(length)?)?;
    let (range, mut k) = (BASE.checked_sub(T_MIN)?, 0_u32);
    while delta > range.checked_mul(T_MAX)? / 2 {
        delta = delta.checked_div(range)?;
        k = k.checked_add(BASE)?;
    }
    k.checked_add(range.checked_add(1)?.checked_mul(delta)?.checked_div(delta.checked_add(SKEW)?)?)
}

pub fn decode(label: &str) -> Option<String> {
    let label = label.to_ascii_lowercase();
    if label.is_empty() || label.len() > LONGEST_LABEL || !label.is_ascii() {
        return None;
    }
    let (plain, coded) = label.rsplit_once('-').unwrap_or(("", &label));
    let mut letters: Vec<char> = plain.chars().collect();
    let mut digits = coded.bytes().peekable();
    digits.peek()?;
    let (mut code, mut place, mut bias) = (FIRST_CODE, 0_u32, FIRST_BIAS);
    while digits.peek().is_some() {
        let (before, mut weight, mut k) = (place, 1_u32, BASE);
        loop {
            let digit = digit(digits.next()?)?;
            place = place.checked_add(digit.checked_mul(weight)?)?;
            let threshold = k.saturating_sub(bias).clamp(T_MIN, T_MAX);
            if digit < threshold {
                break;
            }
            weight = weight.checked_mul(BASE.checked_sub(threshold)?)?;
            k = k.checked_add(BASE)?;
        }
        let length = u32::try_from(letters.len()).ok()?.checked_add(1)?;
        bias = adapt(place.checked_sub(before)?, length, before == 0)?;
        code = code.checked_add(place.checked_div(length)?)?;
        place = place.checked_rem(length)?;
        letters.insert(usize::try_from(place).ok()?, char::from_u32(code)?);
        place = place.checked_add(1)?;
    }
    Some(letters.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_what_the_standard_says() {
        for (coded, name) in [
            ("bcher-kva", "bücher"), ("BCHER-KVA", "bücher"), ("mnchen-3ya", "münchen"), ("pple-43d", "\u{430}pple"), ("80ak6aa92e", "\u{430}\u{440}\u{440}\u{4CF}\u{435}"),
            ("ihqwcrb4cv8a8dqg056pqjye", "他们为什么不说中文"), ("Proprostnemluvesky-uyb24dma41a", "pročprostěnemluvíčesky"),
            ("n8jok5ay5dzabd5bym9f0cm5685rrjetr6pdxa", "なぜみんな日本語を話してくれないのか"),
        ] {
            assert_eq!(decode(coded).as_deref(), Some(name));
        }
    }

    #[test]
    fn what_is_malformed_gives_nothing() {
        let long = "a".repeat(64);
        assert!(decode(&format!("{}-kva", "a".repeat(59))).is_some() && decode(&format!("{}-kva", "a".repeat(60))).is_none());
        for label in ["", "-", "abc-", "a-!!", "zzzzzzzzzzzz", "ü-kva", "bcher-kv", long.as_str(), "99999999"] {
            assert_eq!(decode(label), None, "{label}");
        }
    }
}
