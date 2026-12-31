
const MINUTE: i64 = 60;
const HOUR: i64 = 3_600;
const DAY: i64 = 86_400;
const WEEK: i64 = 604_800;
const MAXIMUM_WINDOWS: usize = 24;
const DAYS: [&str; 7] = ["sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday"];

pub fn seconds(text: &str, most: i64) -> Option<i64> {
    let unit = match text.chars().next_back()? {
        'm' => MINUTE,
        'h' => HOUR,
        'd' => DAY,
        'w' => WEEK,
        _ => return None,
    };
    let count: i64 = text.get(..text.len().checked_sub(1)?)?.parse().ok()?;
    count.checked_mul(unit).filter(|seconds| count > 0 && *seconds <= most)
}

pub fn list(text: &str) -> Vec<&str> {
    let is_space = |letter: char| matches!(letter, '\t' | '\u{200b}') || (letter.is_whitespace() && !letter.is_control() && !matches!(letter, '\u{2028}' | '\u{2029}'));
    text.split(',').map(|part| part.trim_matches(is_space)).filter(|part| !part.is_empty()).collect()
}

pub fn weekdays(text: &str) -> Option<Vec<u8>> {
    let words: Vec<String> = list(text).iter().map(|word| word.to_lowercase()).collect();
    if words.is_empty() || words == ["all"] {
        return Some(Vec::new());
    }
    let mut days: Vec<u8> = words.iter().map(|word| (1..).zip(DAYS).find(|(_, day)| word == day || day.get(..3) == Some(word)).map(|(number, _)| number)).collect::<Option<_>>()?;
    days.sort_unstable();
    days.dedup();
    Some(days)
}

pub fn windows(text: &str) -> Option<Vec<(i64, i64)>> {
    let read = |part: &str| {
        let (start, end) = part.split_once('-')?;
        Some((minutes(start)?, minutes(end)?)).filter(|(start, end)| start != end)
    };
    let windows: Vec<(i64, i64)> = list(text).into_iter().map(read).collect::<Option<_>>()?;
    (windows.len() <= MAXIMUM_WINDOWS).then_some(windows)
}

fn minutes(text: &str) -> Option<i64> {
    let (hour, minute) = text.split_once(':')?;
    if hour.chars().count() > 2 || minute.chars().count() != 2 {
        return None;
    }
    let (hour, minute): (i64, i64) = (hour.parse().ok()?, minute.parse().ok()?);
    if (0..24).contains(&hour) && (0..60).contains(&minute) { hour.checked_mul(60)?.checked_add(minute) } else { None }
}
