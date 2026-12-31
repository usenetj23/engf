
const YEAR_1970: f64 = 2_440_588.0;
const GREGORIAN: f64 = 2_299_161.0;
const DAY: f64 = 86_400.0;

pub fn write(seconds: f64) -> String {
    let seconds = seconds.floor();
    let days = (seconds / DAY).floor();
    let clock = seconds - days * DAY;
    let (year, month, day) = date(days + YEAR_1970);
    format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z", (clock / 3600.0).floor(), (clock % 3600.0 / 60.0).floor(), clock % 60.0)
}

pub fn read(text: &str) -> Option<f64> {
    let (date, time) = text.split_once('T')?;
    let [year, month, day] = <[&str; 3]>::try_from(date.split('-').collect::<Vec<_>>()).ok()?;
    let at = time.find(['Z', 'z', '+', '-'])?;
    let (clock, zone) = time.split_at_checked(at)?;
    let (clock, fraction) = clock.split_once('.').map_or((clock, None), |(clock, fraction)| (clock, Some(fraction)));
    let [hour, minute, second] = <[&str; 3]>::try_from(clock.split(':').collect::<Vec<_>>()).ok()?;
    let year = number(year, 4..=6, 0.0..=999_999.0)?;
    let (month, day) = (two(month, 12.0)?, two(day, 31.0)?);
    let days = days(year, month, day);
    if self::date(days) != (year, month, day) {
        return None;
    }
    let fraction = match fraction {
        Some(digits) => number(digits, 1..=18, 0.0..=f64::MAX)? / 10f64.powi(i32::try_from(digits.len()).ok()?),
        None => 0.0,
    };
    let clock = two(hour, 23.0)? * 3600.0 + two(minute, 59.0)? * 60.0 + two(second, 60.0)? + fraction;
    Some((days - YEAR_1970) * DAY + clock - offset(zone)?)
}

fn offset(zone: &str) -> Option<f64> {
    let sign = match zone.get(..1)? {
        "Z" | "z" => return (zone.len() == 1).then_some(0.0),
        "-" => -1.0,
        _ => 1.0,
    };
    let (hours, minutes) = zone.get(1..)?.split_at_checked(2)?;
    let minutes = if minutes.is_empty() { 0.0 } else { two(minutes.strip_prefix(':').unwrap_or(minutes), 59.0)? };
    Some(sign * (two(hours, 23.0)? * 3600.0 + minutes * 60.0))
}

fn two(text: &str, last: f64) -> Option<f64> {
    number(text, 2..=2, 0.0..=last)
}

fn number(text: &str, length: std::ops::RangeInclusive<usize>, range: std::ops::RangeInclusive<f64>) -> Option<f64> {
    let is_number = length.contains(&text.len()) && text.bytes().all(|byte| byte.is_ascii_digit());
    is_number.then(|| text.parse().ok()).flatten().filter(|number| range.contains(number))
}

fn days(year: f64, month: f64, day: f64) -> f64 {
    let late = ((14.0 - month) / 12.0).floor();
    let (y, m) = (year + 4800.0 - late, month + 12.0 * late - 3.0);
    let julian = day + ((153.0 * m + 2.0) / 5.0).floor() + 365.0 * y + (y / 4.0).floor() - 32_083.0;
    let gregorian = julian - (y / 100.0).floor() + (y / 400.0).floor() + 38.0;
    if gregorian >= GREGORIAN { gregorian } else { julian }
}

fn date(number: f64) -> (f64, f64, f64) {
    let leap = if number >= GREGORIAN { (((4.0 * number + 274_277.0) / 146_097.0).floor() * 3.0 / 4.0).floor() - 38.0 } else { 0.0 };
    let e = 4.0 * (number + 1401.0 + leap) + 3.0;
    let h = 5.0 * (e.rem_euclid(1461.0) / 4.0).floor() + 2.0;
    let month = ((h / 153.0).floor() + 2.0) % 12.0 + 1.0;
    ((e / 1461.0).floor() - 4716.0 + ((14.0 - month) / 12.0).floor(), month, (h % 153.0 / 5.0).floor() + 1.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn as_foundation_does() {
        let both = [
            ("1970-01-01T00:00:00Z", 0.0),
            ("2026-12-30T07:00:00Z", 1_798_614_000.0),
            ("2024-02-29T07:00:00Z", 1_709_190_000.0),
            ("0001-01-01T00:00:00Z", -62_135_769_600.0),
            ("0001-01-03T00:00:00Z", -62_135_596_800.0),
            ("0001-01-02T23:59:59Z", -62_135_596_801.0),
            ("0100-01-01T00:00:00Z", -59_011_632_000.0),
            ("1500-02-29T00:00:00Z", -14_825_894_400.0),
            ("1582-10-04T23:59:59Z", -12_219_292_801.0),
            ("1582-10-15T00:00:00Z", -12_219_292_800.0),
            ("10000-01-01T00:00:00Z", 253_402_300_800.0),
            ("33658-09-27T01:46:40Z", 1e12),
        ];
        for (text, seconds) in both {
            assert_eq!((read(text), write(seconds)), (Some(seconds), text.to_owned()));
        }
        for (seconds, text) in [(1.999_999, "1970-01-01T00:00:01Z"), (-0.5, "1969-12-31T23:59:59Z")] {
            assert_eq!(write(seconds), text);
        }
        for zoned in ["2026-12-30T08:00:00+01:00", "2026-12-30T05:30:00-0130", "2026-12-30T08:00:00+01", "2026-12-30T07:00:00.000Z", "2026-12-30T07:00:00z"] {
            assert_eq!(read(zoned), Some(1_798_614_000.0), "{zoned}");
        }
        assert_eq!(read("2026-12-30T07:00:00.5Z"), Some(1_798_614_000.5));
        for none in ["", "T", "2026-12-30", "2026-12-30T07:00:00", "2026-02-29T07:00:00Z", "2026-00-01T00:00:00Z", "2026-13-01T00:00:00Z", "2026-01-32T00:00:00Z",
            "2026-12-30T24:00:00Z", "2026-12-30T07:00Z", "2026-12-30 07:00:00Z", "2026-12-30T07:00:00Zx", "2026-12-30T07:00:00+1", "2026-12-30T07:00:00+01:0é",
            "-0001-01-01T00:00:00Z", "2026-12-30T07:00:00.Z", "٢٠٢٦-12-30T07:00:00Z", "1582-10-10T00:00:00Z"] {
            assert_eq!(read(none), None, "{none}");
        }
    }

    #[test]
    fn every_day_comes_back() {
        for day in -719_164..800_000 {
            let text = write(f64::from(day) * DAY + 3_661.0);
            assert_eq!(read(&text), Some(f64::from(day) * DAY + 3_661.0), "{text}");
        }
        for huge in [f64::MAX, f64::MIN, 1e18, -1e18] {
            assert!(write(huge).len() < 2_000);
        }
    }
}
