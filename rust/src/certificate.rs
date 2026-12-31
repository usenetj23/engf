
use crate::wire::Writer;

const SEQUENCE: u8 = 0x30;
const COMMON_NAME: [u8; 3] = [0x55, 0x04, 0x03];
const ORGANIZATION: [u8; 3] = [0x55, 0x04, 0x0a];

#[derive(Debug, PartialEq, Eq)]
pub struct Certificate {
    subject: Option<String>,
    issuer: Option<String>,
    not_before: Option<i64>,
    not_after: Option<i64>,
}

struct Elements<'a>(&'a [u8]);

impl<'a> Iterator for Elements<'a> {
    type Item = (u8, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        let (&[tag, short], mut rest) = self.0.split_first_chunk()?;
        let mut length = usize::from(short);
        if short & 0x80 != 0 {
            let digits;
            (digits, rest) = rest.split_at_checked(usize::from(short & 0x7f)).filter(|(digits, _)| (1..=4).contains(&digits.len()))?;
            length = digits.iter().fold(0, |sum, digit| sum << 8 | usize::from(*digit));
        }
        let (body, rest) = rest.split_at_checked(length)?;
        self.0 = rest;
        Some((tag, body))
    }
}

impl Certificate {
    pub fn read(der: &[u8]) -> Option<Self> {
        let sequence = |bytes| Elements(bytes).next().filter(|(tag, _)| *tag == SEQUENCE).map(|(_, body)| body);
        let mut fields = Elements(sequence(sequence(der)?)?).peekable();
        fields.next_if(|(tag, _)| *tag == 0xa0);
        let mut fields = fields.skip(2).map(|(_, body)| body);
        let (issuer, validity, subject) = (fields.next()?, fields.next()?, fields.next()?);
        let mut times = Elements(validity);
        let (start, end) = (times.next()?, times.next()?);
        times.next().is_none().then(|| Self { subject: name(subject), issuer: name(issuer), not_before: time(start), not_after: time(end) })
    }

    pub fn write(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.optional_text(self.subject.as_ref());
        w.optional_text(self.issuer.as_ref());
        w.optional(self.not_before, Writer::whole);
        w.optional(self.not_after, Writer::whole);
        w.bytes
    }
}

fn name(sets: &[u8]) -> Option<String> {
    let (mut common, mut organization) = (None, None);
    for (_, pair) in Elements(sets).flat_map(|(_, set)| Elements(set)) {
        let mut parts = Elements(pair);
        let (Some((0x06, kind)), Some(value), None) = (parts.next(), parts.next(), parts.next()) else { continue };
        let place = if kind == COMMON_NAME { &mut common } else if kind == ORGANIZATION { &mut organization } else { continue };
        *place = text(value).or(place.take());
    }
    common.or(organization)
}

fn text((tag, bytes): (u8, &[u8])) -> Option<String> {
    match tag {
        0x0c | 0x13 | 0x14 | 0x16 | 0x1b => Some(String::from_utf8_lossy(bytes).into_owned()),
        0x1e => {
            let units: Vec<u16> = bytes.as_chunks().0.iter().map(|pair| u16::from_be_bytes(*pair)).collect();
            String::from_utf16(&units).ok()
        }
        _ => None,
    }
}

fn time((tag, bytes): (u8, &[u8])) -> Option<i64> {
    let length = match tag {
        0x17 => 12,
        0x18 => 14,
        _ => return None,
    };
    let digits = bytes.get(..length).filter(|digits| digits.iter().all(u8::is_ascii_digit))?;
    let mut numbers = digits.as_chunks::<2>().0.iter().map(|[ten, one]| i64::from(ten & 0x0f).saturating_mul(10).saturating_add(i64::from(one & 0x0f)));
    let first = numbers.next()?;
    let year = if tag == 0x18 {
        first.saturating_mul(100).saturating_add(numbers.next()?)
    } else {
        first.saturating_add(if first >= 50 { 1900 } else { 2000 })
    };
    let mut next = |most| numbers.next().filter(|number| *number <= most);
    let (month, day, hour, minute, second) = (next(12)?, next(31)?, next(23)?, next(59)?, next(60)?);
    if month == 0 || day == 0 {
        return None;
    }
    let of_day = hour.saturating_mul(3600).saturating_add(minute.saturating_mul(60)).saturating_add(second);
    Some(days(year, month, day).saturating_mul(86_400).saturating_add(of_day))
}

pub(crate) fn days(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year.saturating_sub(1) } else { year };
    let months = if month <= 2 { month.saturating_add(9) } else { month.saturating_sub(3) };
    let before = months.saturating_mul(153).saturating_add(2) / 5;
    let leaps = (year / 4).saturating_sub(year / 100).saturating_add(year / 400);
    year.saturating_mul(365).saturating_add(leaps).saturating_add(before).saturating_add(day).saturating_sub(719_469)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn element(tag: u8, body: &[u8]) -> Vec<u8> {
        [&[tag, body.len() as u8][..], body].concat()
    }

    fn named(kind: [u8; 3], tag: u8, value: &[u8]) -> Vec<u8> {
        element(0x31, &element(SEQUENCE, &[element(6, &kind), element(tag, value)].concat()))
    }

    fn certificate(version: &[u8], issuer: &[u8], times: &[Vec<u8>]) -> Vec<u8> {
        let subject = named(COMMON_NAME, 0x1e, &[0, b'z', 1, 0x7c]);
        let fields = [version, &element(2, &[1]), &element(SEQUENCE, &[]), &element(SEQUENCE, issuer), &element(SEQUENCE, &times.concat()), &element(SEQUENCE, &subject)];
        element(SEQUENCE, &element(SEQUENCE, &fields.concat()))
    }

    #[test]
    fn names_and_times() {
        let times = [element(0x17, b"990228235959Z"), element(0x18, b"20360229000000Z")];
        let issuer = [named(COMMON_NAME, 0x0c, b"a"), named(ORGANIZATION, 0x0c, b"Org"), named(COMMON_NAME, 0x05, b"b")].concat();
        let expected = Certificate { subject: Some("zż".into()), issuer: Some("a".into()), not_before: Some(920_246_399), not_after: Some(2_087_856_000) };
        assert_eq!(Certificate::read(&certificate(&element(0xa0, &[2, 1, 2]), &issuer, &times)).as_ref(), Some(&expected));
        assert_eq!(Certificate::read(&certificate(&[], &issuer, &times)), Some(expected));
        let organization = Certificate::read(&certificate(&[], &named(ORGANIZATION, 0x13, b"Org"), &times)).unwrap();
        assert_eq!(organization.issuer.as_deref(), Some("Org"));
        assert_eq!(Certificate::read(&certificate(&[], &issuer, &times[..1])), None);
    }

    #[test]
    fn a_cut_certificate_is_none() {
        let whole = certificate(&[], &[], &[element(0x17, b"990228235959Z"), element(0x17, b"990228235959Z")]);
        assert!((0..whole.len()).all(|length| Certificate::read(&whole[..length]).is_none()));
        assert_eq!(Elements(&[4, 0x85, 0, 0, 0, 0, 1, 7]).next(), None);
        assert_eq!(Elements(&[4, 0x82, 0, 1, 7]).next(), Some((4, &[7][..])));
        assert_eq!(Elements(&[4, 0x80, 0, 0]).next(), None);
    }

    #[test]
    fn days_that_do_not_exist_are_no_time() {
        assert_eq!((days(1970, 1, 1), days(2000, 3, 1), days(2100, 2, 28)), (0, 11_017, 47_540));
        for text in ["261301000000Z", "260100000000Z", "260101240000Z", "2601010000", "26010100000Z"] {
            assert_eq!(time((0x17, text.as_bytes())), None, "{text}");
        }
        assert_eq!(time((0x16, b"260101000000Z")), None);
        assert_eq!((time((0x17, b"500101000000Z")), time((0x17, b"491231235959Z"))), (Some(-631_152_000), Some(2_524_607_999)));
    }
}
