
const MAGIC: [u8; 3] = [0x1f, 0x8b, 8];
const FIXED: usize = 10;
const HEADER_CHECK: u8 = 1 << 1;
const EXTRA: u8 = 1 << 2;
const NAME: u8 = 1 << 3;
const COMMENT: u8 = 1 << 4;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fault {
    NotGzip,
    Truncated,
}

pub fn header_length(start: &[u8]) -> Result<usize, Fault> {
    let flags = match start {
        [a, b, c, flags, ..] if [*a, *b, *c] == MAGIC && start.len() >= FIXED => *flags,
        _ => return Err(Fault::NotGzip),
    };
    let mut end = FIXED;
    if flags & EXTRA != 0 {
        let field = start.get(end..end.saturating_add(2)).ok_or(Fault::Truncated)?;
        let length = field.iter().rev().fold(0usize, |sum, byte| sum << 8 | usize::from(*byte));
        end = end.saturating_add(2).saturating_add(length);
    }
    for flag in [NAME, COMMENT] {
        if flags & flag != 0 {
            let rest = start.get(end.min(start.len())..).unwrap_or_default();
            let zero = rest.iter().position(|byte| *byte == 0).ok_or(Fault::Truncated)?;
            end = end.min(start.len()).saturating_add(zero).saturating_add(1);
        }
    }
    if flags & HEADER_CHECK != 0 {
        end = end.saturating_add(2);
    }
    if end > start.len() { Err(Fault::Truncated) } else { Ok(end) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_every_field() {
        let plain = [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
        assert_eq!(header_length(&plain), Ok(10));
        assert_eq!(header_length(&[&plain[..3], &[NAME], &plain[4..], b"a.mmdb\0rest"].concat()), Ok(17));
        assert_eq!(header_length(&[&plain[..3], &[EXTRA, 0, 0, 0, 0, 0, 3, 0x2c, 1], &[0; 300][..]].concat()), Ok(312));
        assert_eq!(header_length(&[&plain[..3], &[NAME | COMMENT | HEADER_CHECK], &plain[4..], b"a\0b\0cc"].concat()), Ok(16));
    }

    #[test]
    fn refuses_what_is_not_a_whole_header() {
        let plain = [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
        assert_eq!(header_length(&plain[..9]), Err(Fault::NotGzip));
        assert_eq!(header_length(&[0x1f, 0x8b, 9, 0, 0, 0, 0, 0, 0, 3]), Err(Fault::NotGzip));
        assert_eq!(header_length(&[&plain[..3], &[NAME], &plain[4..], b"no end"].concat()), Err(Fault::Truncated));
        assert_eq!(header_length(&[&plain[..3], &[EXTRA], &plain[4..], &[1]].concat()), Err(Fault::Truncated));
        assert_eq!(header_length(&[&plain[..3], &[EXTRA], &plain[4..], &[5, 0, 1]].concat()), Err(Fault::Truncated));
        assert_eq!(header_length(&[&plain[..3], &[EXTRA | NAME], &plain[4..], &[9, 0, 0]].concat()), Err(Fault::Truncated));
        assert_eq!(header_length(&[&plain[..3], &[HEADER_CHECK], &plain[4..], &[1]].concat()), Err(Fault::Truncated));
    }
}
