
pub const ALLOW: u8 = 0;
pub const ASK: u8 = 1;
pub const BLOCK: u8 = 2;

const PROGRAM_HOSTILE: u32 = 1;
const PROGRAM_UNSIGNED: u32 = 1 << 1;
const PROGRAM_SUSPICIOUS: u32 = 1 << 2;

const MALICIOUS: u32 = 1;
const LISTED: u32 = 1 << 1;
const TRACKER: u32 = 1 << 2;
const TELEMETRY: u32 = 1 << 3;
const SUSPICIOUS: u32 = 1 << 4;
const FINDING: u32 = 1 << 5;
const NAMELESS: u32 = 1 << 6;
const PLAINTEXT: u32 = 1 << 7;
const INCOMING: u32 = 1 << 8;
const WATCHED_COUNTRY: u32 = 1 << 9;
const LOCAL: u32 = 1 << 10;

pub fn advise(program: u32, server: u32) -> u8 {
    if program & PROGRAM_HOSTILE != 0 || server & (MALICIOUS | LISTED | TRACKER | TELEMETRY) != 0 {
        return BLOCK;
    }
    let excused = if server & LOCAL != 0 { NAMELESS | PLAINTEXT } else { 0 };
    let doubts = (SUSPICIOUS | FINDING | NAMELESS | PLAINTEXT | INCOMING | WATCHED_COUNTRY) & !excused;
    if program & (PROGRAM_UNSIGNED | PROGRAM_SUSPICIOUS) != 0 || server & doubts != 0 {
        return ASK;
    }
    ALLOW
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_vouched_program_keeps_its_named_servers() {
        assert_eq!(advise(0, 0), ALLOW);
        assert_eq!(advise(0, LOCAL | NAMELESS | PLAINTEXT), ALLOW);
    }

    #[test]
    fn what_is_known_to_be_bad_or_unneeded_is_blocked_for_every_program() {
        for server in [MALICIOUS, LISTED, TRACKER, TELEMETRY, TRACKER | LOCAL] {
            assert_eq!(advise(0, server), BLOCK);
            assert_eq!(advise(PROGRAM_UNSIGNED, server), BLOCK);
        }
        assert_eq!(advise(PROGRAM_HOSTILE, 0), BLOCK);
    }

    #[test]
    fn a_doubt_about_either_side_asks() {
        for server in [SUSPICIOUS, FINDING, NAMELESS, PLAINTEXT, INCOMING, WATCHED_COUNTRY, LOCAL | FINDING, LOCAL | INCOMING] {
            assert_eq!(advise(0, server), ASK);
        }
        assert_eq!(advise(PROGRAM_UNSIGNED, 0), ASK);
        assert_eq!(advise(PROGRAM_SUSPICIOUS, LOCAL), ASK);
    }
}
