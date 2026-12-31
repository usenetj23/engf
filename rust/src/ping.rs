
const REQUEST: u8 = 8;
const REPLY: u8 = 0;
const MARK: [u8; 8] = *b"eNGFping";

pub fn checksum(bytes: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for pair in bytes.chunks(2) {
        let word = u16::from_be_bytes([pair.first().copied().unwrap_or(0), pair.get(1).copied().unwrap_or(0)]);
        sum = sum.wrapping_add(u32::from(word));
        sum = (sum & 0xffff).wrapping_add(sum >> 16);
    }
    let [_, _, high, low] = sum.to_be_bytes();
    !u16::from_be_bytes([high, low])
}

pub fn request(session: u16, sequence: u16, is_marked: bool) -> Vec<u8> {
    let (session, sequence) = (session.to_be_bytes(), sequence.to_be_bytes());
    let packet = |checksum: u16| {
        let head = [[REQUEST, 0], checksum.to_be_bytes(), session, sequence].concat();
        if is_marked { [&head[..], &MARK, &session].concat() } else { head }
    };
    packet(checksum(&packet(0)))
}

pub fn message(datagram: &[u8]) -> Option<&[u8]> {
    match datagram.first() {
        Some(first) if first >> 4 == 4 => datagram.get(usize::from(first & 0x0f).saturating_mul(4)..),
        _ => Some(datagram),
    }
}

pub fn reply(datagram: &[u8], session: u16) -> Option<u16> {
    let [kind, code, _, _, _, _, n0, n1, payload @ ..] = message(datagram)? else { return None };
    let [s0, s1, ..] = payload.strip_prefix(&MARK)? else { return None };
    (*kind == REPLY && *code == 0 && u16::from_be_bytes([*s0, *s1]) == session).then(|| u16::from_be_bytes([*n0, *n1]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_carries_a_checksum_that_adds_up() {
        let packet = request(0xabcd, 7, true);
        assert_eq!(checksum(&packet), 0);
        assert_eq!((packet[0], &packet[4..8], &packet[8..16]), (8, &[0xab, 0xcd, 0, 7][..], &b"eNGFping"[..]));
        assert_eq!(checksum(&[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7]), !0xddf2);
        assert_eq!(checksum(&[1]), !0x0100);
        assert_eq!(checksum(&[0, 1, 0xf2, 3, 0xf4, 0xf5, 0xf6, 0xf7]), 0x220d);
        let bare = request(0x654e, 1, false);
        assert_eq!((bare.len(), checksum(&bare)), (8, 0));
    }

    #[test]
    fn only_the_answer_to_this_session_counts() {
        let mut answer = request(9, 300, true);
        assert_eq!(reply(&answer, 9), None);
        answer[0] = 0;
        assert_eq!((reply(&answer, 9), reply(&answer, 8), reply(&answer, 7)), (Some(300), None, None));
        let mut behind = vec![0x45; 20];
        behind.extend_from_slice(&answer);
        assert_eq!(reply(&behind, 9), Some(300));
        assert_eq!(reply(&answer[..17], 9), None);
        assert_eq!(reply(&[0x4f; 20], 9), None);
        assert_eq!(reply(&[], 9), None);
        answer[1] = 1;
        assert_eq!(reply(&answer, 9), None);
    }
}
