
pub const HEADER: usize = 92;
const VERSION: u8 = 5;
const GET: u8 = 4;
const FLAGS: i32 = 0x1 | 0x2 | 0x4 | 0x800;
const ADDRESSES: i32 = 0x1 | 0x10;
const INET: u8 = 2;
const INET6: u8 = 30;
const LINK: u8 = 18;
const LINK_LENGTH: u8 = 20;

pub fn request(address: &[u8], pid: i32, sequence: i32) -> Option<Vec<u8>> {
    let mut destination = match address.len() {
        4 => {
            let mut v4 = vec![16, INET, 0, 0];
            v4.extend_from_slice(address);
            v4.resize(16, 0);
            v4
        }
        16 => {
            let mut v6 = vec![28, INET6, 0, 0, 0, 0, 0, 0];
            v6.extend_from_slice(address);
            v6.resize(28, 0);
            v6
        }
        _ => return None,
    };
    let mut link = vec![0u8; usize::from(LINK_LENGTH)];
    if let Some(head) = link.get_mut(..2) {
        head.copy_from_slice(&[LINK_LENGTH, LINK]);
    }
    let length = u16::try_from(HEADER.checked_add(destination.len())?.checked_add(link.len())?).ok()?;
    let mut message = vec![0u8; HEADER];
    let mut put = |at: usize, bytes: &[u8]| message.get_mut(at..at.saturating_add(bytes.len())).map(|place| place.copy_from_slice(bytes));
    put(0, &length.to_ne_bytes())?;
    put(2, &[VERSION, GET])?;
    put(8, &FLAGS.to_ne_bytes())?;
    put(12, &ADDRESSES.to_ne_bytes())?;
    put(16, &pid.to_ne_bytes())?;
    put(20, &sequence.to_ne_bytes())?;
    message.append(&mut destination);
    message.append(&mut link);
    Some(message)
}

#[derive(PartialEq, Eq, Debug)]
pub enum Answer {
    Other,
    Route(Option<u32>),
}

pub fn answer(message: &[u8], pid: i32, sequence: i32) -> Option<Answer> {
    if message.len() < HEADER {
        return None;
    }
    let i32_at = |at: usize| message.get(at..at.checked_add(4)?).and_then(|bytes| bytes.try_into().ok()).map(i32::from_ne_bytes);
    let index = message.get(4..6).and_then(|bytes| bytes.try_into().ok()).map(u16::from_ne_bytes)?;
    if i32_at(16)? != pid || i32_at(20)? != sequence || message.get(3) != Some(&GET) {
        return Some(Answer::Other);
    }
    Some(Answer::Route((i32_at(24)? == 0 && index > 0).then_some(u32::from(index))))
}

pub fn prefix_length(mask: &[u8]) -> Option<u32> {
    let ones: u32 = mask.iter().map(|byte| byte.count_ones()).sum();
    let leading = mask.iter().position(|byte| *byte != 0xff).unwrap_or(mask.len());
    let is_contiguous = mask.iter().skip(leading).enumerate().all(|(index, byte)| if index == 0 { byte.leading_ones() == byte.count_ones() } else { *byte == 0 });
    is_contiguous.then_some(ones)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_question_and_its_answer() {
        let question = request(&[192, 0, 2, 1], 77, 9).unwrap();
        assert_eq!(question.len(), HEADER + 16 + 20);
        assert_eq!(&question[..4], &(128u16).to_ne_bytes().iter().copied().chain([5, 4]).collect::<Vec<u8>>()[..]);
        assert_eq!(&question[HEADER..HEADER + 8], &[16, 2, 0, 0, 192, 0, 2, 1]);
        assert_eq!(request(&[0; 16], 1, 1).unwrap().len(), HEADER + 28 + 20);
        assert_eq!(request(&[0; 5], 1, 1), None);

        let mut reply = question.clone();
        reply[4..6].copy_from_slice(&7u16.to_ne_bytes());
        assert_eq!(answer(&reply, 77, 9), Some(Answer::Route(Some(7))));
        assert_eq!(answer(&reply, 77, 10), Some(Answer::Other));
        reply[24..28].copy_from_slice(&3i32.to_ne_bytes());
        assert_eq!(answer(&reply, 77, 9), Some(Answer::Route(None)));
        assert_eq!(answer(&reply[..HEADER - 1], 77, 9), None);
    }

    #[test]
    fn netmasks() {
        assert_eq!(prefix_length(&[255, 255, 255, 0]), Some(24));
        assert_eq!(prefix_length(&[255, 255, 254, 0]), Some(23));
        assert_eq!(prefix_length(&[0, 0, 0, 0]), Some(0));
        assert_eq!(prefix_length(&[255, 0, 255, 0]), None);
        assert_eq!(prefix_length(&[255, 253, 0, 0]), None);
        assert_eq!(prefix_length(&[0xff; 16]), Some(128));
        assert_eq!(prefix_length(&[]), Some(0));
    }
}
