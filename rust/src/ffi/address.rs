
use super::{slice, slice_mut};
use crate::address::{is_host_name, is_shareable_name, Ip, Range, SHAREABLE};

fn text(bytes: &[u8]) -> Option<&str> {
    std::str::from_utf8(bytes).ok()
}

fn put(bytes: &[u8], out: &mut [u8]) -> usize {
    if bytes.len() > out.len() {
        return 0;
    }
    for (place, byte) in out.iter_mut().zip(bytes) {
        *place = *byte;
    }
    bytes.len()
}

#[no_mangle]
pub unsafe extern "C" fn engf_ip_read(text_bytes: *const u8, length: usize, out: *mut u8, capacity: usize) -> usize {
    let (bytes, out) = unsafe { (slice(text_bytes, length), slice_mut(out, capacity)) };
    text(bytes).and_then(Ip::read).map_or(0, |ip| put(ip.bytes(), out))
}

#[no_mangle]
pub unsafe extern "C" fn engf_ip_write(bytes: *const u8, length: usize, out: *mut u8, capacity: usize) -> usize {
    let (bytes, out) = unsafe { (slice(bytes, length), slice_mut(out, capacity)) };
    Ip::from_bytes(bytes).map_or(0, |ip| put(ip.write().as_bytes(), out))
}

#[no_mangle]
pub unsafe extern "C" fn engf_ip_kind(bytes: *const u8, length: usize) -> u8 {
    Ip::from_bytes(unsafe { slice(bytes, length) }).map_or(0, |ip| ip.kind() | if ip.is_shareable() { SHAREABLE } else { 0 })
}

#[no_mangle]
pub unsafe extern "C" fn engf_ip_behind_nat64(bytes: *const u8, length: usize, out: *mut u8, capacity: usize) -> usize {
    let (bytes, out) = unsafe { (slice(bytes, length), slice_mut(out, capacity)) };
    Ip::from_bytes(bytes).and_then(|ip| ip.behind_nat64()).map_or(0, |ip| put(ip.bytes(), out))
}

#[no_mangle]
pub unsafe extern "C" fn engf_ip_range_read(text_bytes: *const u8, length: usize, out: *mut u8, capacity: usize, prefix: *mut u8) -> usize {
    let (bytes, out, prefix) = unsafe { (slice(text_bytes, length), slice_mut(out, capacity), prefix.as_mut()) };
    let Some(range) = text(bytes).and_then(Range::read) else { return 0 };
    if let Some(prefix) = prefix {
        *prefix = range.prefix;
    }
    put(range.network.bytes(), out)
}

#[no_mangle]
pub unsafe extern "C" fn engf_ip_range_contains(network: *const u8, network_length: usize, prefix: u8, address: *const u8, address_length: usize) -> bool {
    let (network, address) = unsafe { (slice(network, network_length), slice(address, address_length)) };
    match (Ip::from_bytes(network), Ip::from_bytes(address)) {
        (Some(network), Some(address)) => Range { network, prefix }.contains(&address),
        _ => false,
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_host_name_is_valid(name: *const u8, length: usize) -> bool {
    is_host_name(unsafe { slice(name, length) })
}

#[no_mangle]
pub unsafe extern "C" fn engf_host_name_is_shareable(name: *const u8, length: usize) -> bool {
    text(unsafe { slice(name, length) }).is_some_and(is_shareable_name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::{c_char, c_int, c_void, CString};

    extern "C" {
        fn inet_pton(family: c_int, text: *const c_char, address: *mut c_void) -> c_int;
        fn inet_ntop(family: c_int, address: *const c_void, out: *mut c_char, size: u32) -> *const c_char;
    }

    const INET: c_int = 2;
    const INET6: c_int = 30;

    fn system_read(text: &str) -> Option<Vec<u8>> {
        if text.contains('\0') {
            return None;
        }
        let trimmed = text.trim_matches(|c| c == ' ' || c == '\t');
        let cut = trimmed.split('\0').next().unwrap_or("");
        let (cut, zoned) = match cut.split_once('%') {
            Some((_, zone)) if zone.contains('%') => return None,
            Some((address, _)) => (address, true),
            None => (cut, false),
        };
        let c = CString::new(cut).unwrap();
        let mut out = [0u8; 16];
        if !zoned && unsafe { inet_pton(INET, c.as_ptr(), out.as_mut_ptr().cast()) } == 1 {
            return Some(out[..4].to_vec());
        }
        if unsafe { inet_pton(INET6, c.as_ptr(), out.as_mut_ptr().cast()) } == 1 {
            if out[..10].iter().all(|b| *b == 0) && out[10..12] == [0xff, 0xff] {
                return Some(out[12..].to_vec());
            }
            return Some(out.to_vec());
        }
        None
    }

    fn system_write(bytes: &[u8]) -> String {
        let mut out = [0 as c_char; 64];
        let family = if bytes.len() == 4 { INET } else { INET6 };
        let written = unsafe { inet_ntop(family, bytes.as_ptr().cast(), out.as_mut_ptr(), 64) };
        assert!(!written.is_null());
        unsafe { std::ffi::CStr::from_ptr(out.as_ptr()) }.to_str().unwrap().to_string()
    }

    struct Random(u64);

    impl Random {
        fn below(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 % n
        }
    }

    #[test]
    fn reads_every_text_as_the_system_does() {
        let alphabet: Vec<char> = "0123456789abcdefABCDEFgx:::::....%% \t\0".chars().collect();
        let pieces = ["::", "ffff:", "1.2.3.4", "255.", "0000", "%en0", "fe80", "::ffff:", "00012", "1:2:3:4:5:6:7:8"];
        let mut random = Random(0x9e37_79b9_7f4a_7c15);
        for round in 0..400_000 {
            let mut text = String::new();
            for _ in 0..random.below(24) {
                if random.below(4) == 0 {
                    text.push_str(pieces[random.below(pieces.len() as u64) as usize]);
                } else {
                    text.push(alphabet[random.below(alphabet.len() as u64) as usize]);
                }
            }
            let ours = Ip::read(&text).map(|ip| ip.bytes().to_vec());
            assert_eq!(ours, system_read(&text), "round {round}: {text:?}");
        }
    }

    #[test]
    fn writes_every_address_as_the_system_does() {
        let mut random = Random(0x2545_f491_4f6c_dd1d);
        for _ in 0..200_000 {
            let wide = random.below(4) > 0;
            let mut bytes = vec![0u8; if wide { 16 } else { 4 }];
            for pair in bytes.chunks_mut(2) {
                let group: u16 = match random.below(6) {
                    0..=2 => 0,
                    3 => 0xffff,
                    4 => random.below(4) as u16,
                    _ => random.below(0x10000) as u16,
                };
                pair.copy_from_slice(&group.to_be_bytes());
            }
            let ip = Ip::from_bytes(&bytes).unwrap();
            assert_eq!(ip.write(), system_write(&bytes), "{bytes:?}");
        }
    }

    #[test]
    fn the_interface_refuses_what_does_not_fit() {
        let mut out = [0u8; 16];
        let text = b"2001:db8::1";
        assert_eq!(unsafe { engf_ip_read(text.as_ptr(), text.len(), out.as_mut_ptr(), 4) }, 0);
        assert_eq!(unsafe { engf_ip_read(text.as_ptr(), text.len(), out.as_mut_ptr(), 16) }, 16);
        let mut room = [0u8; 8];
        assert_eq!(unsafe { engf_ip_write(out.as_ptr(), 16, room.as_mut_ptr(), room.len()) }, 0);
        assert!(!unsafe { engf_ip_range_contains(out.as_ptr(), 16, 0, out.as_ptr(), 4) });
    }
}
