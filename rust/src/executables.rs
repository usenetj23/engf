
pub const MOST_SLICES: usize = 16;
pub const HEADER_BYTES: usize = 8 + MOST_SLICES * ENTRY;
const ENTRY: usize = 20;
const UNIVERSAL: u32 = 0xcafe_babe;

const CPU_X86_64: u32 = 0x0100_0007;
const CPU_ARM64: u32 = 0x0100_000c;
const X86_ALL: u32 = 3;
const ARM64_ALL: u32 = 0;
const ARM64E: u32 = 2;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Slice {
    pub cpu: u32,
    pub subtype: u32,
    pub offset: u64,
}

fn word(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(bytes.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

pub fn slices(header: &[u8]) -> Vec<Slice> {
    let (Some(UNIVERSAL), Some(count)) = (word(header, 0), word(header, 4)) else { return Vec::new() };
    let count = usize::try_from(count).unwrap_or(usize::MAX);
    if count > MOST_SLICES || header.len() < count.saturating_mul(ENTRY).saturating_add(8) {
        return Vec::new();
    }
    (0..count)
        .filter_map(|index| {
            let at = index.checked_mul(ENTRY)?.checked_add(8)?;
            Some(Slice { cpu: word(header, at)?, subtype: word(header, at.checked_add(4)?)? & 0x00ff_ffff, offset: u64::from(word(header, at.checked_add(8)?)?) })
        })
        .collect()
}

pub fn running(slices: &[Slice], apple_silicon: bool) -> Option<u64> {
    let preferred: &[(u32, u32)] = if apple_silicon { &[(CPU_ARM64, ARM64E), (CPU_ARM64, ARM64_ALL)] } else { &[(CPU_X86_64, X86_ALL)] };
    preferred.iter().find_map(|(cpu, subtype)| slices.iter().find(|slice| slice.cpu == *cpu && slice.subtype == *subtype)).map(|slice| slice.offset)
}

pub fn tile(key: &[u8]) -> u32 {
    let hash = key.iter().fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| (hash ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3));
    #[allow(clippy::cast_precision_loss)]
    let hue = (hash % 360) as f64 / 360.0;
    let (red, green, blue) = from_hsb(hue, 0.62, 0.72);
    let channel = |value: f64| {
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let byte = (value * 255.0) as u32;
        byte.min(255)
    };
    channel(red) << 16 | channel(green) << 8 | channel(blue)
}

fn from_hsb(hue: f64, saturation: f64, brightness: f64) -> (f64, f64, f64) {
    let scaled = hue * 6.0;
    #[allow(clippy::cast_possible_truncation)]
    let sector = scaled as i64;
    #[allow(clippy::cast_precision_loss)]
    let fraction = scaled - sector as f64;
    let low = brightness * (1.0 - saturation);
    let falling = brightness * (1.0 - fraction * saturation);
    let rising = brightness * (1.0 - (1.0 - fraction) * saturation);
    match sector.rem_euclid(6) {
        0 => (brightness, rising, low),
        1 => (falling, brightness, low),
        2 => (low, brightness, rising),
        3 => (low, falling, brightness),
        4 => (rising, low, brightness),
        _ => (brightness, low, falling),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(entries: &[(u32, u32, u32)]) -> Vec<u8> {
        let mut bytes = UNIVERSAL.to_be_bytes().to_vec();
        bytes.extend((entries.len() as u32).to_be_bytes());
        for (cpu, subtype, offset) in entries {
            for word in [*cpu, *subtype, *offset, 0, 0] {
                bytes.extend(word.to_be_bytes());
            }
        }
        bytes
    }

    #[test]
    fn picks_the_slice_that_runs() {
        let file = header(&[(CPU_X86_64, X86_ALL, 0x4000), (CPU_ARM64, 0x8000_0002, 0x8000), (CPU_ARM64, ARM64_ALL, 0xc000)]);
        let found = slices(&file);
        assert_eq!(found.len(), 3);
        assert_eq!(running(&found, true), Some(0x8000));
        assert_eq!(running(&found, false), Some(0x4000));
        assert_eq!(running(&slices(&header(&[(CPU_X86_64, X86_ALL, 1)])), true), None);
    }

    #[test]
    fn refuses_what_is_not_a_universal_header() {
        assert!(slices(&[0xfe, 0xed, 0xfa, 0xcf, 0, 0, 0, 1]).is_empty());
        let mut cut = header(&[(CPU_ARM64, ARM64E, 1), (CPU_ARM64, ARM64_ALL, 2)]);
        cut.truncate(30);
        assert!(slices(&cut).is_empty());
        let mut many = UNIVERSAL.to_be_bytes().to_vec();
        many.extend(17u32.to_be_bytes());
        many.resize(HEADER_BYTES + 100, 0);
        assert!(slices(&many).is_empty());
        assert!(slices(&[]).is_empty());
    }

    #[test]
    fn tiles() {
        assert_eq!(tile(b""), tile(b""));
        assert_ne!(tile(b"com.apple.Safari"), tile(b"com.tinyspeck.slackmacgap"));
        let channels = tile(b"x").to_be_bytes();
        assert_eq!(channels[0], 0);
    }
}
