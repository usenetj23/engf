
const MARKER: &[u8] = b"\xAB\xCD\xEFMaxMind.com";
const METADATA_REACH: usize = 128 * 1024;
const GAP: usize = 16;
const MAX_DEPTH: u32 = 64;
const MAX_VALUES: usize = 4_096;
const MAX_TEXT: usize = 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fault {
    NoMetadata,
    RecordSize(i64),
    MissingKeys,
    TreeTooLarge,
    TooDeep,
    TooLarge,
    PastEnd,
    TextPastEnd,
    BytesPastEnd,
    DoubleSize,
    UnsignedSize,
    WideSize,
    SignedSize,
    FloatSize,
    KeyNotText,
    UnknownType(i64),
}

pub const TEXT: u32 = 0;
pub const BYTES: u32 = 1;
pub const DOUBLE: u32 = 2;
pub const UNSIGNED: u32 = 3;
pub const SIGNED: u32 = 4;
pub const BOOL: u32 = 5;
pub const MAP: u32 = 6;
pub const ARRAY: u32 = 7;

#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Item {
    pub bits: u64,
    pub size: u32,
    pub kind: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Debug)]
pub struct Head {
    pub build_epoch: f64,
    pub ip_version: i64,
    pub node_count: u64,
    pub record_size: u32,
    pub ipv4_start: u32,
    pub database_type: Item,
    pub description: Item,
    pub has_description: bool,
}

struct Decoder<'a> {
    file: &'a [u8],
    base: usize,
    cursor: usize,
    out: &'a mut [Item],
    count: usize,
    visited: usize,
    text: usize,
}

impl<'a> Decoder<'a> {
    fn new(file: &'a [u8], base: usize, cursor: usize, out: &'a mut [Item]) -> Self {
        Self { file, base, cursor, out, count: 0, visited: 0, text: 0 }
    }

    fn number(&mut self, length: usize) -> Result<u64, Fault> {
        Ok(self.take(length, Fault::PastEnd)?.iter().fold(0, |value, byte| value << 8 | u64::from(*byte)))
    }

    fn take(&mut self, length: usize, fault: Fault) -> Result<&'a [u8], Fault> {
        let end = self.cursor.checked_add(length).ok_or(fault)?;
        let taken = self.file.get(self.cursor..end).ok_or(fault)?;
        self.cursor = end;
        Ok(taken)
    }

    fn length(&mut self, bytes: usize, high: usize, plus: usize) -> Result<usize, Fault> {
        let low = usize::try_from(self.number(bytes)?).map_err(|_| Fault::PastEnd)?;
        Ok((high | low).saturating_add(plus))
    }

    fn put(&mut self, kind: u32, size: usize, bits: u64) -> Result<(), Fault> {
        let size = u32::try_from(size).map_err(|_| Fault::TooLarge)?;
        if let Some(place) = self.out.get_mut(self.count) {
            *place = Item { bits, size, kind };
        }
        self.count = self.count.saturating_add(1);
        Ok(())
    }

    fn text(&mut self, kind: u32, size: usize, fault: Fault) -> Result<(), Fault> {
        let start = self.cursor as u64;
        self.take(size, fault)?;
        self.text = self.text.saturating_add(size);
        if self.text > MAX_TEXT {
            return Err(Fault::TooLarge);
        }
        self.put(kind, size, start)
    }

    fn value(&mut self, depth: u32, as_key: bool) -> Result<(), Fault> {
        if depth >= MAX_DEPTH {
            return Err(Fault::TooDeep);
        }
        if self.visited >= MAX_VALUES {
            return Err(Fault::TooLarge);
        }
        self.visited = self.visited.saturating_add(1);
        let inside = depth.saturating_add(1);

        let control = self.length(1, 0, 0)?;
        let mut kind = control >> 5;
        if kind == 1 {
            let high = control & 7;
            let target = match control >> 3 & 3 {
                0 => self.length(1, high << 8, 0)?,
                1 => self.length(2, high << 16, 2_048)?,
                2 => self.length(3, high << 24, 526_336)?,
                _ => self.length(4, 0, 0)?,
            };
            let after = std::mem::replace(&mut self.cursor, self.base.saturating_add(target));
            self.value(inside, as_key)?;
            self.cursor = after;
            return Ok(());
        }
        if kind == 0 {
            kind = self.length(1, 0, 7)?;
        }
        let size = match control & 0x1f {
            29 => self.length(1, 0, 29)?,
            30 => self.length(2, 0, 285)?,
            31 => self.length(3, 0, 65_821)?,
            size => size,
        };
        let limited = |most: usize, fault: Fault| if size > most { Err(fault) } else { Ok(size) };

        match kind {
            2 => self.text(TEXT, size, Fault::TextPastEnd)?,
            3 if size != 8 => return Err(Fault::DoubleSize),
            3 => {
                let bits = self.number(8)?;
                self.put(DOUBLE, 0, bits)?;
            }
            4 => self.text(BYTES, size, Fault::BytesPastEnd)?,
            5 | 6 | 9 => {
                let value = self.number(limited(8, Fault::UnsignedSize)?)?;
                self.put(UNSIGNED, 0, value)?;
            }
            10 => {
                let value = self.number(limited(16, Fault::WideSize)?)?;
                self.put(UNSIGNED, 0, value)?;
            }
            8 => {
                let value = self.number(limited(4, Fault::SignedSize)?)?;
                let value = i64::from(u32::try_from(value).map_err(|_| Fault::SignedSize)?.cast_signed());
                self.put(SIGNED, 0, value.cast_unsigned())?;
            }
            7 => {
                self.put(MAP, size, 0)?;
                for _ in 0..size {
                    self.value(inside, true)?;
                    self.value(inside, false)?;
                }
            }
            11 => {
                self.put(ARRAY, size, 0)?;
                for _ in 0..size {
                    self.value(inside, false)?;
                }
            }
            14 => self.put(BOOL, 0, u64::from(size != 0))?,
            15 if size != 4 => return Err(Fault::FloatSize),
            15 => {
                let bits = u32::try_from(self.number(4)?).map_err(|_| Fault::FloatSize)?;
                self.put(DOUBLE, 0, f64::from(f32::from_bits(bits)).to_bits())?;
            }
            _ => return Err(Fault::UnknownType(i64::try_from(kind).unwrap_or(i64::MAX))),
        }
        if as_key && kind != 2 { Err(Fault::KeyNotText) } else { Ok(()) }
    }
}

fn after(items: &[Item], at: usize) -> Option<usize> {
    let (mut at, mut open) = (at, 1usize);
    while open > 0 {
        let item = items.get(at)?;
        let inside = match item.kind {
            MAP => (item.size as usize).checked_mul(2)?,
            ARRAY => item.size as usize,
            _ => 0,
        };
        open = open.checked_sub(1)?.checked_add(inside)?;
        at = at.checked_add(1)?;
    }
    Some(at)
}

fn entry<'a>(file: &[u8], items: &'a [Item], key: &[u8]) -> Option<&'a [Item]> {
    let map = items.first().filter(|item| item.kind == MAP)?;
    let (mut at, mut found) = (1usize, None);
    for _ in 0..map.size {
        let value = at.checked_add(1)?;
        if items.get(at).and_then(|item| text(file, item)) == Some(key) {
            found = items.get(value..);
        }
        at = after(items, value)?;
    }
    found
}

fn text<'a>(file: &'a [u8], item: &Item) -> Option<&'a [u8]> {
    let start = usize::try_from(item.bits).ok().filter(|_| item.kind == TEXT)?;
    file.get(start..start.checked_add(item.size as usize)?)
}

#[allow(clippy::cast_precision_loss)]
fn double(items: &[Item]) -> Option<f64> {
    let item = items.first()?;
    match item.kind {
        DOUBLE => Some(f64::from_bits(item.bits)),
        UNSIGNED => Some(item.bits as f64),
        SIGNED => Some(item.bits.cast_signed() as f64),
        _ => None,
    }
}

#[allow(clippy::cast_possible_truncation)]
fn whole(number: f64) -> Option<i64> {
    const LIMIT: f64 = 9_223_372_036_854_775_808.0;
    (number.trunc() == number && (-LIMIT..LIMIT).contains(&number)).then_some(number as i64)
}

impl Head {
    pub fn read(file: &[u8]) -> Result<Self, Fault> {
        let tail_start = file.len().saturating_sub(METADATA_REACH);
        let tail = file.get(tail_start..).unwrap_or(&[]);
        let marker = tail.windows(MARKER.len()).rposition(|window| window == MARKER).ok_or(Fault::NoMetadata)?;
        let start = tail_start.saturating_add(marker).saturating_add(MARKER.len());
        let mut items = vec![Item::default(); MAX_VALUES];
        let mut decoder = Decoder::new(file, start, start, &mut items);
        decoder.value(0, false)?;
        let count = decoder.count;
        items.truncate(count);

        let number = |key: &[u8]| entry(file, &items, key).and_then(double);
        let integer = |key: &[u8]| number(key).and_then(whole).ok_or(Fault::MissingKeys);
        let nodes = usize::try_from(integer(b"node_count")?).ok().filter(|nodes| *nodes <= file.len()).ok_or(Fault::MissingKeys)?;
        let size = integer(b"record_size")?;
        let ip_version = integer(b"ip_version")?;
        let record_size = u32::try_from(size).ok().filter(|size| [24, 28, 32].contains(size)).ok_or(Fault::RecordSize(size))?;
        let words = |value: Option<&[Item]>| value.and_then(<[Item]>::first).filter(|item| item.kind == TEXT).copied();
        let description = words(entry(file, &items, b"description").and_then(|texts| entry(file, texts, b"en")));
        let mut head = Self {
            build_epoch: number(b"build_epoch").unwrap_or(0.0),
            ip_version,
            node_count: nodes as u64,
            record_size,
            ipv4_start: 0,
            database_type: words(entry(file, &items, b"database_type")).unwrap_or_default(),
            description: description.unwrap_or_default(),
            has_description: description.is_some(),
        };
        if head.tree_size().and_then(|tree| tree.checked_add(GAP)).is_none_or(|data| data > file.len()) {
            return Err(Fault::TreeTooLarge);
        }
        if ip_version == 6 {
            head.ipv4_start = head.walk(file, 0, &[0; 12]).ok_or(Fault::TreeTooLarge)?;
        }
        Ok(head)
    }

    fn tree_size(&self) -> Option<usize> {
        usize::try_from(self.node_count).ok()?.checked_mul(self.record_size as usize / 4)
    }

    fn walk(&self, file: &[u8], node: u32, address: &[u8]) -> Option<u32> {
        let mut node = node;
        let width = self.record_size as usize / 4;
        for byte in address {
            for shift in (0..8).rev() {
                if u64::from(node) >= self.node_count {
                    return Some(node);
                }
                let start = (node as usize).checked_mul(width)?;
                node = record(file.get(start..start.checked_add(width)?)?, byte >> shift & 1 == 1)?;
            }
        }
        Some(node)
    }

    pub fn lookup(&self, file: &[u8], address: &[u8], out: &mut [Item]) -> Option<usize> {
        let address = address.strip_prefix(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff]).filter(|rest| rest.len() == 4).unwrap_or(address);
        let start = match address.len() {
            4 => self.ipv4_start,
            16 if self.ip_version == 6 => 0,
            _ => return None,
        };
        let node = u64::from(self.walk(file, start, address)?);
        let offset = usize::try_from(node.checked_sub(self.node_count)?).ok().filter(|offset| *offset >= GAP)?;
        let tree = self.tree_size()?;
        let mut decoder = Decoder::new(file, tree.checked_add(GAP)?, tree.checked_add(offset)?, out);
        decoder.value(0, false).ok()?;
        Some(decoder.count)
    }
}

const USUAL_VALUES: usize = 256;

pub const COUNTRY: u32 = 1;
pub const COUNTRY_NAME: u32 = 1 << 1;
pub const CITY: u32 = 1 << 2;
pub const REGION: u32 = 1 << 3;
pub const COORDINATES: u32 = 1 << 4;
pub const OWNER: u32 = 1 << 5;
pub const OWNER_NUMBER: u32 = 1 << 6;

#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Debug)]
pub struct Place {
    pub country: Item,
    pub country_name: Item,
    pub city: Item,
    pub region: Item,
    pub owner: Item,
    pub latitude: f64,
    pub longitude: f64,
    pub owner_number: f64,
    pub found: u32,
}

fn follow<'a>(file: &[u8], from: Option<&'a [Item]>, keys: &[&[u8]]) -> Option<&'a [Item]> {
    keys.iter().try_fold(from?, |inside, key| entry(file, inside, key))
}

impl Place {
    fn of(file: &[u8], record: &[Item]) -> Self {
        let follow = |from, keys| follow(file, from, keys);
        let words = |at: Option<&[Item]>| at.and_then(<[Item]>::first).filter(|item| item.kind == TEXT).copied();
        let country = entry(file, record, b"country").or_else(|| entry(file, record, b"registered_country"));
        let first_subdivision = entry(file, record, b"subdivisions")
            .filter(|list| list.first().is_some_and(|item| item.kind == ARRAY && item.size > 0))
            .and_then(|list| list.get(1..));
        let latitude = follow(Some(record), &[b"location", b"latitude"]).and_then(double);
        let longitude = follow(Some(record), &[b"location", b"longitude"]).and_then(double);
        let owner_number = entry(file, record, b"autonomous_system_number").and_then(double);

        let texts = [
            (COUNTRY, words(follow(country, &[b"iso_code"]))),
            (COUNTRY_NAME, words(follow(country, &[b"names", b"en"]))),
            (CITY, words(follow(Some(record), &[b"city", b"names", b"en"]))),
            (REGION, words(follow(first_subdivision, &[b"names", b"en"]))),
            (OWNER, words(entry(file, record, b"autonomous_system_organization"))),
        ];
        let found = texts.iter().filter(|(_, text)| text.is_some()).fold(0, |found, (bit, _)| found | bit);
        let [code, name, city, region, owner] = texts.map(|(_, text)| text.unwrap_or_default());
        let mut place = Self { country: code, country_name: name, city, region, owner, found, ..Self::default() };
        if let (Some(latitude), Some(longitude)) = (latitude, longitude) {
            (place.latitude, place.longitude) = (latitude, longitude);
            place.found |= COORDINATES;
        }
        if let Some(number) = owner_number {
            place.owner_number = number;
            place.found |= OWNER_NUMBER;
        }
        place
    }
}

impl Head {
    pub fn place(&self, file: &[u8], address: &[u8]) -> Option<Place> {
        let mut items = vec![Item::default(); USUAL_VALUES];
        let mut count = self.lookup(file, address, &mut items)?;
        if count > items.len() {
            items.resize(count, Item::default());
            count = self.lookup(file, address, &mut items)?;
        }
        Some(Place::of(file, items.get(..count)?))
    }
}

fn record(node: &[u8], right: bool) -> Option<u32> {
    let (high, low) = match *node {
        [a, b, c, d, e, f] => (0, if right { [d, e, f] } else { [a, b, c] }),
        [a, b, c, middle, d, e, f] => if right { (middle & 0x0f, [d, e, f]) } else { (middle >> 4, [a, b, c]) },
        [a, b, c, d, e, f, g, h] => if right { (e, [f, g, h]) } else { (a, [b, c, d]) },
        _ => return None,
    };
    let [a, b, c] = low;
    Some(u32::from_be_bytes([high, a, b, c]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn database(data: &[u8], metadata: &[u8]) -> Vec<u8> {
        [&[0, 0, 17, 0, 0, 17][..], &[0; GAP], data, MARKER, metadata].concat()
    }

    const METADATA: &[u8] = b"\xe4\x4anode_count\xc1\x01\x4brecord_size\xc1\x18\x4aip_version\xc1\x04\x4bbuild_epoch\xc1\x05";

    fn record_of(data: &[u8]) -> Option<Vec<Item>> {
        let file = database(data, METADATA);
        let head = Head::read(&file).unwrap();
        let mut out = vec![Item::default(); MAX_VALUES];
        let count = head.lookup(&file, &[192, 0, 2, 1], &mut out)?;
        assert_eq!(head.lookup(&file, &[192, 0, 2, 1], &mut []), Some(count));
        out.truncate(count);
        Some(out)
    }

    #[test]
    fn reads_a_record_and_follows_pointers() {
        let items = record_of(b"\xe1\x41a\x02\x04\x41b\x20\x01").unwrap();
        let kinds: Vec<(u32, u32)> = items.iter().map(|i| (i.kind, i.size)).collect();
        assert_eq!(kinds, [(MAP, 1), (TEXT, 1), (ARRAY, 2), (TEXT, 1), (TEXT, 1)]);
        assert_eq!(items[4].bits, items[1].bits);
        assert_eq!(record_of(b"\x04\x01\xff\xff\xff\xfe").unwrap()[0].bits, (-2i64).cast_unsigned());
    }

    #[test]
    fn refuses_damage() {
        for data in [&b"\x20\x00"[..], b"\xe1\xc1\x01\x41a", b"\x5f\xff\xff\xff", b"\x00\x06", b"\x67"] {
            assert_eq!(record_of(data), None, "{data:?}");
        }
        let file = database(b"\x41a", METADATA);
        for end in 0..file.len() {
            assert!(Head::read(&file[..end]).is_err(), "{end}");
        }
        let head = Head::read(&file).unwrap();
        for end in 0..=GAP + 6 {
            assert_eq!(head.lookup(&file[..end], &[1, 2, 3, 4], &mut []), None, "{end}");
        }
    }

    #[test]
    fn many_pointers_to_one_long_text_end_the_lookup() {
        let pointers = |count: u16| {
            let mut data = vec![0x1e, 4];
            data.extend((count - 285).to_be_bytes());
            for _ in 0..count {
                data.push(0x38);
                data.extend((u32::from(count) * 5 + 4).to_be_bytes());
            }
            data.extend(b"\x5e\x0e\x83");
            data.resize(data.len() + 4_000, b'x');
            data
        };
        assert_eq!(record_of(&pointers(285)), None);
    }

    #[test]
    fn records_of_all_three_sizes() {
        assert_eq!([false, true].map(|right| record(&[1, 2, 3, 4, 5, 6], right)), [Some(0x01_0203), Some(0x04_0506)]);
        assert_eq!([false, true].map(|right| record(&[1, 2, 3, 0xab, 4, 5, 6], right)), [Some(0x0a01_0203), Some(0x0b04_0506)]);
        assert_eq!([false, true].map(|right| record(&[1, 2, 3, 4, 5, 6, 7, 8], right)), [Some(0x0102_0304), Some(0x0506_0708)]);
    }

    fn text(words: &str) -> Vec<u8> {
        let length = u8::try_from(words.len()).unwrap();
        let control = if length < 29 { vec![0x40 | length] } else { vec![0x40 | 29, length - 29] };
        [&control[..], words.as_bytes()].concat()
    }

    fn map(pairs: &[(&str, Vec<u8>)]) -> Vec<u8> {
        pairs.iter().fold(vec![0xe0 | u8::try_from(pairs.len()).unwrap()], |out, (key, value)| [out, text(key), value.clone()].concat())
    }

    fn place_of(data: &[u8]) -> Option<(Place, Vec<u8>)> {
        let file = database(data, METADATA);
        let head = Head::read(&file).unwrap();
        Some((head.place(&file, &[192, 0, 2, 1])?, file))
    }

    fn words_at(file: &[u8], item: Item) -> &str {
        std::str::from_utf8(text_of(file, &item)).unwrap()
    }

    fn text_of<'a>(file: &'a [u8], item: &Item) -> &'a [u8] {
        super::text(file, item).unwrap()
    }

    #[test]
    fn reads_the_parts_of_a_place() {
        let names = |name: &str| map(&[("names", map(&[("de", text("x")), ("en", text(name))]))]);
        let record = map(&[
            ("country", names("Poland")),
            ("registered_country", map(&[("iso_code", text("DE"))])),
            ("city", names("Gdynia")),
            ("subdivisions", [vec![0x02, 0x04], names("Pomerania"), names("Other")].concat()),
            ("location", map(&[("latitude", [&[0x68][..], &54.5f64.to_be_bytes()].concat()), ("longitude", vec![0xa1, 18])])),
            ("autonomous_system_number", vec![0xa2, 0x30, 0x39]),
            ("autonomous_system_organization", text("Owner")),
        ]);
        let (place, file) = place_of(&record).unwrap();
        assert_eq!(place.found, COUNTRY_NAME | CITY | REGION | COORDINATES | OWNER | OWNER_NUMBER);
        assert_eq!(
            [place.country_name, place.city, place.region, place.owner].map(|item| words_at(&file, item)),
            ["Poland", "Gdynia", "Pomerania", "Owner"]
        );
        assert_eq!((place.latitude, place.longitude, place.owner_number), (54.5, 18.0, 12_345.0));

        let (place, file) = place_of(&map(&[("registered_country", map(&[("iso_code", text("DE"))])), ("location", map(&[("latitude", vec![0xa1, 1])]))])).unwrap();
        assert_eq!(place.found, COUNTRY);
        assert_eq!(words_at(&file, place.country), "DE");
        let (place, file) = place_of(&map(&[("country", map(&[("iso_code", text("AA"))])), ("country", map(&[("iso_code", text("PL"))])), ("city", text("Gdynia")), ("subdivisions", vec![0x00, 0x04])])).unwrap();
        assert_eq!(place.found, COUNTRY);
        assert_eq!(words_at(&file, place.country), "PL");
        assert_eq!(place_of(&text("not a map")).unwrap().0.found, 0);
    }

    #[test]
    fn reads_a_place_larger_than_usual() {
        let mut list = vec![0x1d, 0x04, 251];
        for _ in 0..280 {
            list.extend([0xa1, 1]);
        }
        let (place, file) = place_of(&map(&[("list", list), ("country", map(&[("iso_code", text("PL"))]))])).unwrap();
        assert_eq!(words_at(&file, place.country), "PL");
    }

    #[test]
    fn numbers_no_file_can_have() {
        for number in [f64::NAN, f64::INFINITY, 0.5, 1e300, 9_223_372_036_854_775_808.0] {
            assert_eq!(whole(number), None, "{number}");
        }
        assert_eq!(whole(-9_223_372_036_854_775_808.0), Some(i64::MIN));
    }
}
