
use crate::pcap::block::Block;
use crate::wire::{Reader, Text};
use std::collections::HashMap;

const DAY: f64 = 86_400.0;
const LEARNING: f64 = 7.0 * DAY;
const LEARNING_DAYS: u32 = 3;
const MOST_USUAL: usize = 12;
const FORGOTTEN: f64 = 180.0 * DAY;

struct Country {
    code: [u8; 2],
    first: f64,
    is_new: bool,
}

struct Program {
    id: Text,
    since: f64,
    day: f64,
    days: u32,
    countries: Vec<Country>,
}

struct Contact<'a> {
    program: &'a [u8],
    code: [u8; 2],
    first: f64,
    last: f64,
}

fn code(r: &mut Reader) -> Option<[u8; 2]> {
    r.bytes()?.try_into().ok()
}

fn time(r: &mut Reader) -> Option<f64> {
    r.f64().filter(|time| time.is_finite())
}

impl Program {
    fn read(r: &mut Reader) -> Option<Self> {
        Some(Self {
            id: r.text()?, since: time(r)?, day: time(r)?, days: r.u32()?,
            countries: r.list(|r| Some(Country { code: code(r)?, first: time(r)?, is_new: r.bool()? }))?,
        })
    }

    fn write(&self, out: &mut Block) {
        out.text(&self.id);
        out.f64(self.since);
        out.f64(self.day);
        out.u32(self.days);
        out.list(&self.countries, |out, country| {
            out.text(country.code);
            out.f64(country.first);
            out.flag(country.is_new);
        });
    }

    fn is_used(&mut self, at: f64) {
        let day = (at / DAY).floor() * DAY;
        if day > self.day {
            self.day = day;
            self.days = self.days.saturating_add(1);
        }
    }

    fn reach(&mut self, contact: &Contact) {
        self.is_used(contact.first);
        if !self.countries.iter().any(|country| country.code == contact.code) {
            let is_learned = contact.first >= self.since + LEARNING && self.days > LEARNING_DAYS;
            let is_new = is_learned && self.countries.len() < MOST_USUAL;
            self.countries.push(Country { code: contact.code, first: contact.first, is_new });
        }
    }
}

pub fn observe(block: &[u8]) -> Option<Block> {
    let mut r = Reader::new(block);
    let now = time(&mut r)?;
    let mut programs = r.list(Program::read)?;
    let mut contacts = r.list(|r| Some(Contact { program: r.bytes()?, code: code(r)?, first: time(r)?, last: time(r)? }))?;
    if !r.is_empty() {
        return None;
    }
    let settle = |at: &mut f64| if crate::due::is_ahead(*at, now) { *at = now };
    contacts.iter_mut().for_each(|contact| [&mut contact.first, &mut contact.last].into_iter().for_each(settle));
    for program in &mut programs {
        settle(&mut program.since);
        if crate::due::is_ahead(program.day, now) {
            program.day = (now / DAY).floor() * DAY;
        }
    }
    contacts.sort_by(|a, b| a.first.total_cmp(&b.first).then(a.code.cmp(&b.code)));
    let mut places: HashMap<Text, usize> = programs.iter().enumerate().map(|(place, program)| (program.id.clone(), place)).collect();
    for contact in &contacts {
        let place = *places.entry(contact.program.into()).or_insert(programs.len());
        if place == programs.len() {
            programs.push(Program { id: contact.program.into(), since: contact.first, day: f64::MIN, days: 0, countries: Vec::new() });
        }
        if let Some(program) = programs.get_mut(place) {
            program.reach(contact);
        }
    }
    for contact in &contacts {
        if let Some(program) = places.get(contact.program).and_then(|place| programs.get_mut(*place)) {
            program.is_used(contact.last);
        }
    }
    programs.retain(|program| program.day >= now - FORGOTTEN);
    let mut out = Block::default();
    out.list(&programs, |out, program| program.write(out));
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::Writer;

    fn input(now: f64, known: &[u8], contacts: &[(&str, f64)]) -> Vec<u8> {
        let mut w = Writer::default();
        w.raw(&(now * DAY).to_le_bytes());
        w.raw(known);
        w.count(contacts.len());
        for (code, day) in contacts {
            w.bytes(b"app");
            w.bytes(code.as_bytes());
            w.raw(&(day * DAY).to_le_bytes());
            w.raw(&(day * DAY).to_le_bytes());
        }
        w.bytes
    }

    fn new_countries(state: &[u8]) -> Vec<String> {
        let programs = Reader::new(state).list(Program::read).unwrap_or_default();
        programs.iter().flat_map(|p| &p.countries).filter(|c| c.is_new).map(|c| String::from_utf8_lossy(&c.code).into_owned()).collect()
    }

    fn after(now: f64, known: &[u8], contacts: &[(&str, f64)]) -> Vec<u8> {
        observe(&input(now, known, contacts)).map(|block| block.bytes().to_vec()).unwrap_or_default()
    }

    const NONE: &[u8] = &[0; 4];

    #[test]
    fn a_country_is_new_only_after_the_program_was_learned() {
        let learned = after(4.0, NONE, &[("DE", 0.0), ("US", 1.0), ("IE", 2.0), ("NL", 3.0)]);
        assert!(new_countries(&learned).is_empty());
        assert!(new_countries(&after(6.9, &learned, &[("VN", 6.9)])).is_empty());
        let found = after(8.0, &learned, &[("VN", 8.0), ("DE", 8.0)]);
        assert_eq!(new_countries(&found), ["VN"]);
        assert_eq!(new_countries(&after(9.0, &found, &[("VN", 9.0)])), ["VN"]);
    }

    #[test]
    fn a_program_learned_before_the_clock_was_set_back_is_learned_anew() {
        let ahead = after(100.0, NONE, &[("DE", 100.0)]);
        let known = [0.0, 1.0, 2.0, 3.0, 4.0].iter().fold(ahead, |known, day| after(*day, &known, &[("DE", *day)]));
        assert_eq!(new_countries(&after(8.0, &known, &[("VN", 8.0)])), ["VN"]);
    }

    #[test]
    fn a_program_used_on_few_days_is_still_learned() {
        let known = after(0.0, NONE, &[("DE", 0.0)]);
        assert!(new_countries(&after(30.0, &known, &[("VN", 30.0)])).is_empty());
    }

    #[test]
    fn a_program_that_goes_everywhere_has_no_new_countries() {
        let codes: Vec<String> = (b'A'..=b'L').map(|letter| format!("A{}", char::from(letter))).collect();
        let contacts: Vec<(&str, f64)> = codes.iter().map(String::as_str).zip((0..12).map(|i| f64::from(i) / 2.0)).collect();
        let known = after(6.0, NONE, &contacts);
        assert!(new_countries(&after(20.0, &known, &[("VN", 20.0)])).is_empty());
    }

    #[test]
    fn quiet_programs_are_forgotten_and_broken_blocks_refused() {
        let known = after(0.0, NONE, &[("DE", 0.0)]);
        assert_eq!(after(200.0, &known, &[]), NONE);
        let whole = input(0.0, NONE, &[("DE", 0.0)]);
        for length in 0..whole.len() {
            assert!(observe(whole.get(..length).unwrap_or_default()).is_none());
        }
        assert!(observe(&input(0.0, NONE, &[("DEU", 0.0)])).is_none());
        assert!(observe(&input(f64::NAN, NONE, &[])).is_none());
    }
}
