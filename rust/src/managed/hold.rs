
use crate::wire::Reader;

pub const RELEASE_SECONDS: f64 = 15.0;

pub const RETRY_SECONDS: f64 = 60.0;

pub fn is_retried(refused_at: f64, now: f64) -> bool {
    !(0.0..RETRY_SECONDS).contains(&(now - refused_at))
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Reading {
    Absent,
    Valid,
    Refused,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Next {
    Keep,
    Wait(f64),
    Release,
    Take,
}

pub fn next(is_held: bool, missing_since: Option<f64>, reading: Reading, now: f64) -> Next {
    match reading {
        Reading::Valid => Next::Take,
        Reading::Refused => Next::Keep,
        Reading::Absent if !is_held => Next::Keep,
        Reading::Absent => match missing_since.unwrap_or(now) {
            since if now - since >= RELEASE_SECONDS => Next::Release,
            since => Next::Wait(since),
        },
    }
}

const BOOKKEEPING: [&str; 7] = ["created", "modified", "identifier", "requirement", "default-prompt", "tries", "version"];

#[derive(PartialEq)]
enum Held<'a> {
    Other,
    Text(&'a str),
    Number(f64),
}

pub fn is_sound(definition: &[u8]) -> bool {
    let mut r = Reader::new(definition);
    let held = r.list(|r| {
        let key = std::str::from_utf8(r.bytes()?).ok()?;
        Some((key, match r.u8()? {
            0 => Held::Other,
            1 => Held::Text(std::str::from_utf8(r.bytes()?).ok()?),
            2 => Held::Number(r.f64()?),
            _ => return None,
        }))
    });
    let Some(held) = held.filter(|_| r.is_empty()) else { return false };
    let is_there = |wanted: &str| held.iter().filter(|(key, _)| *key == wanted).count() == 1;
    ["class", "group", "authenticate-user", "timeout"].into_iter().all(is_there)
        && held.iter().all(|(key, value)| match *key {
            "class" => *value == Held::Text("user"),
            "group" => *value == Held::Text("admin"),
            "authenticate-user" => *value == Held::Number(1.0),
            "timeout" | "shared" | "allow-root" | "session-owner" => *value == Held::Number(0.0),
            key => BOOKKEEPING.contains(&key),
        })
}
