
use super::copies::{beside, flush, place, remove_unfinished, CopyFailure};
use super::write::MISMATCH;
use crate::ffi::sqlite::keeper::{Access, Keeper, Trouble};
use crate::ffi::sqlite::statements::*;
use crate::ffi::sqlite::{Bound, Failure, Sql};
use crate::json::Value;
use std::path::Path;
use std::{fs, io};

const COPIES: [Sql; 5] = [COPY_RULE_GROUPS, COPY_RULES, COPY_APP_GROUPS, COPY_PROFILES, COPY_ENTRIES];
const SAME: [Sql; 5] = [SAME_RULE_GROUPS, SAME_RULES, SAME_APP_GROUPS, SAME_PROFILES, SAME_ENTRIES];
const CHANGED: [(Sql, Sql, Sql); 2] = [(LIVE_SETTINGS, COPIED_SETTINGS, COPY_SETTING), (LIVE_BLOCKLISTS, COPIED_BLOCKLISTS, COPY_BLOCKLIST)];

const LEFT_OUT: [&str; 29] = [
    "aiSeenContacts", "blockedTodayStart", "bootTime", "dohList", "evidenceGaps", "flawLists", "flowCountsSince", "flowTrafficSince", "handledCriticalAlerts",
    "handledReactions", "keysCleanup", "lanBaseline", "launchItems", "loginSession", "mcpCleanup", "mcpFingerprints", "mcpUnread", "newApps", "nvd", "offenseLedger",
    "programCountries", "programIndustrial", "programListeners", "recordedFindings", "ruleSubscriptionChecks", "threatIntelCache", "unsavedSetup", "unsentFindings", "volumeBaselines",
];
const SET_ASIDE: &str = ".unreadable";

const SECRETS: [&str; 14] = [
    "aiEndpointURL", "apiKey", "baseURL", "censysToken", "dnsAppResolvers", "dnsUpstreamURL", "exitLookupURL", "openHashToken", "shodanAPIKey",
    "threatIntelAPIKey", "threatIntelBaseURL", "threatIntelParkedKeys", "urlscanAPIKey", "webhookURL",
];
const ADDRESS: &str = "url";

const NO_DATABASE: [i32; 3] = [26, 11, 1];
const CANNOT_OPEN: i32 = 14;
const WRITTEN: i64 = 0x654E_4746;

#[cfg(test)]
thread_local! {
    pub static MEANWHILE: std::cell::RefCell<Option<Box<dyn Fn()>>> = const { std::cell::RefCell::new(None) };
}

pub fn copy_setup(keeper: &mut Keeper, live: &Path, target: &Path) -> Result<(), CopyFailure> {
    copy_checked(keeper, live, target, check)
}

fn has_written(keeper: &Keeper) -> Result<bool, Trouble> {
    let mut mark = 0;
    keeper.with(MARK, &[], |row| mark = row.whole(0))?;
    Ok(mark == WRITTEN)
}

pub(super) fn note_written(keeper: &Keeper) -> Result<(), Trouble> {
    if has_written(keeper)? { Ok(()) } else { keeper.with(SET_MARK, &[], |_| ()) }
}

pub(super) fn copy_checked(keeper: &mut Keeper, live: &Path, target: &Path, check: impl Fn(&Path, &Path) -> Result<(), Trouble>) -> Result<(), CopyFailure> {
    if !has_written(keeper).map_err(CopyFailure::Database)? && !is_copy(target)? {
        #[cfg(test)]
        MEANWHILE.take().iter().for_each(|body| body());
        if let Err(trouble) = keeper.begin() {
            return if is_copy(target)? { Ok(()) } else { Err(CopyFailure::Database(trouble)) };
        }
        let made = match has_written(keeper) {
            Ok(true) => Ok(()),
            Ok(false) => make(live, target, check),
            Err(trouble) => Err(CopyFailure::Database(trouble)),
        };
        let ended = keeper.end(false).map_err(CopyFailure::Database);
        made.and(ended)?;
    }
    remove_unfinished(target);
    Ok(())
}

fn make(live: &Path, target: &Path, check: impl Fn(&Path, &Path) -> Result<(), Trouble>) -> Result<(), CopyFailure> {
    if is_copy(target)? {
        return Ok(());
    }
    beside(target, |copy, parent| {
        fill(copy, live).map_err(CopyFailure::Database)?;
        flush(copy)?;
        check(copy, live).map_err(CopyFailure::Database)?;
        place(copy, target, parent, flush)
    })
}

fn is_copy(target: &Path) -> Result<bool, CopyFailure> {
    match fs::symlink_metadata(target) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.into()),
        Ok(found) if !found.is_file() => return Ok(false),
        Ok(_) => {}
    }
    let read = Keeper::open(target.as_os_str().as_encoded_bytes(), Access::ReadOnly).and_then(|keeper| {
        keeper.with(COPIED_BLOCKLISTS, &[], |_| ())?;
        is_sound(&keeper)
    });
    match read {
        Ok(is_sound) => Ok(is_sound),
        Err(trouble) if NO_DATABASE.contains(&(trouble.failure.0 & 0xff)) => Ok(false),
        Err(trouble) => Err(CopyFailure::Database(trouble)),
    }
}

fn is_sound(keeper: &Keeper) -> Result<bool, Trouble> {
    let mut is_sound = false;
    keeper.with(QUICK_CHECK, &[], |row| is_sound = row.text(0).as_deref() == Some("ok"))?;
    Ok(is_sound)
}

#[derive(PartialEq)]
struct Saved {
    place: i64,
    id: Vec<u8>,
    order: i64,
    is_on: i64,
    value: Vec<u8>,
    is_blob: i64,
}

impl Saved {
    fn kept(self) -> Option<Self> {
        let name = std::str::from_utf8(&self.id).unwrap_or_default();
        if LEFT_OUT.contains(&name.strip_suffix(SET_ASIDE).unwrap_or(name)) {
            return None;
        }
        Some(Self { value: without_secrets(self.value)?, ..self })
    }
}

fn rows(keeper: &Keeper, sql: Sql, kept: impl Fn(Saved) -> Option<Saved>) -> Result<Vec<Saved>, Trouble> {
    let mut found = Vec::new();
    keeper.with(sql, &[], |row| {
        let mut bytes = |column| row.bytes(column).unwrap_or_default().to_vec();
        let (id, value) = (bytes(1), bytes(4));
        found.extend(kept(Saved { place: row.whole(0), id, order: row.whole(2), is_on: row.whole(3), value, is_blob: row.whole(5) }));
    })?;
    Ok(found)
}

fn without_secrets(json: Vec<u8>) -> Option<Vec<u8>> {
    let has = |name: &&str| json.windows(name.len().saturating_add(2)).any(|part| part.strip_prefix(b"\"").and_then(|part| part.strip_suffix(b"\"")) == Some(name.as_bytes()));
    if !SECRETS.iter().chain([&ADDRESS]).any(has) {
        return Some(json);
    }
    Some(blanked(Value::read_saved(&json)?).write_with_slashes().into_bytes())
}

fn blanked(value: Value) -> Value {
    match value {
        Value::Object(members) => Value::Object(members.into_iter().map(|(name, value)| {
            let value = match value {
                value if SECRETS.contains(&name.as_str()) => emptied(value),
                Value::Text(address) if name == ADDRESS => Value::Text(plain(&address)),
                value => blanked(value),
            };
            (name, value)
        }).collect()),
        Value::List(items) => Value::List(items.into_iter().map(blanked).collect()),
        other => other,
    }
}

fn plain(address: &str) -> String {
    let address = address.split(['?', '#']).next().unwrap_or_default();
    let (scheme, rest) = address.split_once("://").map_or(("", address), |(scheme, rest)| (scheme, rest));
    let host = rest.split('/').next().unwrap_or_default();
    let rest = host.rfind('@').and_then(|place| rest.get(place.saturating_add(1)..)).unwrap_or(rest);
    if scheme.is_empty() { rest.to_owned() } else { format!("{scheme}://{rest}") }
}

fn emptied(value: Value) -> Value {
    match value {
        Value::Object(_) => Value::Object(Vec::new()),
        Value::List(_) => Value::List(Vec::new()),
        Value::Null => Value::Null,
        _ => "".into(),
    }
}

fn open(copy: &Path, live: &Path, access: Access) -> Result<Keeper, Trouble> {
    let mut keeper = Keeper::open(copy.as_os_str().as_encoded_bytes(), access)?;
    if access == Access::File {
        keeper.make_tables()?;
    }
    let live = live.to_str().ok_or(Trouble { failure: Failure(CANNOT_OPEN), message: "the path is not text".to_owned() })?;
    keeper.with(ATTACH_LIVE, &[Bound::Text(live)], |_| ())?;
    Ok(keeper)
}

pub(super) fn fill(copy: &Path, live: &Path) -> Result<(), Trouble> {
    open(copy, live, Access::File)?.at_once(|keeper| {
        COPIES.iter().try_for_each(|sql| keeper.with(*sql, &[], |_| ()))?;
        for (from, _, write) in CHANGED {
            for row in rows(keeper, from, Saved::kept)? {
                let values = [Bound::Whole(row.place), Bound::Blob(&row.id), Bound::Whole(row.order), Bound::Whole(row.is_on), Bound::Blob(&row.value), Bound::Whole(row.is_blob)];
                keeper.with(write, &values, |_| ())?;
            }
        }
        Ok(())
    })
}

pub(super) fn check(copy: &Path, live: &Path) -> Result<(), Trouble> {
    open(copy, live, Access::ReadOnly)?.at_once(|keeper| {
        let mut is_same = is_sound(keeper)?;
        for sql in SAME {
            keeper.with(sql, &[], |row| is_same &= row.whole(0) == 1)?;
        }
        for (from, to, _) in CHANGED {
            is_same &= rows(keeper, from, Saved::kept)? == rows(keeper, to, Some)?;
        }
        if is_same { Ok(()) } else { Err(Trouble { failure: Failure(MISMATCH), message: "the copy of the setup is not the same".to_owned() }) }
    })
}
