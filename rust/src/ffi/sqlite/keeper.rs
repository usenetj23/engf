
#[cfg(test)]
mod tests;

use super::migrations::STEPS;
use super::statements::*;
use super::{sqlite3_errmsg, sqlite3_errstr, Bound, Connection, Database, Failure, Sql, ABORT};
use std::ffi::{c_char, c_int, CStr};
use std::time::{Duration, Instant};

const BUSY: c_int = 5;
const PATIENCE: Duration = Duration::from_millis(super::PATIENCE_MS.unsigned_abs() as u64);
const PAUSE: Duration = Duration::from_millis(10);

#[derive(Clone, Copy, PartialEq)]
pub enum Access {
    Memory,
    File,
    ReadOnly,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Trouble {
    pub failure: Failure,
    pub message: String,
}

pub struct Keeper {
    database: Database,
    access: Access,
    depth: u32,
}

impl Keeper {
    pub fn open(path: &[u8], access: Access) -> Result<Self, Trouble> {
        let database = Database::open_for(path, access).map_err(|failure| Trouble { failure, message: words(failure) })?;
        Ok(Self { database, access, depth: 0 })
    }

    pub fn prepare(&mut self, version: usize) -> Result<bool, Trouble> {
        self.prepare_with(version, |keeper| keeper.patiently(Self::ask_for_log))
    }

    fn prepare_with(&mut self, version: usize, ask_for_log: impl Fn(&Self) -> Result<bool, Trouble>) -> Result<bool, Trouble> {
        let mut has_log = false;
        if self.access == Access::File {
            has_log = ask_for_log(self)?;
            self.run(synchronous(has_log))?;
            self.run(LOG_LIMIT)?;
        }
        self.run(FOREIGN_KEYS)?;
        self.migrate(version)?;
        Ok(has_log)
    }

    fn ask_for_log(&self) -> Result<bool, Trouble> {
        let mut has_log = false;
        self.each(WRITE_AHEAD_LOG, |row| has_log = row.text(0).is_some_and(|mode| mode.eq_ignore_ascii_case("wal")))?;
        Ok(has_log)
    }

    fn patiently<T>(&self, body: impl Fn(&Self) -> Result<T, Trouble>) -> Result<T, Trouble> {
        let start = Instant::now();
        loop {
            match body(self) {
                Err(trouble) if trouble.failure.0 == BUSY && start.elapsed() < PATIENCE => std::thread::sleep(PAUSE),
                done => return done,
            }
        }
    }

    fn migrate(&mut self, version: usize) -> Result<(), Trouble> {
        let steps = STEPS.get(..version).unwrap_or(&STEPS);
        while self.version()? < steps.len() {
            self.begin()?;
            let done = self.version().and_then(|made| steps.get(made).map_or(Ok(()), |step| step.iter().try_for_each(|sql| self.run(*sql))));
            let ended = self.end(done.is_ok());
            done.and(ended)?;
        }
        Ok(())
    }

    pub fn version(&self) -> Result<usize, Trouble> {
        let mut version = 0;
        self.each(VERSION, |row| version = row.whole(0))?;
        Ok(usize::try_from(version).unwrap_or(0))
    }

    pub fn begin(&mut self) -> Result<(), Trouble> {
        if self.is_lost() {
            return Err(lost());
        }
        let sql = if self.depth > 0 { SAVEPOINT } else { BEGIN_TO_WRITE };
        self.run(sql)?;
        self.depth = self.depth.saturating_add(1);
        Ok(())
    }

    pub fn end(&mut self, keeps: bool) -> Result<(), Trouble> {
        let is_inner = self.depth > 1;
        let kept = match keeps {
            true if self.is_lost() => Err(lost()),
            true => self.run(if is_inner { RELEASE } else { COMMIT }),
            false => Ok(()),
        };
        let ended = if keeps && kept.is_ok() {
            Ok(())
        } else if is_inner {
            let _ = self.database.each(ROLLBACK_TO, &[], |_| ());
            let _ = self.database.each(RELEASE, &[], |_| ());
            if self.is_lost() { Err(lost()) } else { kept }
        } else {
            let _ = self.database.each(ROLLBACK, &[], |_| ());
            kept
        };
        self.depth = self.depth.saturating_sub(1);
        ended
    }

    pub fn is_lost(&self) -> bool {
        self.depth > 0 && self.database.is_on_its_own()
    }

    pub fn depth(&self) -> u32 {
        self.depth
    }

    pub fn rewrite(&self) -> Result<(), Trouble> {
        self.run(VACUUM)
    }

    pub fn empty_log(&self) -> Result<bool, Trouble> {
        let mut is_empty = false;
        self.each(EMPTY_LOG, |row| is_empty = row.whole(0) == 0)?;
        Ok(is_empty)
    }

    pub fn copy_into(&self, path: &str) -> Result<(), Trouble> {
        self.with(COPY_INTO, &[Bound::Text(path)], |_| ())
    }

    pub fn make_tables(&mut self) -> Result<(), Trouble> {
        self.run(SYNC_FULL)?;
        self.migrate(STEPS.len())
    }

    pub fn whole(&mut self, body: impl FnOnce(&Self) -> Result<(), Trouble>) -> Result<(), Trouble> {
        self.begin()?;
        let done = body(self);
        let ended = self.end(done.is_ok());
        done.and(ended)
    }

    pub fn at_once(&self, body: impl Fn(&Self) -> Result<(), Trouble>) -> Result<(), Trouble> {
        self.run(BEGIN)?;
        let done = body(self);
        done.and(self.run(COMMIT))
    }

    pub fn with(&self, sql: Sql, values: &[Bound], take: impl FnMut(&mut super::Row)) -> Result<(), Trouble> {
        if self.is_lost() {
            return Err(lost());
        }
        self.database.each(sql, values, take).map_err(|failure| self.trouble(failure))
    }

    fn connection(&self) -> *mut Connection {
        self.database.0.as_ptr()
    }

    fn run(&self, sql: Sql) -> Result<(), Trouble> {
        self.each(sql, |_| ())
    }

    fn each(&self, sql: Sql, take: impl FnMut(&mut super::Row)) -> Result<(), Trouble> {
        self.database.each(sql, &[], take).map_err(|failure| self.trouble(failure))
    }

    pub fn repeat<'a>(&'a self, sql: Sql, rows: impl Iterator<Item = impl AsRef<[Bound<'a>]>>) -> Result<(), Trouble> {
        if self.is_lost() {
            return Err(lost());
        }
        self.database.repeat(sql, rows).map_err(|failure| self.trouble(failure))
    }

    pub fn changes(&self) -> i64 {
        self.database.changes()
    }

    fn trouble(&self, failure: Failure) -> Trouble {
        let message = unsafe { text(sqlite3_errmsg(self.connection())) };
        Trouble { failure, message }
    }
}

pub(super) fn synchronous(has_log: bool) -> Sql {
    if has_log { SYNC_NORMAL } else { SYNC_FULL }
}

fn lost() -> Trouble {
    Trouble { failure: Failure(ABORT), message: "the transaction was rolled back".to_owned() }
}

fn words(failure: Failure) -> String {
    unsafe { text(sqlite3_errstr(failure.0)) }
}

unsafe fn text(start: *const c_char) -> String {
    if start.is_null() {
        return String::new();
    }
    unsafe { CStr::from_ptr(start) }.to_string_lossy().into_owned()
}
