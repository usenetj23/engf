
pub mod keeper;
pub mod migrations;
pub mod statements;
#[cfg(test)]
pub mod tests;

use keeper::Access;
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::marker::PhantomData;
use std::ptr::{null, null_mut, NonNull};

const OK: c_int = 0;
const ABORT: c_int = 4;
const CANNOT_OPEN: c_int = 14;
const MISUSE: c_int = 21;
const ROW: c_int = 100;
const DONE: c_int = 101;

const OPEN_READ_ONLY: c_int = 0x1;
const OPEN_TO_WRITE: c_int = 0x2;
const OPEN_CREATE: c_int = 0x4;
const OPEN_FULL_MUTEX: c_int = 0x1_0000;
const WHOLE: c_int = 1;
const NULL: c_int = 5;
const UTF_8: u8 = 1;
const STATIC: *const c_void = null();
const PATIENCE_MS: c_int = 3_000;

const FOREIGN_PATIENCE_MS: c_int = 100;
const FOREIGN_STEPS: c_int = 10_000_000;

extern "C" fn enough(_: *mut c_void) -> c_int {
    1
}

extern "C" fn by_bytes(_: *mut c_void, left_length: c_int, left: *const u8, right_length: c_int, right: *const u8) -> c_int {
    let text = |start, length: c_int| {
        unsafe { super::slice(start, usize::try_from(length).unwrap_or(0)) }
    };
    text(left, left_length).cmp(text(right, right_length)) as c_int
}

#[repr(C)]
pub struct Connection {
    _private: [u8; 0],
}

#[repr(C)]
struct Prepared {
    _private: [u8; 0],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Value {
    kind: u8,
    whole: i64,
    real: f64,
    bytes: *const u8,
    length: usize,
}

impl Value {
    pub unsafe fn bound<'a>(&self) -> Option<Bound<'a>> {
        let bytes = || unsafe { super::slice(self.bytes, self.length) };
        Some(match self.kind {
            0 => Bound::Null,
            1 => Bound::Whole(self.whole),
            2 => Bound::Real(self.real),
            3 => Bound::Text(std::str::from_utf8(bytes()).ok()?),
            4 => Bound::Blob(bytes()),
            _ => return None,
        })
    }
}

#[link(name = "sqlite3")]
extern "C" {
    fn sqlite3_sourceid() -> *const c_char;
    fn sqlite3_open_v2(path: *const c_char, connection: *mut *mut Connection, flags: c_int, system: *const c_char) -> c_int;
    fn sqlite3_close_v2(connection: *mut Connection) -> c_int;
    fn sqlite3_busy_timeout(connection: *mut Connection, milliseconds: c_int) -> c_int;
    fn sqlite3_errmsg(connection: *mut Connection) -> *const c_char;
    fn sqlite3_errstr(code: c_int) -> *const c_char;
    fn sqlite3_get_autocommit(connection: *mut Connection) -> c_int;
    fn sqlite3_prepare_v2(connection: *mut Connection, sql: *const c_char, length: c_int, statement: *mut *mut Prepared, rest: *mut *const c_char) -> c_int;
    fn sqlite3_bind_parameter_count(statement: *mut Prepared) -> c_int;
    fn sqlite3_bind_text64(statement: *mut Prepared, place: c_int, text: *const u8, length: u64, free: *const c_void, encoding: u8) -> c_int;
    fn sqlite3_bind_blob64(statement: *mut Prepared, place: c_int, bytes: *const u8, length: u64, free: *const c_void) -> c_int;
    fn sqlite3_bind_int64(statement: *mut Prepared, place: c_int, number: i64) -> c_int;
    fn sqlite3_bind_double(statement: *mut Prepared, place: c_int, number: f64) -> c_int;
    fn sqlite3_bind_null(statement: *mut Prepared, place: c_int) -> c_int;
    fn sqlite3_column_count(statement: *mut Prepared) -> c_int;
    fn sqlite3_progress_handler(connection: *mut Connection, steps: c_int, ask: Option<extern "C" fn(*mut c_void) -> c_int>, context: *mut c_void);
    fn sqlite3_create_collation_v2(
        connection: *mut Connection, name: *const c_char, encoding: c_int, context: *mut c_void,
        order: Option<extern "C" fn(*mut c_void, c_int, *const u8, c_int, *const u8) -> c_int>, free: Option<extern "C" fn(*mut c_void)>,
    ) -> c_int;
    fn sqlite3_changes64(connection: *mut Connection) -> i64;
    fn sqlite3_column_double(statement: *mut Prepared, column: c_int) -> f64;
    fn sqlite3_bind_zeroblob(statement: *mut Prepared, place: c_int, length: c_int) -> c_int;
    fn sqlite3_step(statement: *mut Prepared) -> c_int;
    fn sqlite3_reset(statement: *mut Prepared) -> c_int;
    fn sqlite3_finalize(statement: *mut Prepared) -> c_int;
    fn sqlite3_column_type(statement: *mut Prepared, column: c_int) -> c_int;
    fn sqlite3_column_int64(statement: *mut Prepared, column: c_int) -> i64;
    fn sqlite3_column_blob(statement: *mut Prepared, column: c_int) -> *const u8;
    fn sqlite3_column_text(statement: *mut Prepared, column: c_int) -> *const u8;
    fn sqlite3_column_bytes(statement: *mut Prepared, column: c_int) -> c_int;
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Failure(pub c_int);

#[derive(Clone, Copy)]
pub struct Sql(&'static CStr);

#[derive(Clone, Copy)]
pub enum Bound<'a> {
    Text(&'a str),
    Blob(&'a [u8]),
    Whole(i64),
    Real(f64),
    Null,
}

pub struct Database(NonNull<Connection>);

impl Database {
    pub fn open(path: &[u8]) -> Result<Self, Failure> {
        let database = Self::open_for(path, Access::ReadOnly)?;
        database.each(statements::SORT_IN_MEMORY, &[], |_| ())?;
        Ok(database)
    }

    pub fn open_foreign(path: &[u8]) -> Result<Self, Failure> {
        let database = Self::open_for(path, Access::ReadOnly)?;
        let connection = database.0.as_ptr();
        let code = unsafe {
            sqlite3_busy_timeout(connection, FOREIGN_PATIENCE_MS);
            sqlite3_progress_handler(connection, FOREIGN_STEPS, Some(enough), null_mut());
            sqlite3_create_collation_v2(connection, c"VERSION".as_ptr(), UTF_8.into(), null_mut(), Some(by_bytes), None)
        };
        if code != OK {
            return Err(Failure(code));
        }
        database.each(statements::DISTRUST_SCHEMA, &[], |_| ())?;
        Ok(database)
    }

    fn open_for(path: &[u8], access: Access) -> Result<Self, Failure> {
        let flags = if access == Access::ReadOnly { OPEN_READ_ONLY } else { OPEN_TO_WRITE | OPEN_CREATE } | OPEN_FULL_MUTEX;
        let path = if access == Access::Memory { b":memory:" } else { path };
        let path = CString::new(path).ok().filter(|path| access == Access::Memory || path.as_bytes().starts_with(b"/")).ok_or(Failure(CANNOT_OPEN))?;
        let mut connection = null_mut();
        let code = unsafe { sqlite3_open_v2(path.as_ptr(), &mut connection, flags, null()) };
        let opened = NonNull::new(connection).map(Self);
        let database = opened.filter(|_| code == OK).ok_or(Failure(if code == OK { CANNOT_OPEN } else { code }))?;
        unsafe { sqlite3_busy_timeout(database.0.as_ptr(), PATIENCE_MS) };
        Ok(database)
    }

    pub fn at_once<T>(&self, body: impl FnOnce() -> Result<T, Failure>) -> Result<T, Failure> {
        self.each(statements::BEGIN, &[], |_| ())?;
        let result = body();
        if self.is_on_its_own() {
            return result.and(Err(Failure(ABORT)));
        }
        let ended = self.each(statements::ROLLBACK, &[], |_| ());
        result.and_then(|value| ended.map(|()| value))
    }

    fn is_on_its_own(&self) -> bool {
        unsafe { sqlite3_get_autocommit(self.0.as_ptr()) != 0 }
    }

    fn changes(&self) -> i64 {
        unsafe { sqlite3_changes64(self.0.as_ptr()) }
    }

    pub fn each(&self, sql: Sql, values: &[Bound], mut take: impl FnMut(&mut Row)) -> Result<(), Failure> {
        #[cfg(test)]
        tests::step();
        let statement = self.prepare(sql, values)?;
        loop {
            match unsafe { sqlite3_step(statement.0.as_ptr()) } {
                ROW => take(&mut Row { statement: &statement }),
                DONE => return Ok(()),
                code => return Err(Failure(code)),
            }
        }
    }

    pub fn repeat<'a>(&'a self, sql: Sql, mut rows: impl Iterator<Item = impl AsRef<[Bound<'a>]>>) -> Result<(), Failure> {
        let Some(first) = rows.next() else { return Ok(()) };
        let statement = self.prepare(sql, first.as_ref())?;
        let run = || {
            #[cfg(test)]
            tests::step();
            match unsafe { (sqlite3_step(statement.0.as_ptr()), sqlite3_reset(statement.0.as_ptr())) } {
                (DONE | ROW, _) => Ok(()),
                (code, _) => Err(Failure(code)),
            }
        };
        run()?;
        rows.try_for_each(|row| statement.bind(row.as_ref()).and_then(|()| run()))
    }

    fn prepare<'a>(&'a self, sql: Sql, values: &[Bound<'a>]) -> Result<Statement<'a>, Failure> {
        let mut statement = null_mut();
        let code = unsafe { sqlite3_prepare_v2(self.0.as_ptr(), sql.0.as_ptr(), -1, &mut statement, null_mut()) };
        let statement = NonNull::new(statement).filter(|_| code == OK).map(|statement| Statement(statement, PhantomData));
        let statement = statement.ok_or(Failure(if code == OK { MISUSE } else { code }))?;
        statement.bind(values)?;
        Ok(statement)
    }
}

impl<'a> Statement<'a> {
    fn bind(&self, values: &[Bound<'a>]) -> Result<(), Failure> {
        let statement = self.0.as_ptr();
        let wanted = unsafe { sqlite3_bind_parameter_count(statement) };
        if usize::try_from(wanted) != Ok(values.len()) {
            return Err(Failure(MISUSE));
        }
        for (place, value) in (1..).zip(values) {
            let code = unsafe {
                match value {
                    Bound::Text(text) => sqlite3_bind_text64(statement, place, text.as_ptr(), text.len() as u64, STATIC, UTF_8),
                    Bound::Blob([]) => sqlite3_bind_zeroblob(statement, place, 0),
                    Bound::Blob(bytes) => sqlite3_bind_blob64(statement, place, bytes.as_ptr(), bytes.len() as u64, STATIC),
                    Bound::Whole(number) => sqlite3_bind_int64(statement, place, *number),
                    Bound::Real(number) => sqlite3_bind_double(statement, place, *number),
                    Bound::Null => sqlite3_bind_null(statement, place),
                }
            };
            if code != OK {
                return Err(Failure(code));
            }
        }
        Ok(())
    }
}

impl Drop for Database {
    fn drop(&mut self) {
        unsafe { sqlite3_close_v2(self.0.as_ptr()) };
    }
}

struct Statement<'a>(NonNull<Prepared>, PhantomData<&'a [u8]>);

impl Drop for Statement<'_> {
    fn drop(&mut self) {
        unsafe { sqlite3_finalize(self.0.as_ptr()) };
    }
}

pub struct Row<'a> {
    statement: &'a Statement<'a>,
}

impl Row<'_> {
    pub fn values(&mut self, out: &mut Vec<Value>) {
        let statement = self.statement.0.as_ptr();
        out.clear();
        let count = unsafe { sqlite3_column_count(statement) };
        out.extend((0..count).map(|column| {
            let kind = unsafe { sqlite3_column_type(statement, column) };
            let kind = match kind {
                1..=4 => kind,
                _ => 0,
            };
            let (whole, real) = (self.whole(column), self.real(column));
            let bytes = match kind {
                3 => self.column(column, sqlite3_column_text),
                4 => self.column(column, sqlite3_column_blob),
                _ => None,
            };
            let (bytes, length) = bytes.map_or((null(), 0), |bytes| (bytes.as_ptr(), bytes.len()));
            Value { kind: u8::try_from(kind).unwrap_or(0), whole, real, bytes, length }
        }));
    }

    pub fn whole(&mut self, column: c_int) -> i64 {
        unsafe { sqlite3_column_int64(self.statement.0.as_ptr(), column) }
    }

    pub fn only_whole(&mut self, column: c_int) -> i64 {
        if unsafe { sqlite3_column_type(self.statement.0.as_ptr(), column) } == WHOLE { self.whole(column) } else { 0 }
    }

    pub fn real(&mut self, column: c_int) -> f64 {
        unsafe { sqlite3_column_double(self.statement.0.as_ptr(), column) }
    }

    pub fn text_into(&mut self, column: c_int, out: &mut String) {
        out.clear();
        if let Some(bytes) = self.column(column, sqlite3_column_text) {
            out.push_str(&String::from_utf8_lossy(bytes));
        }
    }

    pub fn bytes(&mut self, column: c_int) -> Option<&[u8]> {
        self.column(column, sqlite3_column_blob)
    }

    pub fn text(&mut self, column: c_int) -> Option<String> {
        self.column(column, sqlite3_column_text).map(|bytes| String::from_utf8_lossy(bytes).into_owned())
    }

    fn column(&mut self, column: c_int, value: unsafe extern "C" fn(*mut Prepared, c_int) -> *const u8) -> Option<&[u8]> {
        let statement = self.statement.0.as_ptr();
        unsafe {
            if sqlite3_column_type(statement, column) == NULL {
                return None;
            }
            let start = value(statement, column);
            Some(super::slice(start, usize::try_from(sqlite3_column_bytes(statement, column)).unwrap_or(0)))
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_sqlite_source(out: *mut u8, capacity: usize) -> usize {
    unsafe { super::give(CStr::from_ptr(sqlite3_sourceid()).to_bytes(), super::slice_mut(out, capacity)) }
}
