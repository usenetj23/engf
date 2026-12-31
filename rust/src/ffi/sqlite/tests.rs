use super::statements::*;
use super::*;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

extern "C" {
    fn sqlite3_exec(connection: *mut Connection, sql: *const c_char, row: *const c_void, context: *const c_void, message: *mut *mut c_char) -> c_int;
}

pub const INDEX_PAGE: Sql = Sql(c"SELECT rootpage FROM sqlite_schema WHERE name = 'connections_last_seen'");

pub struct Sample {
    pub folder: PathBuf,
}

impl Sample {
    pub fn with(sql: &str) -> Self {
        let tables = "CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE rule_groups (id TEXT PRIMARY KEY, sort_order INTEGER NOT NULL, json BLOB NOT NULL);
            CREATE TABLE rules (id TEXT PRIMARY KEY, group_id TEXT NOT NULL, sort_order INTEGER NOT NULL, json BLOB NOT NULL);
            CREATE TABLE app_groups (id TEXT PRIMARY KEY, json BLOB NOT NULL);
            CREATE TABLE profiles (id TEXT PRIMARY KEY, sort_order INTEGER NOT NULL, json BLOB NOT NULL);
            CREATE TABLE blocklists (id TEXT PRIMARY KEY, sort_order INTEGER NOT NULL, json BLOB NOT NULL);
            CREATE TABLE blocklist_entries (list_id TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY (list_id, value)) WITHOUT ROWID;";
        Self::of(&format!("{tables}{sql}"))
    }

    pub fn of(sql: &str) -> Self {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let name = format!("engf-sqlite-{}-{}", std::process::id(), COUNT.fetch_add(1, Ordering::Relaxed));
        let sample = Self { folder: std::env::temp_dir().join(name) };
        fs::create_dir_all(&sample.folder).unwrap();
        sample.change(sql);
        sample
    }

    pub fn path(&self) -> PathBuf {
        self.folder.join("engf.sqlite")
    }

    pub fn open(&self) -> Result<Database, Failure> {
        open(&self.path())
    }

    pub fn change(&self, sql: &str) {
        self.writer().change(sql);
    }

    pub fn writer(&self) -> Writer {
        let path = CString::new(self.path().to_str().unwrap()).unwrap();
        let mut connection = null_mut();
        assert_eq!(unsafe { sqlite3_open_v2(path.as_ptr(), &mut connection, 0x2 | 0x4, null()) }, OK);
        Writer(Database(NonNull::new(connection).unwrap()))
    }
}

impl Drop for Sample {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.folder);
    }
}

static STEPS_LEFT: AtomicU32 = AtomicU32::new(0);

pub fn end_before(statement: u32) {
    STEPS_LEFT.store(statement, Ordering::Relaxed);
}

pub fn step() {
    if STEPS_LEFT.load(Ordering::Relaxed) > 0 && STEPS_LEFT.fetch_sub(1, Ordering::Relaxed) == 1 {
        std::process::abort();
    }
}

pub struct Writer(Database);

impl Writer {
    pub fn change(&self, sql: &str) {
        assert_eq!(self.tries(sql), OK);
    }

    pub fn tries(&self, sql: &str) -> c_int {
        let sql = CString::new(sql).unwrap();
        unsafe { sqlite3_exec(self.0 .0.as_ptr(), sql.as_ptr(), null(), null(), null_mut()) }
    }
}

pub fn open(path: &Path) -> Result<Database, Failure> {
    Database::open(path.to_str().unwrap().as_bytes())
}

fn setting(database: &Database, key: &str) -> Result<Vec<String>, Failure> {
    let mut found = Vec::new();
    database.each(SETTING, &[Bound::Text(key)], |row| found.extend(row.text(0)))?;
    Ok(found)
}

#[test]
fn values_are_bound_by_their_length_and_never_read_as_a_statement() {
    let sample = Sample::with("INSERT INTO settings VALUES ('a' || char(0) || 'b', 'long'), ('a', 'short'), ('', 'empty'), ('x''; DROP TABLE settings; --', 'odd');");
    let database = sample.open().unwrap();
    for (key, value) in [("a\0b", "long"), ("a", "short"), ("", "empty"), ("x'; DROP TABLE settings; --", "odd")] {
        assert_eq!(setting(&database, key), Ok(vec![value.to_owned()]));
    }
    assert_eq!(setting(&database, "' OR 1 = 1 --"), Ok(vec![]));
    assert_eq!(database.each(SETTING, &[], |_| ()), Err(Failure(MISUSE)));
    assert_eq!(database.each(RULES, &[Bound::Text("a")], |_| ()), Err(Failure(MISUSE)));
}

#[test]
fn a_value_comes_back_whole() {
    let sample = Sample::of(
        "CREATE TABLE settings (key TEXT, value); INSERT INTO settings VALUES ('nul', 'a' || char(0) || 'b'), ('empty', x''), ('null', NULL), ('broken', CAST(x'61ff62' AS TEXT)), ('number', 7);",
    );
    let database = sample.open().unwrap();
    let read = |key: &str| {
        let mut found = Vec::new();
        database.each(SETTING, &[Bound::Text(key)], |row| found.push((row.bytes(0).map(<[u8]>::to_vec), row.text(0)))).unwrap();
        found
    };
    let whole = |bytes: &[u8], text: &str| vec![(Some(bytes.to_vec()), Some(text.to_owned()))];
    assert_eq!(read("nul"), whole(b"a\0b", "a\0b"));
    assert_eq!(read("empty"), whole(b"", ""));
    assert_eq!(read("null"), [(None, None)]);
    assert_eq!(read("broken"), whole(b"a\xffb", "a\u{fffd}b"));
    assert_eq!(read("number"), whole(b"7", "7"));
    database.each(SETTING, &[Bound::Text("nul")], |row| assert_eq!(row.bytes(1), None)).unwrap();
}

#[test]
fn bytes_are_bound_as_they_are_and_none_are_not_null() {
    let sample = Sample::of("CREATE TABLE a (b)");
    let database = Database::open_for(sample.path().to_str().unwrap().as_bytes(), Access::File).unwrap();
    for bytes in [&b""[..], b"a\0\xff"] {
        database.each(Sql(c"INSERT INTO a VALUES (?)"), &[Bound::Blob(bytes)], |_| ()).unwrap();
    }
    let mut found = Vec::new();
    database.each(Sql(c"SELECT b, typeof(b) FROM a ORDER BY rowid"), &[], |row| found.push((row.bytes(0).map(<[u8]>::to_vec), row.text(1)))).unwrap();
    assert_eq!(found, [(Some(vec![]), Some("blob".to_owned())), (Some(b"a\0\xff".to_vec()), Some("blob".to_owned()))]);
}

#[test]
fn it_never_makes_or_changes_a_database() {
    let sample = Sample::with("INSERT INTO settings VALUES ('a', 'b');");
    let before = fs::read(sample.path()).unwrap();
    let database = sample.open().unwrap();
    assert_eq!(database.each(Sql(c"DELETE FROM settings"), &[], |_| ()), Err(Failure(8)));
    assert_eq!(database.each(Sql(c"CREATE TABLE more (a)"), &[], |_| ()), Err(Failure(8)));
    assert_eq!(setting(&database, "a").unwrap(), ["b"]);
    drop(database);
    assert_eq!(fs::read(sample.path()).unwrap(), before);
    assert_eq!(fs::read_dir(&sample.folder).unwrap().count(), 1);

    let missing = sample.folder.join("none.sqlite");
    assert_eq!(open(&missing).err(), Some(Failure(CANNOT_OPEN)));
    assert!(!missing.exists());
    for name in [&b""[..], b":memory:", b"engf.sqlite", b"file:/tmp/a", b"/tmp/a\0b"] {
        assert_eq!(Database::open(name).err(), Some(Failure(CANNOT_OPEN)));
    }
}

#[test]
fn what_cannot_be_read_is_an_error() {
    let sample = Sample::with("");
    fs::write(sample.path(), b"This is no database, whatever its name says. ".repeat(50)).unwrap();
    assert_eq!(sample.open().unwrap().each(RULES, &[], |_| ()), Err(Failure(26)));

    let empty = Sample::of("");
    assert_eq!(empty.open().unwrap().each(RULES, &[], |_| ()), Err(Failure(1)));

    let long = Sample::with("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 4000) INSERT INTO rules SELECT i, 'g', i, printf('%0200d', i) FROM n;");
    let bytes = fs::read(long.path()).unwrap();
    fs::write(long.path(), [&bytes[..bytes.len() / 8 * 4], &vec![0xa5; bytes.len() / 2][..]].concat()).unwrap();
    assert_eq!(long.open().unwrap().each(RULES, &[], |_| ()), Err(Failure(11)));

    let closed = Sample::with("");
    fs::set_permissions(closed.path(), fs::Permissions::from_mode(0)).unwrap();
    assert_eq!(closed.open().err(), Some(Failure(CANNOT_OPEN)));
}

#[test]
fn everything_read_at_once_is_of_one_moment() {
    let sample = Sample::with("PRAGMA journal_mode = WAL; INSERT INTO settings VALUES ('a', '1');");
    let writer = sample.writer();
    let database = sample.open().unwrap();
    let read = database.at_once(|| {
        let first = setting(&database, "a")?;
        writer.change("UPDATE settings SET value = '2'");
        Ok([first, setting(&database, "a")?].concat())
    });
    assert_eq!(read.unwrap(), ["1", "1"]);
    assert_eq!(setting(&database, "a").unwrap(), ["2"]);
}

#[test]
fn a_reading_that_ended_in_between_counts_for_nothing() {
    let sample = Sample::with("INSERT INTO settings VALUES ('a', '1');");
    let database = sample.open().unwrap();
    assert_eq!(database.at_once(|| database.each(ROLLBACK, &[], |_| ())), Err(Failure(ABORT)));
    assert_eq!(database.at_once(|| database.each(SETTING, &[], |_| ())), Err(Failure(MISUSE)));
    assert_eq!(database.at_once(|| setting(&database, "a")).unwrap(), ["1"]);
}

#[test]
fn a_foreign_database_cannot_hold_us_up() {
    let sample = Sample::with("");
    let path = sample.path();
    let path = path.to_str().unwrap().as_bytes();
    let database = Database::open_foreign(path).unwrap();
    let endless = Sql(c"WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n) SELECT count(*) FROM n");
    assert_eq!(database.each(endless, &[], |_| ()), Err(Failure(9)));
    assert_eq!(database.each(Sql(c"DELETE FROM settings"), &[], |_| ()), Err(Failure(8)));
    assert_eq!(crate::store::macports::port(path, b"/opt/local/bin/jq"), None);
}

#[test]
fn a_row_is_handed_over_as_it_is() {
    let sample = Sample::with("");
    let database = sample.open().unwrap();
    let mut found = Vec::new();
    let mut seen = Vec::new();
    database.each(Sql(c"SELECT NULL, 7, 0.5, '12 b', x'00ff', ''"), &[], |row| {
        row.values(&mut found);
        seen = found.iter().map(|value| (value.kind, value.whole, value.real, unsafe { crate::ffi::slice(value.bytes, value.length) }.to_vec())).collect();
    }).unwrap();
    let none = Vec::new;
    assert_eq!(seen, [(0, 0, 0.0, none()), (1, 7, 7.0, none()), (2, 0, 0.5, none()), (3, 12, 12.0, b"12 b".to_vec()), (4, 0, 0.0, vec![0, 255]), (3, 0, 0.0, none())]);
}

#[test]
fn no_statement_is_put_together() {
    fn sources(folder: &Path, found: &mut Vec<PathBuf>) {
        for entry in fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                sources(&path, found);
            } else if path.extension().is_some_and(|kind| kind == "rs") {
                found.push(path);
            }
        }
    }
    let mut found = Vec::new();
    sources(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut found);
    assert!(found.len() > 100);
    let tests = ["ffi/sqlite/tests.rs", "ffi/sqlite/keeper/tests.rs"];
    for path in found.iter().filter(|path| !tests.iter().any(|test| path.ends_with(test))) {
        let text = fs::read_to_string(path).unwrap();
        let count = |what: &str| text.matches(what).count();
        if path.ends_with("ffi/sqlite/statements.rs") {
            assert_eq!(count("Sql("), count("pub const "));
            assert_eq!(count("Sql("), count("Sql = Sql(c\""));
            assert_eq!(count("fn ") + count("macro") + count("concat") + count("unsafe"), 0);
        } else if path.ends_with("ffi/sqlite/migrations.rs") {
            assert_eq!(count("Sql("), count("        Sql(c\""));
            assert_eq!(count("fn ") + count("macro") + count("concat") + count("unsafe"), 0);
        } else if path.ends_with("ffi/sqlite/keeper.rs") {
            assert_eq!((count("Sql("), count("sqlite3_") - count("sqlite3_errmsg") - count("sqlite3_errstr")), (0, 0));
        } else if path.ends_with("ffi/sqlite.rs") {
            assert_eq!((count("Sql("), count("sqlite3_prepare"), count("sqlite3_exec")), (1, 2, 0));
            assert_eq!(count("leak") + count("transmute"), 0);
        } else {
            assert_eq!(count("sqlite3_") + count("Sql("), 0, "{}", path.display());
        }
    }
}
