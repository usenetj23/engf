use super::super::tests::Sample;
use super::super::statements::{APP_GROUPS, SETTING};
use crate::store::write::{save, Table};
use super::*;
use crate::store::copies::{copy, private_folder, remove_unfinished, write, CopyFailure, FLUSHED};
use std::cell::RefCell;
use std::{fs, io};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

const TABLES: Sql = Sql(c"SELECT type || ' ' || name || ' ' || COALESCE(sql, '') FROM sqlite_schema ORDER BY type, name");
const COUNT: Sql = Sql(c"SELECT COUNT(*) FROM settings");
const INSERT: Sql = Sql(c"INSERT INTO settings VALUES (?, 'x')");

fn file(path: &Path) -> Keeper {
    Keeper::open(path.to_str().unwrap().as_bytes(), Access::File).ok().unwrap()
}

fn memory(version: usize) -> Keeper {
    let mut keeper = Keeper::open(b"", Access::Memory).ok().unwrap();
    assert_eq!(keeper.prepare(version), Ok(false));
    keeper
}

fn read(keeper: &Keeper, sql: Sql, values: &[&str]) -> Vec<String> {
    let mut found = Vec::new();
    let values: Vec<Bound> = values.iter().map(|value| Bound::Text(value)).collect();
    keeper.database.each(sql, &values, |row| found.extend(row.text(0))).unwrap();
    found
}

fn code<T>(result: Result<T, Trouble>) -> Option<std::ffi::c_int> {
    result.err().map(|trouble| trouble.failure.0)
}

fn put(keeper: &Keeper, key: &str) {
    keeper.database.each(INSERT, &[Bound::Text(key)], |_| ()).unwrap();
}

#[test]
fn every_version_ends_with_the_same_tables() {
    let whole = read(&memory(STEPS.len()), TABLES, &[]);
    assert!(whole.len() > 15);
    for version in 0..=STEPS.len() {
        let mut keeper = memory(version);
        assert_eq!(keeper.version(), Ok(version));
        assert_eq!(read(&keeper, TABLES, &[]) == whole, version == STEPS.len());
        keeper.prepare(STEPS.len()).unwrap();
        assert_eq!((keeper.version(), read(&keeper, TABLES, &[])), (Ok(STEPS.len()), whole.clone()), "from {version}");
    }
}

#[test]
fn the_tables_are_those_of_the_published_versions() {
    let saved = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../Tests/ENGFCoreTests/PublishedStores/0.5.2/store.sql");
    let sample = Sample::of(&fs::read_to_string(saved).unwrap());
    let published = file(&sample.path());
    assert_eq!(published.version(), Ok(11));
    let new = read(&memory(11), TABLES, &[]);
    assert_eq!(new, read(&published, TABLES, &[]));
    assert!(new.iter().any(|table| table.contains("user_id INTEGER NOT NULL DEFAULT -1")) && new.iter().any(|table| table.contains("WHEN NEW.layout = OLD.layout")));
}

#[test]
fn without_a_log_every_write_waits_for_the_disk() {
    let keeper = memory(1);
    for (has_log, number) in [(false, "2"), (true, "1")] {
        keeper.run(synchronous(has_log)).unwrap();
        assert_eq!(read(&keeper, Sql(c"PRAGMA synchronous"), &[]), [number]);
        let sample = Sample::of("");
        let mut opened = file(&sample.path());
        assert_eq!(opened.prepare_with(1, |_| Ok(has_log)), Ok(has_log));
        assert_eq!(read(&opened, Sql(c"PRAGMA synchronous"), &[]), [number]);
    }
}

#[test]
fn all_that_start_at_once_get_the_tables() {
    for round in 0..12 {
        let sample = Sample::of("");
        if round % 2 == 0 {
            fs::remove_file(sample.path()).unwrap();
        }
        let gate = std::sync::Barrier::new(6);
        let start = || {
            gate.wait();
            let mut keeper = Keeper::open(sample.path().to_str().unwrap().as_bytes(), Access::File).map_err(|trouble| (0, trouble))?;
            keeper.prepare(STEPS.len()).map_err(|trouble| (1, trouble))?;
            keeper.version().map_err(|trouble| (2, trouble))
        };
        let found: Vec<_> = std::thread::scope(|scope| (0..6).map(|_| scope.spawn(start)).collect::<Vec<_>>().into_iter().map(|one| one.join().unwrap()).collect());
        assert!(found.iter().all(|one| *one == Ok(STEPS.len())), "{found:?}");
        assert_eq!(read(&file(&sample.path()), TABLES, &[]), read(&memory(STEPS.len()), TABLES, &[]));
    }
}

#[test]
fn a_step_that_fails_leaves_nothing_of_itself() {
    let mut keeper = memory(5);
    keeper.run(Sql(c"CREATE TABLE tls_posture (a)")).unwrap();
    let before = read(&keeper, TABLES, &[]);
    let failed = keeper.prepare(STEPS.len()).err().unwrap();
    assert_eq!((failed.failure, failed.message.contains("tls_posture already exists")), (Failure(1), true));
    assert_eq!((keeper.version(), read(&keeper, TABLES, &[]), keeper.depth()), (Ok(5), before, 0));
    keeper.run(Sql(c"DROP TABLE tls_posture")).unwrap();
    keeper.prepare(STEPS.len()).unwrap();
    assert_eq!(keeper.version(), Ok(STEPS.len()));
}

#[test]
fn a_newer_version_stays_as_it_is() {
    let mut keeper = memory(3);
    keeper.run(Sql(c"PRAGMA user_version = 99")).unwrap();
    let before = read(&keeper, TABLES, &[]);
    keeper.prepare(STEPS.len()).unwrap();
    assert_eq!((keeper.version(), read(&keeper, TABLES, &[])), (Ok(99), before));
}

#[test]
fn a_file_gets_a_log_and_one_only_read_is_left_alone() {
    let sample = Sample::of("");
    let mut keeper = file(&sample.path());
    assert_eq!(keeper.prepare(STEPS.len()), Ok(true));
    let number = |sql| read(&keeper, sql, &[]).concat();
    assert_eq!([number(Sql(c"PRAGMA synchronous")), number(Sql(c"PRAGMA foreign_keys")), number(Sql(c"PRAGMA journal_size_limit"))], ["1", "1", "67108864"]);
    put(&keeper, "a");
    let reader = Keeper::open(sample.path().to_str().unwrap().as_bytes(), Access::ReadOnly).ok().unwrap();
    assert_eq!(read(&reader, SETTING, &["a"]), ["x"]);
    assert_eq!(reader.database.each(INSERT, &[Bound::Text("b")], |_| ()), Err(Failure(8)));

    let missing = sample.folder.join("none.sqlite");
    let failed = Keeper::open(missing.to_str().unwrap().as_bytes(), Access::ReadOnly).err().unwrap();
    assert_eq!((failed.failure.0, failed.message.as_str(), missing.exists()), (14, "unable to open database file", false));
    assert_eq!((number(Sql(c"PRAGMA busy_timeout")), read(&reader, Sql(c"PRAGMA busy_timeout"), &[])), ("3000".to_owned(), vec!["3000".to_owned()]));
    for name in [&b""[..], b":memory:", b"engf.sqlite", b"/tmp/a\0b"] {
        assert_eq!(code(Keeper::open(name, Access::File)), Some(14));
    }
}

#[test]
fn an_inner_transaction_undoes_only_its_own_part() {
    let mut keeper = memory(1);
    keeper.begin().unwrap();
    put(&keeper, "outer");
    keeper.begin().unwrap();
    put(&keeper, "gone");
    keeper.begin().unwrap();
    put(&keeper, "gone with it");
    assert_eq!((keeper.depth(), keeper.end(true), keeper.end(false)), (3, Ok(()), Ok(())));
    keeper.begin().unwrap();
    put(&keeper, "inner");
    keeper.end(true).unwrap();
    assert_eq!((keeper.end(true), keeper.depth()), (Ok(()), 0));
    assert_eq!(read(&keeper, COUNT, &[]), ["2"]);
    keeper.begin().unwrap();
    keeper.begin().unwrap();
    put(&keeper, "more");
    keeper.end(true).unwrap();
    keeper.end(false).unwrap();
    assert_eq!(read(&keeper, COUNT, &[]), ["2"]);
    assert!(!keeper.is_lost());
}

#[test]
fn nothing_goes_on_in_a_transaction_that_is_gone() {
    let mut keeper = memory(1);
    keeper.begin().unwrap();
    put(&keeper, "a");
    keeper.begin().unwrap();
    keeper.run(ROLLBACK).unwrap();
    assert!(keeper.is_lost());
    assert_eq!((code(keeper.begin()), keeper.depth()), (Some(ABORT), 2));
    assert_eq!((code(keeper.end(false)), keeper.depth()), (Some(ABORT), 1));
    assert_eq!((code(keeper.end(true)), keeper.depth()), (Some(ABORT), 0));
    assert!(!keeper.is_lost());
    keeper.begin().unwrap();
    put(&keeper, "b");
    keeper.end(true).unwrap();
    assert_eq!((read(&keeper, COUNT, &[]), read(&keeper, SETTING, &["a"]).len()), (vec!["1".to_owned()], 0));
}

#[test]
fn a_full_database_keeps_what_it_had() {
    let sample = Sample::of("");
    let mut keeper = file(&sample.path());
    keeper.prepare(1).unwrap();
    put(&keeper, "before");
    keeper.run(Sql(c"PRAGMA max_page_count = 30")).unwrap();
    keeper.begin().unwrap();
    let long = "k".repeat(9_000);
    let failed = (0..100).find_map(|number| keeper.database.each(INSERT, &[Bound::Text(&format!("{number}{long}"))], |_| ()).err());
    assert_eq!(failed, Some(Failure(13)));
    let _ = keeper.end(false);
    assert_eq!(code(keeper.prepare(STEPS.len())), Some(13));
    let reached = keeper.version().unwrap();
    assert!(reached < STEPS.len());
    assert_eq!((read(&keeper, COUNT, &[]), keeper.depth()), (vec!["1".to_owned()], 0));
    keeper.run(Sql(c"PRAGMA max_page_count = 3000")).unwrap();
    keeper.prepare(STEPS.len()).unwrap();
    assert_eq!(read(&keeper, TABLES, &[]), read(&memory(STEPS.len()), TABLES, &[]));
}

#[test]
fn what_cannot_be_committed_is_undone() {
    let mut keeper = memory(1);
    keeper.run(Sql(c"CREATE TABLE late (id TEXT REFERENCES settings(key) DEFERRABLE INITIALLY DEFERRED)")).unwrap();
    keeper.begin().unwrap();
    put(&keeper, "a");
    keeper.run(Sql(c"INSERT INTO late VALUES ('nobody')")).unwrap();
    let failed = keeper.end(true).err().unwrap();
    assert_eq!((failed.failure.0 & 0xff, failed.message.as_str(), keeper.depth()), (19, "FOREIGN KEY constraint failed", 0));
    assert_eq!(read(&keeper, COUNT, &[]), ["0"]);
}

#[test]
fn a_copy_takes_the_place_of_another_only_when_it_is_whole() {
    let sample = Sample::of("");
    let mut keeper = file(&sample.path());
    keeper.prepare(STEPS.len()).unwrap();
    put(&keeper, "a");
    let folder = sample.folder.join("Copies").join("Daily");
    let target = folder.join("it's.sqlite");
    copy(&keeper, &target).unwrap();
    put(&keeper, "b");
    copy(&keeper, &target).unwrap();
    assert_eq!(fs::metadata(&target).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(fs::read_dir(&folder).unwrap().count(), 1);
    for made in [&folder, folder.parent().unwrap()] {
        assert_eq!(fs::metadata(made).unwrap().permissions().mode() & 0o777, 0o700);
    }
    let mut copied = file(&target);
    assert_eq!((copied.prepare(STEPS.len()), read(&copied, COUNT, &[])), (Ok(true), vec!["2".to_owned()]));
    drop(copied);

    let before = fs::read(&target).unwrap();
    keeper.begin().unwrap();
    assert!(matches!(copy(&keeper, &target), Err(CopyFailure::Database(_))));
    keeper.end(false).unwrap();
    assert_eq!(fs::read(&target).unwrap(), before);
    assert!(fs::read_dir(&folder).unwrap().flatten().all(|entry| !entry.file_name().to_str().unwrap().starts_with(".copy")));
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o500)).unwrap();
    let refused = copy(&keeper, &target);
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(matches!(refused, Err(CopyFailure::File(error)) if error.raw_os_error() == Some(13)));
}

#[test]
fn a_group_that_finds_no_room_changes_nothing() {
    let sample = Sample::of("");
    let mut keeper = file(&sample.path());
    keeper.prepare(STEPS.len()).unwrap();
    let group = |id: u8, name: &str| format!(r#"[{{"id":"1B4E28BA-2FA1-11D2-883F-0016D3CCA4{id:02}","members":[],"name":"{name}"}}]"#);
    save(&mut keeper, Table::AppGroups, group(1, "One").as_bytes(), 0.0).unwrap();
    let before = read(&keeper, APP_GROUPS, &[]);
    keeper.run(Sql(c"PRAGMA max_page_count = 1")).unwrap();
    for id in [1, 2] {
        assert_eq!(code(save(&mut keeper, Table::AppGroups, group(id, &"long".repeat(20_000)).as_bytes(), 0.0)), Some(13));
    }
    assert_eq!((read(&keeper, APP_GROUPS, &[]), keeper.depth()), (before, 0));
    save(&mut keeper, Table::AppGroups, group(1, "New").as_bytes(), 0.0).unwrap();
}

#[test]
fn a_copy_is_on_the_disk_before_it_counts() {
    let sample = Sample::of("CREATE TABLE a (b)");
    let (keeper, part, target) = (file(&sample.path()), sample.folder.join("part"), sample.folder.join("copy"));
    fs::write(&target, "before").unwrap();
    let seen = RefCell::new(Vec::new());
    let flush = |path: &Path| {
        seen.borrow_mut().push((path.to_owned(), fs::read(&target).unwrap() == b"before"));
        Ok(())
    };
    write(&keeper, &part, &target, &sample.folder, flush).unwrap();
    assert_eq!(seen.into_inner(), [(part.clone(), true), (sample.folder.clone(), false)]);
    FLUSHED.take();
    copy(&keeper, &target).unwrap();
    let flushed = FLUSHED.take();
    assert_eq!((flushed.len(), flushed[0].file_name(), flushed[0].parent().unwrap().parent(), &flushed[1]), (2, target.file_name(), Some(&*sample.folder), &sample.folder));
    fs::write(&target, "before").unwrap();
    let failed = write(&keeper, &part, &target, &sample.folder, |_| Err(io::Error::from_raw_os_error(28)));
    assert!(matches!(failed, Err(CopyFailure::File(error)) if error.raw_os_error() == Some(28)));
    assert_eq!(fs::read(&target).unwrap(), b"before");
}

#[test]
fn nobody_else_enters_the_folder_of_a_copy() {
    let sample = Sample::of("");
    let folder = private_folder(&sample.folder).unwrap();
    assert_eq!(fs::metadata(folder).unwrap().permissions().mode() & 0o777, 0o700);
}

#[test]
fn only_one_can_begin_to_write() {
    let sample = Sample::of("");
    let (mut one, mut other) = (file(&sample.path()), file(&sample.path()));
    one.prepare(1).unwrap();
    other.run(Sql(c"PRAGMA busy_timeout = 1")).unwrap();
    one.begin().unwrap();
    assert_eq!((code(other.begin()), other.depth()), (Some(5), 0));
    one.end(true).unwrap();
    assert_eq!(other.begin(), Ok(()));
}

#[test]
fn only_what_a_copy_left_is_tidied_away() {
    let sample = Sample::of("");
    let own = format!(".copy-{}-7", std::process::id());
    for name in [".copy-99999999-1", ".copy-1-7", &own, ".copy-mine", ".copy-1B4E28BA-2FA1-11D2-883F-0016D3CCA428"] {
        fs::create_dir(sample.folder.join(name)).unwrap();
    }
    fs::write(sample.folder.join(".copy-99999999-1").join("engf.sqlite"), "half").unwrap();
    fs::create_dir(sample.folder.join("copy-1")).unwrap();
    for name in [".copy-99999999-1800000000", ".copy-1-8", ".copy-1B4E28BA-2FA1-11D2-883F-0016D3CCA427", ".copy-notes", ".copy-12-", ".copy-12"] {
        fs::write(sample.folder.join(name), "x").unwrap();
    }
    std::os::unix::fs::symlink(sample.folder.join("copy-1"), sample.folder.join(".copy-99999999-7")).unwrap();
    remove_unfinished(&sample.path());
    remove_unfinished(Path::new("/nowhere/at/all"));
    let mut left: Vec<_> = fs::read_dir(&sample.folder).unwrap().flatten().map(|entry| entry.file_name().into_string().unwrap()).collect();
    left.sort();
    let mut kept = vec![own.as_str(), ".copy-1-7", ".copy-1-8", ".copy-12", ".copy-12-", ".copy-mine", ".copy-notes", "copy-1", "engf.sqlite"];
    kept.sort_unstable();
    assert_eq!(left, kept);
}

#[test]
fn a_reader_holds_the_log() {
    let sample = Sample::of("");
    let mut keeper = file(&sample.path());
    keeper.prepare(STEPS.len()).unwrap();
    put(&keeper, "a");
    assert_eq!(keeper.empty_log(), Ok(true));
    let mut reader = file(&sample.path());
    reader.run(Sql(c"BEGIN")).unwrap();
    assert_eq!(read(&reader, COUNT, &[]), ["1"]);
    keeper.rewrite().unwrap();
    keeper.run(Sql(c"PRAGMA busy_timeout = 1")).unwrap();
    assert_eq!(keeper.empty_log(), Ok(false));
    reader.run(ROLLBACK).unwrap();
    assert_eq!((keeper.empty_log(), reader.begin()), (Ok(true), Ok(())));
}

#[test]
fn nothing_is_written_after_the_transaction_was_lost() {
    let mut keeper = memory(1);
    keeper.begin().unwrap();
    keeper.with(INSERT, &[Bound::Text("before")], |_| ()).unwrap();
    keeper.database.each(ROLLBACK, &[], |_| ()).unwrap();
    assert_eq!(code(keeper.with(INSERT, &[Bound::Text("after")], |_| ())), Some(ABORT));
    assert_eq!(code(keeper.repeat(INSERT, ["after"].iter().map(|key| [Bound::Text(key)]))), Some(ABORT));
    assert_eq!(code(keeper.end(true)), Some(ABORT));
    assert_eq!(read(&keeper, COUNT, &[]), ["0"]);
    keeper.with(INSERT, &[Bound::Text("later")], |_| ()).unwrap();
}

#[test]
fn what_is_read_at_once_is_of_one_moment() {
    let sample = Sample::of("");
    let mut keeper = file(&sample.path());
    keeper.prepare(1).unwrap();
    let count = |keeper: &Keeper| read(keeper, COUNT, &[]);
    keeper.at_once(|keeper| {
        let before = count(keeper);
        sample.change("INSERT INTO settings VALUES ('meanwhile', '')");
        assert_eq!(count(keeper), before);
        Ok(())
    }).unwrap();
    assert_eq!(count(&keeper), ["1"]);
    assert_eq!(keeper.at_once(|_| Err(lost())), Err(lost()));
    keeper.begin().unwrap();
    keeper.end(true).unwrap();
}

#[test]
fn the_tables_of_a_copy_wait_for_the_disk() {
    let mut keeper = Keeper::open(b"", Access::Memory).ok().unwrap();
    keeper.run(SYNC_NORMAL).unwrap();
    keeper.make_tables().unwrap();
    assert_eq!((read(&keeper, Sql(c"PRAGMA synchronous"), &[]), keeper.version()), (vec!["2".to_owned()], Ok(STEPS.len())));
}
