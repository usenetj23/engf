use super::*;
use crate::ffi::sqlite::keeper::Access;
use crate::ffi::sqlite::statements::{APP_GROUPS, BLOCKLISTS, ENTRIES, MARK, SETTING};
use crate::ffi::sqlite::tests::{end_before, Sample, INDEX_PAGE};
use crate::store::before::{check, copy_checked, fill, MEANWHILE};
use crate::store::copies::{CopyFailure, FLUSHED};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::{env, fs};

const FIRST: &str = "1B4E28BA-2FA1-11D2-883F-0016D3CCA401";
const SECOND: &str = "1B4E28BA-2FA1-11D2-883F-0016D3CCA402";
const THIRD: &str = "1B4E28BA-2FA1-11D2-883F-0016D3CCA403";

fn group(id: &str, name: &str) -> String {
    format!(r#"{{"id":"{id}","members":[],"name":"{name}"}}"#)
}

fn open(path: &Path) -> Keeper {
    let mut keeper = Keeper::open(path.to_str().unwrap().as_bytes(), Access::File).ok().unwrap();
    keeper.prepare(11).unwrap();
    keeper
}

fn sample() -> Sample {
    let sample = Sample::of("");
    drop(open(&sample.path()));
    sample.change(&format!(
        "INSERT INTO app_groups (rowid, id, json) VALUES (7, '{FIRST}', CAST('{}' AS BLOB)), (3, '{SECOND}', CAST('{}' AS BLOB));
         INSERT INTO rules (rowid, id, group_id, sort_order, enabled, json) VALUES (9, 'x', 'g', 1, 0, x'00ff'), (2, 'y', 'g', 1, 1, x'');
         INSERT INTO rule_groups VALUES ('g', -4, x'7b7d'); INSERT INTO profiles VALUES ('p', 2, x'7b7d'); INSERT INTO blocklists VALUES ('l', 0, 1, x'7b7d');
         INSERT INTO blocklist_entries VALUES ('l', 'b.example'), ('l', 'a.example'), ('gone', 'c.example');
         INSERT INTO settings VALUES ('a', 'long' || char(0) || 'text'), ('b', ''); INSERT INTO apps VALUES ('program-17', x'7b7d');",
        group(FIRST, "One").replace('}', r#","later":{"a":[1]}}"#),
        group(SECOND, "Two"),
    ));
    sample
}

fn copy_setup(live: &Path, target: &Path) -> Result<(), CopyFailure> {
    crate::store::before::copy_setup(&mut open(live), live, target)
}

fn groups(keeper: &Keeper) -> Vec<String> {
    let mut found = Vec::new();
    keeper.with(APP_GROUPS, &[], |row| found.extend(row.text(0))).unwrap();
    found
}

fn remove(keeper: &mut Keeper, id: &str) -> Result<(), Trouble> {
    delete(keeper, Table::AppGroups, Value::List(vec![id.into()]).write().as_bytes())
}

fn save(keeper: &mut Keeper, groups: &[String]) -> Result<(), Trouble> {
    super::save(keeper, Table::AppGroups, format!("[{}]", groups.join(",")).as_bytes(), 0.0)
}

#[test]
fn a_row_keeps_its_place_and_what_a_later_version_saved() {
    let sample = sample();
    let mut keeper = open(&sample.path());
    let third = group(THIRD, r"\/Three");
    save(&mut keeper, &[group(FIRST, "New"), group(THIRD, "/Three")]).unwrap();
    let kept = format!(r#"{{"id":"{FIRST}","later":{{"a":[1]}},"members":[],"name":"New"}}"#);
    assert_eq!(groups(&keeper), [group(SECOND, "Two"), kept.clone(), third.clone()]);
    remove(&mut keeper, &SECOND.to_lowercase()).unwrap();
    remove(&mut keeper, SECOND).unwrap();
    assert_eq!(groups(&keeper), [kept, third]);
    assert_eq!(remove(&mut keeper, "' OR 1 = 1 --").unwrap_err().failure, Failure(MISMATCH));
    assert_eq!(groups(&keeper).len(), 2);
}

const RULE_ITEM: &str = r#"{"action":"allow","condition":{"app":{"kind":"any"},"direction":"outgoing","geo":{"any":{}},"interface":{"kind":"any"},"port":{"any":{}},"server":{"kind":"any"},"transport":"any","verifiedOnly":false},"createdAt":1700000000,"groupID":"","id":"","isEnabled":true,"isPriority":false,"lifetime":{"kind":"forever"},"matchCount":0,"name":"","notes":"","sortOrder":0}"#;

fn rule(id: &str, group: &str, order: i64, name: &str) -> String {
    let more = format!(r#"{{"id":"{id}","groupID":"{group}","sortOrder":{order},"name":"{name}"}}"#);
    let Some(Value::Object(mut rule)) = Value::read(RULE_ITEM.as_bytes()) else { panic!("no rule") };
    let Some(Value::Object(more)) = Value::read(more.as_bytes()) else { panic!("no members") };
    rule.retain(|(name, _)| !more.iter().any(|(other, _)| other == name));
    rule.extend(more);
    Value::Object(rule).write()
}

#[test]
fn rules_groups_and_profiles_have_their_columns() {
    let sample = Sample::of("");
    let mut keeper = open(&sample.path());
    let columns = |keeper: &Keeper| {
        let mut found = Vec::new();
        let add = |row: &mut crate::ffi::sqlite::Row| {
            found.push(format!("{}{}{}{}", row.text(1).unwrap(), row.text(2).unwrap(), row.whole(3), row.whole(4)));
        };
        keeper.with(RULE_COLUMNS, &[], add).unwrap();
        found
    };
    let list = |items: &[String]| format!("[{}]", items.join(","));
    super::save(&mut keeper, Table::Rules, list(&[rule(FIRST, THIRD, 3, "a"), rule(SECOND, &THIRD.to_lowercase(), -1, "b")]).as_bytes(), 0.0).unwrap();
    assert_eq!(columns(&keeper), [format!("{FIRST}{THIRD}31"), format!("{SECOND}{THIRD}-11")]);
    let off = rule(FIRST, SECOND, 7, "a").replace(r#""isEnabled":true"#, r#""isEnabled":false"#);
    super::save(&mut keeper, Table::Rules, list(&[off]).as_bytes(), 0.0).unwrap();
    assert_eq!(columns(&keeper), [format!("{FIRST}{SECOND}70"), format!("{SECOND}{THIRD}-11")]);
    let refused = list(&[rule(THIRD, THIRD, 1, "c"), "{}".to_owned()]);
    assert_eq!(super::save(&mut keeper, Table::Rules, refused.as_bytes(), 0.0).unwrap_err().failure, Failure(MISMATCH));
    assert_eq!(columns(&keeper).len(), 2);
    let ids = |ids: &[&str]| Value::List(ids.iter().map(|id| (*id).into()).collect()).write();
    assert_eq!(delete(&mut keeper, Table::Rules, ids(&[FIRST, "no id"]).as_bytes()).unwrap_err().failure, Failure(MISMATCH));
    assert_eq!(columns(&keeper).len(), 2);
    delete(&mut keeper, Table::RuleGroups, ids(&[THIRD]).as_bytes()).unwrap();
    assert_eq!(columns(&keeper), [format!("{FIRST}{SECOND}70")]);
    delete(&mut keeper, Table::Rules, ids(&[FIRST, THIRD]).as_bytes()).unwrap();
    assert_eq!(columns(&keeper).len(), 0);
}

fn texts(keeper: &Keeper, sql: Sql, column: i32) -> Vec<String> {
    let mut found = Vec::new();
    keeper.with(sql, &[], |row| found.extend(row.text(column))).unwrap();
    found
}

#[test]
fn every_table_keeps_what_a_later_version_saved() {
    let sample = Sample::of("");
    let mut keeper = open(&sample.path());
    let folder = |order: i64| format!(r#"{{"color":"gray","id":"{FIRST}","isEnabled":true,"name":"G","sortOrder":{order}}}"#);
    let profile = |order: i64| {
        format!(r#"{{"activatesOnEthernet":false,"autoSwitch":false,"enabledBlocklistIDs":[],"enabledGroupIDs":[],"id":"{SECOND}","incomingDefault":"deny","isFallback":true,"mode":"alert","name":"P","sortOrder":{order},"symbolName":"house","wifiNetworks":[]}}"#)
    };
    for (table, item) in [(Table::RuleGroups, folder(4)), (Table::Profiles, profile(-2))] {
        super::save(&mut keeper, table, format!("[{item}]").as_bytes(), 0.0).unwrap();
    }
    sample.change("UPDATE rule_groups SET json = CAST(replace(CAST(json AS TEXT), '\"name\"', '\"later\":1,\"name\"') AS BLOB);
         UPDATE profiles SET json = CAST(replace(CAST(json AS TEXT), '\"name\"', '\"later\":2,\"name\"') AS BLOB)");
    super::save(&mut keeper, Table::RuleGroups, format!("[{}]", folder(5)).as_bytes(), 0.0).unwrap();
    super::save(&mut keeper, Table::Profiles, format!("[{}]", profile(-3)).as_bytes(), 0.0).unwrap();
    let rows = texts(&keeper, GROUP_COLUMNS, 1);
    assert!(rows.len() == 2 && rows[0].starts_with(&format!("g{FIRST}5{{")) && rows[0].contains("\"later\":1"), "{rows:?}");
    assert!(rows[1].starts_with(&format!("p{SECOND}-3{{")) && rows[1].contains("\"later\":2"), "{rows:?}");
    delete(&mut keeper, Table::Profiles, format!(r#"["{SECOND}"]"#).as_bytes()).unwrap();
    assert_eq!(texts(&keeper, GROUP_COLUMNS, 1).len(), 1);
    delete(&mut keeper, Table::RuleGroups, format!(r#"["{FIRST}"]"#).as_bytes()).unwrap();
    assert_eq!(texts(&keeper, GROUP_COLUMNS, 1).len(), 0);
}

#[test]
fn a_restore_finds_nothing_of_the_setup() {
    let sample = sample();
    let mut keeper = open(&sample.path());
    let rows = |keeper: &Keeper| {
        let mut count = 0;
        keeper.with(SETUP_ROWS, &[], |row| count = row.whole(0)).unwrap();
        count
    };
    assert_eq!(rows(&keeper), 10);
    delete_all(&mut keeper).unwrap();
    assert_eq!(rows(&keeper), 0);
    let mut saved = 0;
    keeper.with(SETTING, &[Bound::Text("a")], |_| saved += 1).unwrap();
    assert_eq!(saved, 1);
}

#[test]
fn a_setting_is_put_aside_and_back() {
    use super::settings::{move_setting, save_setting, Move};
    let sample = Sample::of("");
    let mut keeper = open(&sample.path());
    let value = |keeper: &Keeper, key: &str| {
        let mut found = None;
        keeper.with(SETTING, &[Bound::Text(key)], |row| found = row.text(0)).unwrap();
        found
    };
    save_setting(&mut keeper, "mode", "one").unwrap();
    move_setting(&mut keeper, Move::Aside, "mode").unwrap();
    save_setting(&mut keeper, "mode", "two").unwrap();
    assert_eq!((value(&keeper, "mode").as_deref(), value(&keeper, "mode.unreadable").as_deref()), (Some("two"), Some("one")));
    move_setting(&mut keeper, Move::Back, "mode").unwrap();
    assert_eq!((value(&keeper, "mode").as_deref(), value(&keeper, "mode.unreadable")), (Some("one"), None));
    move_setting(&mut keeper, Move::Back, "mode").unwrap();
    assert_eq!(value(&keeper, "mode").as_deref(), Some("one"));
    move_setting(&mut keeper, Move::Delete, "mode").unwrap();
    assert_eq!(value(&keeper, "mode"), None);
    let id = r#""id":"1B4E28BA-2FA1-11D2-883F-0016D3CCA401""#;
    for (key, item) in [
        ("appSettings", "{MORE\"alertTimeout\":40}".to_owned()),
        ("schedules", format!(r#"[{{{id},MORE"name":"S","weekdays":[1],"windows":[]}}]"#)),
        ("hostGroups", format!(r#"[{{"entries":[],{id},MORE"name":"H"}}]"#)),
        ("portGroups", format!(r#"[{{{id},MORE"entries":[],"name":"P"}}]"#)),
    ] {
        save_setting(&mut keeper, key, &item.replace("MORE", "\"later\":1,")).unwrap();
        save_setting(&mut keeper, key, &item.replace("MORE", "")).unwrap();
        assert!(value(&keeper, key).unwrap().contains("\"later\":1"), "{key}");
    }
    let mut mark = 0;
    keeper.with(MARK, &[], |row| mark = row.whole(0)).unwrap();
    assert_ne!(mark, 0);
}

#[test]
fn what_cannot_be_read_stays_when_a_set_takes_the_place_of_the_rules() {
    let sample = sample();
    let mut keeper = open(&sample.path());
    super::save(&mut keeper, Table::Rules, format!("[{}]", rule(FIRST, THIRD, 3, "a")).as_bytes(), 0.0).unwrap();
    sample.change(&format!("UPDATE rules SET json = CAST(replace(CAST(json AS TEXT), '\"name\"', '\"later\":1,\"name\"') AS BLOB) WHERE id = '{FIRST}'"));
    let set = format!("[{},{}]", rule(SECOND, THIRD, 1, "b"), rule(FIRST, THIRD, 2, "c"));
    let group = format!(r#"[{{"color":"gray","id":"{THIRD}","isEnabled":true,"name":"G","sortOrder":1}}]"#);
    super::save(&mut keeper, Table::RuleGroups, group.as_bytes(), 0.0).unwrap();
    replace_rules(&mut keeper, b"[]", set.as_bytes(), 0.0).unwrap();
    assert!(!texts(&keeper, RULE_GROUP_ROWS, 0).contains(&THIRD.to_owned()));
    let rows = texts(&keeper, RULE_ROWS, 1);
    assert!(rows.iter().any(|row| row.contains("\"later\":1") && row.contains("\"name\":\"c\"")), "{rows:?}");
    assert_eq!(texts(&keeper, RULE_COLUMNS, 1).iter().skip_while(|id| *id != SECOND).collect::<Vec<_>>(), [SECOND, FIRST]);
    assert_eq!(replace_rules(&mut keeper, b"[]", b"[{}]", 0.0).unwrap_err().failure, Failure(MISMATCH));
    assert_eq!(texts(&keeper, RULE_COLUMNS, 1).len(), 4);
    replace_rules(&mut keeper, b"[]", b"[]", 0.0).unwrap();
    let mut left = Vec::new();
    for sql in [RULE_ROWS, RULE_GROUP_ROWS] {
        keeper.with(sql, &[], |row| left.extend(row.text(0))).unwrap();
    }
    left.sort();
    assert_eq!(left, ["g", "x", "y"]);
}

#[test]
fn one_that_cannot_be_saved_keeps_all_from_it() {
    let sample = sample();
    let mut keeper = open(&sample.path());
    let before = groups(&keeper);
    for list in [format!("[{},{{}}]", group(FIRST, "New")), group(FIRST, "New"), "[".to_owned(), String::new()] {
        assert_eq!(super::save(&mut keeper, Table::AppGroups, list.as_bytes(), 0.0).unwrap_err().failure, Failure(MISMATCH));
    }
    sample.change("CREATE TRIGGER refuse BEFORE INSERT ON app_groups WHEN NEW.json LIKE '%Three%' BEGIN SELECT RAISE(ABORT, 'refused'); END");
    assert_eq!(save(&mut keeper, &[group(FIRST, "New"), group(THIRD, "Three")]).unwrap_err().message, "refused");
    assert_eq!((groups(&keeper), keeper.depth()), (before, 0));
    save(&mut keeper, &[]).unwrap();
}

#[test]
fn a_database_that_is_busy_or_only_read_says_so() {
    let sample = sample();
    let mut keeper = open(&sample.path());
    let before = groups(&keeper);
    let other = sample.writer();
    other.change("BEGIN IMMEDIATE");
    assert_eq!(save(&mut keeper, &[group(FIRST, "New")]).unwrap_err().failure, Failure(5));
    other.change("COMMIT");
    let mut reader = Keeper::open(sample.path().to_str().unwrap().as_bytes(), Access::ReadOnly).ok().unwrap();
    assert_eq!(save(&mut reader, &[group(FIRST, "New")]).unwrap_err().failure, Failure(8));
    assert_eq!((groups(&keeper), keeper.depth()), (before, 0));
    save(&mut keeper, &[group(FIRST, "New")]).unwrap();
}

#[test]
fn the_copy_has_the_setup_and_no_history() {
    let sample = sample();
    let (_keeper, target) = (open(&sample.path()), sample.folder.join("Backups").join("copy.sqlite"));
    copy_setup(&sample.path(), &target).unwrap();
    check(&target, &sample.path()).unwrap();
    let flushed: Vec<_> = FLUSHED.take().iter().map(|path| path.file_name().unwrap().to_owned()).collect();
    assert_eq!(flushed, ["copy.sqlite", "copy.sqlite", "Backups"]);
    assert_eq!(fs::metadata(&target).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(fs::read_dir(target.parent().unwrap()).unwrap().count(), 1);
    let copy = open(&target);
    assert_eq!((copy.version(), groups(&copy)), (Ok(11), groups(&open(&sample.path()))));
    drop(copy);
    let text = |path: &Path| fs::read(path).unwrap().windows(10).any(|part| part == b"program-17");
    assert!(text(&sample.path()) || text(&sample.folder.join("engf.sqlite-wal")));
    assert!(!text(&target));
}

#[test]
fn a_copy_that_differs_is_no_copy() {
    let changes = [
        "UPDATE settings SET value = 'x' WHERE key = 'b'", "UPDATE settings SET key = 'c' WHERE key = 'b'", "UPDATE settings SET rowid = 9 WHERE key = 'b'", "UPDATE settings SET value = x'' WHERE key = 'b'", "INSERT INTO settings VALUES ('c', '')", "UPDATE blocklists SET id = 'm'", "UPDATE rule_groups SET sort_order = 0", "UPDATE rule_groups SET json = x''", "UPDATE rules SET group_id = 'h' WHERE id = 'x'",
        "UPDATE rules SET sort_order = 2 WHERE id = 'x'", "UPDATE rules SET enabled = 1", "UPDATE rules SET json = x'00' WHERE id = 'x'",
        "UPDATE rules SET json = '' WHERE id = 'y'", "UPDATE rules SET rowid = 10 WHERE id = 'x'", "DELETE FROM rules WHERE id = 'x'",
        "UPDATE app_groups SET json = x'' WHERE rowid = 3", "INSERT INTO app_groups VALUES ('z', x'')", "UPDATE profiles SET sort_order = 0", "UPDATE profiles SET json = x''",
        "UPDATE blocklists SET sort_order = 1", "UPDATE blocklists SET enabled = 0", "UPDATE blocklists SET json = x''", "DELETE FROM blocklist_entries WHERE list_id = 'gone'",
        "UPDATE blocklist_entries SET value = 'd.example' WHERE value = 'a.example'", "INSERT INTO blocklist_entries VALUES ('l', 'e.example')",
    ];
    for change in changes {
        let sample = sample();
        let copy = sample.folder.join("copy.sqlite");
        fill(&copy, &sample.path()).unwrap();
        check(&copy, &sample.path()).unwrap();
        sample.change(change);
        assert_eq!(check(&copy, &sample.path()).unwrap_err().failure, Failure(MISMATCH), "{change}");
    }
}

#[test]
fn the_copy_is_made_once() {
    let sample = sample();
    let target = sample.folder.join("Backups").join("copy.sqlite");
    copy_setup(&sample.path(), &target).unwrap();
    let first = fs::read(&target).unwrap();
    sample.change("DELETE FROM app_groups");
    fs::create_dir(target.parent().unwrap().join(".copy-99999999-7")).unwrap();
    let mut keeper = open(&sample.path());
    let other = sample.writer();
    other.change("BEGIN IMMEDIATE");
    crate::store::before::copy_setup(&mut keeper, &sample.path(), &target).unwrap();
    other.change("COMMIT");
    assert_eq!(fs::read(&target).unwrap(), first);
    assert_eq!(fs::read_dir(target.parent().unwrap()).unwrap().count(), 1);
}

#[test]
fn only_a_file_that_opens_is_the_copy() {
    let sample = sample();
    let folder = sample.folder.join("Backups");
    let (target, other) = (folder.join("copy.sqlite"), sample.folder.join("other.sqlite"));
    copy_setup(&sample.path(), &other).unwrap();
    fs::create_dir(&folder).unwrap();
    let mut damaged = fs::read(&other).unwrap();
    damaged.truncate(5_000);
    let place: [&dyn Fn(); 5] = [
        &|| fs::write(&target, "").unwrap(), &|| fs::write(&target, "text".repeat(2_000)).unwrap(), &|| fs::write(&target, &damaged).unwrap(),
        &|| std::os::unix::fs::symlink(&other, &target).unwrap(), &|| { fs::copy(Sample::of("CREATE TABLE t (a)").path(), &target).unwrap(); },
    ];
    for (number, place) in place.iter().enumerate() {
        place();
        copy_setup(&sample.path(), &target).unwrap();
        assert!(fs::symlink_metadata(&target).unwrap().is_file(), "{number}");
        check(&target, &sample.path()).unwrap();
        fs::remove_file(&target).unwrap();
    }
    fs::create_dir(&target).unwrap();
    assert!(matches!(copy_setup(&sample.path(), &target), Err(CopyFailure::File(_))));
    assert_eq!(fs::read_dir(&folder).unwrap().count(), 1);
}

#[test]
fn keys_and_what_was_only_seen_stay_out_of_the_copy() {
    let sample = sample();
    let settings = r#"{"a\/b":1.50,"censysToken":"hunter2","openHashToken":"hunter2","shodanAPIKey":"hunter2","threatIntelAPIKey":"hunter2","threatIntelBackups":[{"apiKey":"hunter2","provider":"otx"}],"threatIntelParkedKeys":{"otx":"hunter2"},"urlscanAPIKey":"hunter2"}"#;
    let list = |auth: &str| format!(r#"{{"feedAuth":{auth},"name":"L"}}"#);
    sample.change(&format!(
        "INSERT INTO settings VALUES ('appSettings', '{settings}'), ('appSettings.unreadable', '{{\"apiKey\":\"hunter2'), ('programCountries', 'hunter2'), ('programCountries.unreadable', 'hunter2'), ('nvd', 'hunter2'), ('mode', 'alert');
         UPDATE blocklists SET json = CAST('{}' AS BLOB)", list(r#"{"apiKey":"hunter2","username":"u"}"#)));
    let target = sample.folder.join("Backups").join("copy.sqlite");
    copy_setup(&sample.path(), &target).unwrap();
    assert!(!fs::read(&target).unwrap().windows(7).any(|part| part == b"hunter2"));
    let copy = open(&target);
    let read = |sql, values: &[Bound]| {
        let mut found = Vec::new();
        copy.with(sql, values, |row| found.extend(row.text(0))).unwrap();
        found
    };
    let expected = settings.replace(r#"{"otx":"hunter2"}"#, "{}").replace("hunter2", "");
    assert_eq!(read(SETTING, &[Bound::Text("appSettings")]), [expected]);
    assert_eq!(read(SETTING, &[Bound::Text("mode")]), ["alert"]);
    for key in ["appSettings.unreadable", "programCountries", "programCountries.unreadable", "nvd"] {
        assert_eq!(read(SETTING, &[Bound::Text(key)]).len(), 0, "{key}");
    }
    assert_eq!(read(BLOCKLISTS, &[]), [list(r#"{"apiKey":"","username":"u"}"#)]);
}

#[test]
fn no_secret_in_an_address_is_in_the_copy() {
    let sample = sample();
    let settings = r#"{"aiEndpointURL":"https:\/\/u:hunter2@ai.example\/v1","dnsAppResolvers":["com.example.a=https:\/\/dns.example\/hunter2"],"dnsUpstreamURL":"https:\/\/dns.example\/hunter2","exitLookupURL":"https:\/\/exit.example?token=hunter2","mode":1,"threatIntelBackups":[{"apiKey":"","baseURL":"https:\/\/x.example?key=hunter2"}],"threatIntelBaseURL":"http:\/\/x.example?key=hunter2","webhookURL":"https:\/\/api.telegram.org\/bothunter2\/sendMessage"}"#;
    let list = |kind: &str, url: &str| format!(r#"{{"name":"L","source":{{"{kind}":{{"url":"{url}"}}}}}}"#);
    let secret = r"https:\/\/user:hun@ter2:hunter2@lists.example:8443\/a\/b.txt?key=hunter2#hunter2";
    let subscriptions = |url: &str| format!(r#"[{{"groupID":"g","url":"{url}"}}]"#);
    sample.change(&format!(
        "INSERT INTO settings VALUES ('appSettings', '{settings}'), ('ruleSubscriptions', '{}'), ('hostsOriginal', '# a url, no apiKey');
         UPDATE blocklists SET json = CAST('{}' AS BLOB); INSERT INTO blocklists VALUES ('m', 1, 1, CAST('{}' AS BLOB))",
        subscriptions(secret), list("remote", secret), list("subscribed", r"https:\/\/lists.example?hunter2@x")));
    let target = sample.folder.join("Backups").join("copy.sqlite");
    copy_setup(&sample.path(), &target).unwrap();
    let bytes = fs::read(&target).unwrap();
    for secret in ["hunter2", "user:", "ter2"] {
        assert!(!bytes.windows(secret.len()).any(|part| part == secret.as_bytes()), "{secret}");
    }
    let copy = open(&target);
    let read = |sql, values: &[Bound]| {
        let mut found = Vec::new();
        copy.with(sql, values, |row| found.extend(row.text(0))).unwrap();
        found
    };
    let plain = r"https:\/\/lists.example:8443\/a\/b.txt";
    assert_eq!(read(BLOCKLISTS, &[]), [list("remote", plain), list("subscribed", r"https:\/\/lists.example")]);
    assert_eq!(read(SETTING, &[Bound::Text("ruleSubscriptions")]), [subscriptions(plain)]);
    assert_eq!(read(SETTING, &[Bound::Text("hostsOriginal")]), ["# a url, no apiKey"]);
    let expected = r#"{"aiEndpointURL":"","dnsAppResolvers":[],"dnsUpstreamURL":"","exitLookupURL":"","mode":1,"threatIntelBackups":[{"apiKey":"","baseURL":""}],"threatIntelBaseURL":"","webhookURL":""}"#;
    assert_eq!(read(SETTING, &[Bound::Text("appSettings")]), [expected]);
}

fn damage(path: &Path) {
    let mut root = 0;
    open(path).with(INDEX_PAGE, &[], |row| root = row.whole(0)).unwrap();
    let mut bytes = fs::read(path).unwrap();
    let page = usize::from(u16::from_be_bytes([bytes[16], bytes[17]]));
    let start = (usize::try_from(root).unwrap() - 1) * page;
    bytes[start..start + page].fill(0);
    fs::write(path, bytes).unwrap();
}

#[test]
fn a_damaged_copy_is_replaced_until_something_is_written() {
    let sample = sample();
    let (path, target) = (sample.path(), sample.folder.join("Backups").join("copy.sqlite"));
    let damaged_as_made = |copy: &Path, live: &Path| {
        damage(copy);
        check(copy, live)
    };
    assert!(matches!(copy_checked(&mut open(&path), &path, &target, damaged_as_made), Err(CopyFailure::Database(trouble)) if trouble.failure == Failure(MISMATCH)));
    assert_eq!(fs::read_dir(target.parent().unwrap()).unwrap().count(), 0);
    copy_setup(&path, &target).unwrap();
    damage(&target);
    copy_setup(&path, &target).unwrap();
    check(&target, &path).unwrap();

    let mark = |path: &Path| { let mut mark = 0; open(path).with(MARK, &[], |row| mark = row.whole(0)).unwrap(); mark };
    assert_eq!((mark(&path), mark(&target)), (0, 0));
    let mut keeper = open(&path);
    sample.change("CREATE TRIGGER refuse BEFORE INSERT ON app_groups BEGIN SELECT RAISE(ABORT, 'refused'); END");
    save(&mut keeper, &[group(THIRD, "Three")]).unwrap_err();
    assert_eq!(mark(&path), 0);
    remove(&mut keeper, SECOND).unwrap();
    assert_eq!(mark(&path).to_be_bytes()[4..], *b"eNGF");
    keeper.rewrite().unwrap();
    assert_ne!(mark(&path), 0);
    damage(&target);
    let damaged = fs::read(&target).unwrap();
    copy_setup(&path, &target).unwrap();
    assert_eq!(fs::read(&target).unwrap(), damaged);
    fs::remove_file(&target).unwrap();
    let other = sample.writer();
    other.change("BEGIN IMMEDIATE");
    crate::store::before::copy_setup(&mut keeper, &path, &target).unwrap();
    other.change("COMMIT");
    assert!(!target.exists());
}

#[test]
fn what_was_written_meanwhile_is_not_copied_as_before() {
    let sample = sample();
    let (path, target) = (sample.path(), sample.folder.join("copy.sqlite"));
    let mut keeper = open(&path);
    let other = std::cell::RefCell::new(open(&path));
    MEANWHILE.set(Some(Box::new(move || remove(&mut other.borrow_mut(), SECOND).unwrap())));
    crate::store::before::copy_setup(&mut keeper, &path, &target).unwrap();
    assert!(!target.exists());
}

#[test]
fn without_the_copy_there_is_an_error_and_nothing_left() {
    let sample = sample();
    let folder = sample.folder.join("Backups");
    fs::create_dir(&folder).unwrap();
    let target = folder.join("copy.sqlite");
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o500)).unwrap();
    assert!(matches!(copy_setup(&sample.path(), &target), Err(CopyFailure::File(error)) if error.raw_os_error() == Some(13)));
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o700)).unwrap();
    let differs = |_: &Path, _: &Path| Err(Trouble { failure: Failure(MISMATCH), message: String::new() });
    let mut keeper = open(&sample.path());
    assert!(matches!(copy_checked(&mut keeper, &sample.path(), &target, differs), Err(CopyFailure::Database(trouble)) if trouble.failure == Failure(MISMATCH)));
    assert_eq!(keeper.depth(), 0);
    sample.writer().change("BEGIN IMMEDIATE; COMMIT");
    sample.change("DROP TABLE rules");
    assert!(matches!(crate::store::before::copy_setup(&mut keeper, &sample.path(), &target), Err(CopyFailure::Database(_))));
    assert_eq!((keeper.depth(), fs::read_dir(&folder).unwrap().count()), (0, 0));
}

#[test]
fn several_that_make_the_copy_at_once_all_have_it() {
    for _ in 0..10 {
        let sample = sample();
        let (path, target) = (sample.path(), sample.folder.join("Backups").join("copy.sqlite"));
        let is_done = std::sync::atomic::AtomicBool::new(false);
        let make = || loop {
            match copy_setup(&path, &target) {
                Err(CopyFailure::Database(trouble)) if trouble.failure == Failure(5) => {}
                made => return made.map_err(|failure| format!("{failure:?}")),
            }
        };
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let writer = sample.writer();
                while !is_done.load(std::sync::atomic::Ordering::Relaxed) {
                    writer.tries("UPDATE rule_groups SET sort_order = sort_order + 1");
                    std::thread::sleep(std::time::Duration::from_micros(300));
                }
            });
            let made: Vec<_> = (0..4).map(|_| scope.spawn(make)).collect();
            let made: Vec<_> = made.into_iter().map(|one| one.join().ok()).collect();
            is_done.store(true, std::sync::atomic::Ordering::Relaxed);
            assert_eq!(made, vec![Some(Ok(())); 4]);
        });
        assert_eq!(groups(&open(&target)).len(), 2);
    }
}

#[test]
fn one_made_meanwhile_is_enough() {
    let sample = sample();
    let (path, target) = (sample.path(), sample.folder.join("copy.sqlite"));
    let mut keeper = open(&path);
    let other = sample.writer();
    other.change("BEGIN IMMEDIATE");
    let (live, copy) = (path.clone(), target.clone());
    MEANWHILE.set(Some(Box::new(move || fill(&copy, &live).unwrap())));
    crate::store::before::copy_setup(&mut keeper, &path, &target).unwrap();
    other.change("COMMIT");
}

#[test]
fn one_that_waited_does_not_copy_what_was_written_meanwhile() {
    let sample = sample();
    let (path, target) = (sample.path(), sample.folder.join("copy.sqlite"));
    let mut keeper = open(&path);
    let (other, live, copy) = (sample.writer(), path.clone(), target.clone());
    MEANWHILE.set(Some(Box::new(move || {
        fill(&copy, &live).unwrap();
        other.change("DELETE FROM app_groups");
    })));
    crate::store::before::copy_setup(&mut keeper, &path, &target).unwrap();
    assert_eq!((groups(&open(&target)).len(), groups(&keeper).len()), (2, 0));
}

#[test]
fn nobody_writes_while_the_copy_is_made() {
    let sample = sample();
    let (path, target) = (sample.path(), sample.folder.join("Backups").join("copy.sqlite"));
    let refused = std::cell::Cell::new(false);
    let with_a_writer = |copy: &Path, live: &Path| {
        refused.set(sample.writer().tries("UPDATE profiles SET sort_order = 9") == 5);
        check(copy, live)
    };
    copy_checked(&mut open(&path), &path, &target, with_a_writer).unwrap();
    assert!(refused.get());
}

fn list(name: &str, more: &str) -> String {
    let fields = r#""blockedToday":3,"entries":[],"isEnabled":false,"kind":"domains""#;
    format!(r#"{{{fields},"id":"{FIRST}","name":"{name}","reportsOnly":false,"scope":"allApps","sortOrder":-7,"source":{{"imported":{{"path":"a.txt"}}}},"updatedAt":0{more}}}"#)
}

fn names(texts: &[&str]) -> Names {
    let mut names = Names::default();
    texts.iter().for_each(|text| names.add(text.as_bytes(), 0));
    names
}

fn lists(keeper: &Keeper) -> (Vec<String>, Vec<String>) {
    let (mut lists, mut entries) = (Vec::new(), Vec::new());
    keeper.with(BLOCKLISTS, &[], |row| lists.extend(row.text(0))).unwrap();
    keeper.with(ENTRIES, &[Bound::Text(FIRST)], |row| entries.extend(row.text(0))).unwrap();
    (lists, entries)
}

#[test]
fn a_list_and_its_entries_are_one() {
    let sample = Sample::of("");
    let mut keeper = open(&sample.path());
    sample.change("CREATE TRIGGER one BEFORE INSERT ON blocklists WHEN NEW.sort_order <> -7 OR NEW.enabled <> 0 OR typeof(NEW.json) <> 'blob' BEGIN SELECT RAISE(ABORT, 'not as saved'); END");
    save_blocklist(&mut keeper, list("One", "").as_bytes(), Some(&names(&["b.example", "a.example", "b.example", "ż.example"])), false, 0.0).unwrap();
    let (saved, entries) = lists(&keeper);
    assert_eq!((saved.len(), entries), (1, ["a.example", "b.example", "ż.example"].map(str::to_owned).to_vec()));
    sample.change(r#"UPDATE blocklists SET json = CAST(replace(CAST(json AS TEXT), '"id"', '"aLater":{"a":[1]},"id"') AS BLOB)"#);
    save_blocklist(&mut keeper, list("Two", "").as_bytes(), None, false, 0.0).unwrap();
    assert!(lists(&keeper).0[0].contains("Two") && lists(&keeper).0[0].contains(r#""aLater":{"a":[1]}"#) && lists(&keeper).1.len() == 3);
    sample.change("DROP TRIGGER one; CREATE TRIGGER refuse BEFORE INSERT ON blocklist_entries WHEN NEW.value = 'd.example' BEGIN SELECT RAISE(ABORT, 'refused'); END");
    let before = lists(&keeper);
    assert_eq!(save_blocklist(&mut keeper, list("Three", "").as_bytes(), Some(&names(&["c.example", "d.example"])), false, 0.0).unwrap_err().message, "refused");
    assert_eq!((lists(&keeper), keeper.depth()), (before, 0));
    save_blocklist(&mut keeper, list("Three", "").as_bytes(), Some(&names(&[])), false, 0.0).unwrap();
    assert_eq!(lists(&keeper).1.len(), 0);
    save_blocklist(&mut keeper, list("Three", "").as_bytes(), Some(&names(&["c.example"])), false, 0.0).unwrap();
    delete_blocklist(&mut keeper, FIRST).unwrap();
    assert_eq!(lists(&keeper), (vec![], vec![]));
}

#[test]
fn the_key_of_an_early_build_stays_until_it_is_moved() {
    let sample = Sample::of("");
    let mut keeper = open(&sample.path());
    save_blocklist(&mut keeper, list("One", "").as_bytes(), None, false, 0.0).unwrap();
    let early = r#"json = CAST(replace(CAST(json AS TEXT), '"id"', '"feedAuth":{"apiKey":"made / up","later":1,"username":"u"},"id"') AS BLOB)"#;
    let auth = r#","feedAuth":{"username":"v"}"#;
    let mut has = |new: &str, drops: bool| {
        sample.change(&format!("UPDATE blocklists SET {early} WHERE json NOT LIKE '%apiKey%'"));
        save_blocklist(&mut keeper, new.as_bytes(), None, drops, 0.0).unwrap();
        let text = lists(&keeper).0.remove(0);
        assert!(text.matches("apiKey").count() < 2, "{text}");
        (text.contains(r#""feedAuth":{"apiKey":"made \/ up""#), text.contains("made"), text.contains("feedAuth"))
    };
    assert_eq!(has(&list("Two", auth), false), (true, true, true));
    assert_eq!(has(&list("Three", auth), false), (true, true, true));
    assert_eq!(has(&list("Three", auth), true), (false, false, true));
    sample.change("DELETE FROM blocklists");
    save_blocklist(&mut open(&sample.path()), list("One", "").as_bytes(), None, false, 0.0).unwrap();
    assert_eq!(has(&list("Four", ""), false), (false, false, false));
}

const FOLDER: &str = "ENGF_TEST_FOLDER";
const STATEMENT: &str = "ENGF_TEST_STATEMENT";

#[test]
fn child() {
    let Ok(folder) = env::var(FOLDER) else { return };
    let (path, target) = (Path::new(&folder).join("engf.sqlite"), Path::new(&folder).join("Backups").join("copy.sqlite"));
    end_before(env::var(STATEMENT).unwrap().parse().unwrap());
    let mut keeper = open(&path);
    crate::store::before::copy_setup(&mut keeper, &path, &target).unwrap();
    save(&mut keeper, &[group(FIRST, "New"), group(THIRD, "Three")]).unwrap();
    remove(&mut keeper, SECOND).unwrap();
    save_blocklist(&mut keeper, list("One", "").as_bytes(), Some(&names(&["c.example", "d.example"])), false, 0.0).unwrap();
    save_blocklist(&mut keeper, list("Two", "").as_bytes(), Some(&names(&["e.example"])), false, 0.0).unwrap();
    delete_blocklist(&mut keeper, FIRST).unwrap();
}

#[test]
fn a_kill_at_any_statement() {
    let (mut seen, mut states, mut without_copy, mut ended) = (Vec::new(), Vec::new(), 0, false);
    for statement in 1..200 {
        let sample = sample();
        let old = groups(&open(&sample.path()));
        let mut child = Command::new(env::current_exe().unwrap());
        child.args(["--exact", "store::write::tests::child"]).env(FOLDER, &sample.folder).env(STATEMENT, statement.to_string());
        ended = child.output().unwrap().status.success();
        let (now, (saved, entries)) = { let keeper = open(&sample.path()); (groups(&keeper), lists(&keeper)) };
        let state = match saved.iter().find(|list| list.contains(FIRST)).map(|list| list.contains("One")) {
            None => (0, vec![]),
            Some(true) => (1, vec!["c.example", "d.example"]),
            Some(false) => (2, vec!["e.example"]),
        };
        assert_eq!(entries, state.1, "{statement}");
        if states.last() != Some(&state.0) {
            states.push(state.0);
        }
        let target = sample.folder.join("Backups").join("copy.sqlite");
        if target.exists() {
            assert_eq!(groups(&open(&target)), old, "{statement}");
        } else {
            without_copy += 1;
            assert_eq!(now, old, "{statement}");
        }
        if seen.last() != Some(&now) {
            seen.push(now);
        }
        if ended {
            break;
        }
    }
    assert_eq!((ended, seen.iter().map(Vec::len).collect::<Vec<_>>()), (true, vec![2, 3, 2]));
    assert_eq!(states, [0, 1, 2, 0]);
    assert!(without_copy > 14);
}
