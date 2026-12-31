use super::*;
use crate::ffi::sqlite::keeper::Access;

fn open() -> Keeper {
    let mut keeper = Keeper::open(b"", Access::Memory).ok().unwrap();
    keeper.prepare(crate::ffi::sqlite::migrations::STEPS.len()).unwrap();
    keeper
}

fn entry(w: &mut Writer, at: f64, app: &str) {
    w.real(at);
    [app, "App", "allow", "a.example", "192.0.2.1"].into_iter().for_each(|text| w.text(text));
    w.whole(443);
    ["tcp", "outgoing", "en0", "PL", "Rule"].into_iter().for_each(|text| w.text(text));
    [7, 0].into_iter().for_each(|number| w.whole(number));
    ["", "", "/App", ""].into_iter().for_each(|text| w.text(text));
    w.whole(-1);
    w.text("");
    [None::<&str>; 3].into_iter().for_each(|text| w.optional_text(text));
    w.text("");
}

fn entries(times: &[f64]) -> Vec<u8> {
    let mut w = Writer::default();
    w.list(times, |w, at| entry(w, *at, "app"));
    w.bytes
}

fn route(now: f64) -> Vec<u8> {
    let mut w = Writer::default();
    ["blocked", "utun4"].into_iter().for_each(|text| w.text(text));
    w.optional_text(None::<&str>);
    ["app", "a.example", "tcp", "outgoing"].into_iter().for_each(|text| w.text(text));
    w.whole(443);
    [0.0, now].into_iter().for_each(|time| w.real(time));
    w.bytes
}

fn prune(before: f64, keeping: i64) -> Vec<u8> {
    let mut w = Writer::default();
    w.real(before);
    w.whole(keeping);
    w.bytes
}

fn count(keeper: &Keeper) -> i64 {
    let mut count = 0;
    keeper.with(LOG_ENDS, &[], |row| count = row.whole(0)).unwrap();
    count
}

#[test]
fn a_block_that_is_cut_or_too_long_writes_nothing() {
    let (mut keeper, mut changes) = (open(), Changes::default());
    let block = entries(&[1.0, 2.0]);
    for length in 0..block.len() {
        assert!(write(&mut keeper, &mut changes, Write::Entries, &block[..length]).is_err(), "{length}");
    }
    let longer = [block.as_slice(), &[0]].concat();
    assert!(write(&mut keeper, &mut changes, Write::Entries, &longer).is_err());
    assert_eq!(count(&keeper), 0);
    write(&mut keeper, &mut changes, Write::Entries, &block).unwrap();
    assert_eq!(count(&keeper), 2);
}

#[test]
fn no_block_makes_it_panic() {
    let (mut keeper, mut changes) = (open(), Changes::default());
    for number in 0..=u8::MAX {
        for block in [&[][..], &[0xFF; 64], &[0; 200]] {
            if let Some(what) = Write::numbered(number) {
                let _ = write(&mut keeper, &mut changes, what, block);
            }
            if let Some(what) = Question::numbered(number) {
                let _ = read(&keeper, what, block);
            }
        }
    }
    assert!(Write::numbered(11).is_none() && Question::numbered(7).is_none());
}

#[test]
fn only_the_newest_routes_are_remembered_and_the_log_still_gets_all() {
    let (mut keeper, mut changes, log) = (open(), Changes::default(), SharedLog::default());
    let times: Vec<_> = (0..JOURNAL_LIMIT + 10).map(|number| number as f64 / 100.0).collect();
    write(&mut keeper, &mut changes, Write::Entries, &entries(&times)).unwrap();
    refresh(&keeper, &changes, &log, None).unwrap();
    for _ in &times {
        write(&mut keeper, &mut changes, Write::Route, &route(60.0)).unwrap();
    }
    assert_eq!((changes.routes, changes.journal.len()), (times.len() as u64, JOURNAL_LIMIT));
    refresh(&keeper, &changes, &log, Some(0.0)).unwrap();
    let log = log.lock();
    assert!((1..=times.len() as i64).all(|seq| log.0.entry(seq).unwrap().1.collect::<Vec<_>>()[crate::log::ROUTE] == "blocked"));
}

#[test]
fn entries_removed_out_of_order_are_not_taken_for_those_after_them() {
    let (mut keeper, mut changes, log) = (open(), Changes::default(), SharedLog::default());
    write(&mut keeper, &mut changes, Write::Entries, &entries(&[100.0, 101.0, 1.0])).unwrap();
    refresh(&keeper, &changes, &log, None).unwrap();
    write(&mut keeper, &mut changes, Write::PruneLog, &prune(50.0, 100)).unwrap();
    assert_eq!(changes.removals, 1);
    write(&mut keeper, &mut changes, Write::Entries, &entries(&[102.0])).unwrap();
    refresh(&keeper, &changes, &log, Some(102.0)).unwrap();
    assert_eq!(log.lock().0.entry(3).unwrap().0.at, 102.0);
    write(&mut keeper, &mut changes, Write::PruneLog, &prune(100.5, 100)).unwrap();
    write(&mut keeper, &mut changes, Write::PruneLog, &prune(0.0, 1)).unwrap();
    assert_eq!((changes.removals, count(&keeper)), (1, 1));
    refresh(&keeper, &changes, &log, Some(102.0)).unwrap();
    let log = log.lock();
    assert_eq!((log.0.len(), log.0.first()), (1, 3));
}
