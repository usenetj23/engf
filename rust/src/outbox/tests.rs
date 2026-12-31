use super::*;

fn outbox(waiting: usize) -> Outbox {
    Outbox::new(Limits { waiting, reverts: 2, programs: 2, interval: 1.0 })
}

fn key(text: &str) -> Key {
    text.as_bytes().into()
}

fn bytes(sent: u64, received: u64, at: f64) -> Bytes {
    Bytes { sent, received, at }
}

fn numbers(items: &[Item]) -> Vec<u64> {
    items.iter().map(|item| item.number).collect()
}

#[test]
fn bytes_are_summed_and_go_out_once_per_interval() {
    let mut outbox = outbox(100);
    outbox.release(10.0);
    let opened = outbox.add(News::Plain);
    let a = outbox.add(News::Traffic(key("a"), bytes(1, 2, 5.0)));
    let app = outbox.add(News::Sample(key("app"), 7, bytes(1, 2, 5.0)));
    assert_eq!([outbox.add(News::Traffic(key("a"), bytes(u64::MAX, 2, 4.0))), outbox.add(News::Sample(key("app"), 7, bytes(3, 4, 6.0)))], [a, app]);
    assert_eq!(numbers(&outbox.take(10.9)), [opened]);
    assert!(outbox.waits());
    assert_eq!(
        outbox.take(11.0),
        [Item { number: a, form: Form::Bytes(bytes(u64::MAX, 4, 5.0)) }, Item { number: app, form: Form::Bytes(bytes(4, 6, 6.0)) }]
    );
    outbox.add(News::Traffic(key("a"), bytes(1, 2, 5.0)));
    assert!(outbox.take(11.9).is_empty() && outbox.take(12.0).len() == 1);
    assert!(!outbox.waits() && outbox.take(99.0).is_empty());
}

#[test]
fn the_last_bytes_of_a_connection_go_before_its_close() {
    let mut outbox = outbox(100);
    outbox.release(10.0);
    let a = outbox.add(News::Traffic(key("a"), bytes(1, 2, 5.0)));
    let b = outbox.add(News::Traffic(key("b"), bytes(1, 2, 5.0)));
    let (alert, closed) = (outbox.add(News::Plain), outbox.add(News::Closed(key("a"))));
    assert_eq!(numbers(&outbox.take(10.5)), [alert, a, closed]);
    assert_eq!(numbers(&outbox.take(11.0)), [b]);
}

#[test]
fn a_full_outbox_drops_the_oldest_and_says_so() {
    let mut outbox = outbox(8);
    let first: Vec<u64> = (0..7).map(|_| outbox.add(News::Plain)).collect();
    assert!(outbox.dropped().is_empty());
    let last = outbox.add(News::Plain);
    assert_eq!(outbox.dropped(), first[..2]);
    let again: Vec<u64> = (0..5).map(|_| outbox.add(News::Again)).collect();
    assert!(outbox.dropped().is_empty());
    let left = [&first[2..], &[last], &again].concat();
    assert_eq!(numbers(&outbox.take(0.0)), left);
}

#[test]
fn bytes_that_wait_are_limited_too() {
    let mut outbox = outbox(8);
    let sums: Vec<u64> = (0..8).map(|n| outbox.add(News::Traffic(key(&n.to_string()), bytes(1, 1, 0.0)))).collect();
    assert!(!outbox.waits());
    assert_eq!(outbox.dropped(), sums[..2]);
    assert_ne!(outbox.add(News::Traffic(key("7"), bytes(1, 1, 0.0))), sums[7]);
}

#[test]
fn notices_wait_apart_and_go_first() {
    let mut outbox = outbox(8);
    let (locked, unread) = (outbox.add(News::Fault(key("keyUnavailable"))), outbox.add(News::Fault(key("unusableSaved"))));
    let reverts: Vec<u64> = (0..3).map(|_| outbox.add(News::Revert)).collect();
    let disk = outbox.add(News::Fault(key("notSaved")));
    assert_eq!(outbox.dropped(), [reverts[0]]);
    let key_late = outbox.add(News::Fault(key("keyLate")));
    let disk_again = outbox.add(News::Fault(key("notSaved")));
    assert_eq!(outbox.dropped(), [locked, unread, disk]);
    for _ in 0..20 {
        outbox.add(News::Plain);
    }
    assert_eq!(numbers(&outbox.take(0.0))[..4], [reverts[1], reverts[2], key_late, disk_again]);
}

#[test]
fn a_program_is_described_once_to_each_app() {
    let mut outbox = outbox(100);
    let mut now = 0.0;
    let mut is_described = |outbox: &mut Outbox, program: &str, description: u64| {
        now += 1.0;
        outbox.add(News::Sample(key(program), description, bytes(1, 1, 0.0)));
        matches!(outbox.take(now)[..], [Item { form: Form::Bytes(_), .. }])
    };
    assert_eq!([1, 1, 2, 2].map(|description| is_described(&mut outbox, "a", description)), [true, false, true, false]);
    assert_eq!(["b", "b", "c", "c"].map(|program| is_described(&mut outbox, program, 1)), [true, false, true, true]);
    outbox.new_app();
    assert!(is_described(&mut outbox, "a", 2));
}
