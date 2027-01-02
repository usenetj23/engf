use super::*;

fn readers() -> Readers {
    Readers::new(2, 2, 2)
}

#[test]
fn a_direction_has_one_reader_in_a_fixed_order() {
    let mut readers = readers();
    assert_eq!(readers.next(1, true), Reader::Rest);
    readers.look_up(1);
    readers.wait(1);
    readers.read_name(1);
    assert!(readers.inspect(1, true));
    assert_eq!((readers.next(1, true), readers.next(1, false)), (Reader::Inspection, Reader::Inspection));
    readers.end_inspection(1);
    assert_eq!(readers.next(1, true), Reader::Name);
    assert_eq!((readers.next(1, false), readers.next(1, false)), (Reader::Judgement, Reader::Undecided));
    assert_eq!(readers.state(1), state::JUDGED | state::LOOKUP | state::NAMED);
    readers.forget(1);
    assert_eq!((readers.next(1, true), readers.len(), readers.state(1)), (Reader::Rest, 0, 0));
}

#[test]
fn a_name_is_looked_for_only_so_often() {
    let mut readers = readers();
    readers.read_name(1);
    let looks = (0..NAME_READS).filter(|_| readers.name_read(1, true)).count();
    assert_eq!(looks, usize::from(NAME_READS) - 1);
    assert!(readers.is_empty());
    readers.read_name(1);
    assert!(!readers.name_read(1, false) && readers.is_empty());
    readers.read_name(1);
    readers.forget(1);
    assert!(!readers.name_read(1, true) && readers.is_empty());
}

#[test]
fn slots_are_given_back_once_however_an_inspection_ends() {
    for end in [Readers::end_inspection as fn(&mut Readers, u128), Readers::forget, Readers::refuse, Readers::renew, Readers::linger] {
        let mut readers = readers();
        assert!(readers.inspect(1, false) && readers.inspect(2, false) && !readers.inspect(3, false));
        for _ in 0..3 {
            end(&mut readers, 1);
        }
        readers.forget(1);
        assert!(readers.inspect(3, false) && !readers.inspect(4, false));
    }
}

#[test]
fn an_inspection_that_lingers_gives_its_slot_back_once() {
    for end in [Readers::end_inspection as fn(&mut Readers, u128), Readers::forget, Readers::refuse, Readers::renew, |readers, id| assert!(readers.inspect(id, false))] {
        let mut readers = readers();
        assert!(readers.inspect(1, false) && readers.inspect(2, false));
        readers.linger(1);
        assert_eq!(readers.slots, 1);
        end(&mut readers, 1);
        let begun_again = usize::from(readers.state(1) & state::INSPECTED != 0);
        assert_eq!(readers.slots, 1 + begun_again);
        assert_eq!(readers.inspect(3, false), begun_again == 0);
    }
}

#[test]
fn an_inspection_begun_again_takes_one_slot() {
    let mut readers = readers();
    assert!(readers.inspect(1, false) && readers.inspect(1, true) && readers.inspect(2, false));
    readers.forget(1);
    readers.forget(2);
    assert_eq!(readers.slots, 0);
}

#[test]
fn only_answers_to_queries_are_believed_and_once() {
    let mut readers = readers();
    readers.asked(1, 7, "a.example");
    assert!(!readers.answers(1, 7, "a.example"));
    readers.look_up(1);
    readers.asked(1, 7, "a.example");
    assert!(!readers.answers(1, 7, "b.example") && !readers.answers(1, 8, "a.example") && !readers.answers(2, 7, "a.example"));
    assert!(readers.answers(1, 7, "a.example") && !readers.answers(1, 7, "a.example"));
    for query in 0..3 {
        readers.asked(1, query, "a.example");
    }
    assert!(!readers.answers(1, 0, "a.example") && readers.answers(1, 2, "a.example"));
    assert_eq!(readers.rest(1, false, false), Rest::PassAndReadAll);
}

#[test]
fn a_late_flow_is_dropped_unless_the_proxy_has_it() {
    let mut readers = readers();
    readers.set_late(1, true);
    assert_eq!((readers.rest(1, true, false), readers.rest(1, true, true), readers.rest(1, false, true)), (Rest::Drop, Rest::PassAndWatch, Rest::Allow));
    readers.set_late(1, false);
    readers.set_late(2, false);
    assert!(readers.is_empty());
}

#[test]
fn refused_flows_do_not_pile_up() {
    let mut readers = readers();
    for id in [1, 1, 2, 3] {
        readers.refuse(id);
    }
    assert_eq!([1, 2, 3].map(|id| readers.is_refused(id)), [false, true, true]);
    readers.renew(2);
    readers.refuse(4);
    assert_eq!([2, 3, 4].map(|id| readers.is_refused(id)), [false, true, true]);
    assert_eq!((readers.refused.len(), readers.refusals.len()), (2, 2));
}

#[test]
fn a_flow_refused_again_after_its_id_was_renewed_is_the_newest() {
    let mut readers = readers();
    readers.refuse(1);
    readers.refuse(2);
    readers.renew(1);
    readers.refuse(1);
    readers.refuse(3);
    assert_eq!([1, 2, 3].map(|id| readers.is_refused(id)), [true, false, true]);
    assert_eq!(readers.refusals, [1, 3]);
}
