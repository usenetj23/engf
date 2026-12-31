use super::*;

const SOURCES: [Source; 5] = [Source::Again, Source::Saved, Source::App, Source::Reverted, Source::Managed];

fn in_force(sources: &[Source]) -> InForce {
    let mut state = InForce::default();
    for source in sources {
        state.built(*source);
    }
    state
}

#[test]
fn the_codes_are_the_order_of_the_kinds() {
    for (code, source) in SOURCES.iter().enumerate() {
        assert_eq!(Source::from_code(code as u8), Some(*source));
    }
    assert_eq!((Source::from_code(5), Start::from_code(6)), (None, None));
    for code in 0..6 {
        assert_eq!(Start::from_code(code).map(|start| start as u8), Some(code));
    }
    assert_eq!([0, 1, 2, 3, 4, 9].map(Saved::from_code), [Saved::Missing, Saved::Ready, Saved::KeySilent, Saved::KeyGone, Saved::Damaged, Saved::Damaged]);
}

#[test]
fn only_what_the_app_sends_is_checked_and_only_its_rules_are_saved() {
    let state = InForce::default();
    assert_eq!(SOURCES.map(|source| state.begin(source, None).validates), [true, false, true, false, false]);
    assert_eq!(SOURCES.map(|source| state.begin(source, None).saves), [false, false, true, true, false]);
    assert_eq!(SOURCES.map(|source| InForce::default().built(source)), [false, true, true, true, false]);
}

#[test]
fn the_strict_one_stays_until_new_rules_are_in_force() {
    let mut state = in_force(&[Source::App]);
    state.strict();
    assert_eq!(SOURCES.map(|source| state.begin(source, None).is_strict), [true, false, false, false, true]);
    state.built(Source::Saved);
    assert!(!state.is_strict && !state.begin(Source::Again, None).is_strict);
}

#[test]
fn an_exit_country_counts_when_the_app_read_it_on_this_network() {
    let trusts = |state: &InForce, source, read| state.begin(source, read).trusts_exit;
    let mut state = InForce::default();
    assert_eq!(SOURCES.map(|source| trusts(&state, source, Some(1.0))), [false, false, true, false, false]);
    state.built(Source::App);
    assert_eq!(SOURCES.map(|source| trusts(&state, source, Some(1.0))), [true, false, true, true, true]);
    assert!(!trusts(&state, Source::App, None));
    state.network_changed(5.0);
    assert_eq!([4.0, 5.0, 5.5].map(|read| trusts(&state, Source::App, Some(read))), [false, false, true]);
    state.network_changed(f64::NAN);
    assert!(!trusts(&state, Source::App, Some(9.0)));
}

#[test]
fn only_what_the_app_sends_counts_as_the_app() {
    assert_eq!(SOURCES.map(|source| in_force(&[source]).has_app), [false, false, true, false, false]);
    assert_eq!(SOURCES.map(|source| in_force(&[source]).had_rules), [false, true, true, true, false]);
}

#[test]
fn a_start_counts_the_answers_of_the_keychain_anew() {
    let (mut state, mut fresh) = (in_force(&[Source::Saved]), in_force(&[Source::Saved]));
    let answers = |state: &mut InForce| (0..80).map(|n| state.retry(if n % 2 == 0 { Start::WaitsSilent } else { Start::WaitsGone })).collect::<Vec<_>>();
    let first = answers(&mut state);
    assert_ne!(answers(&mut state), first);
    state.count_anew();
    assert_eq!((state, answers(&mut state)), (in_force(&[Source::Saved]), answers(&mut fresh)));
}

#[test]
fn a_refusal_leaves_the_rules_in_force_or_only_the_essentials() {
    let (first, had, mut strict) = (InForce::default(), in_force(&[Source::Saved]), InForce::default());
    strict.strict();
    assert_eq!([true, false].map(|unread| first.refused(unread)), [(Refusal::OnlyEssentials, true), (Refusal::RejectedFirst, false)]);
    assert_eq!([true, false].map(|unread| had.refused(unread)), [(Refusal::Rejected, false); 2]);
    assert_eq!([true, false].map(|unread| strict.refused(unread)), [(Refusal::OnlyEssentials, true), (Refusal::OnlyEssentials, false)]);
    assert_eq!(in_force(&[Source::Again, Source::Managed]).refused(true), (Refusal::OnlyEssentials, true));
}

#[test]
fn a_vpn_is_trusted_after_a_while_and_distrusted_at_once() {
    let mut state = InForce::default();
    assert!(!state.settle_vpn(100.0) && !state.observe_vpn(false, 0.0));
    assert!(!state.observe_vpn(true, 10.0) && !state.observe_vpn(true, 12.0) && !state.settle_vpn(14.9));
    assert!(state.settle_vpn(15.0) && !state.settle_vpn(16.0) && state.begin(Source::App, None).trusts_vpn);
    assert!(state.observe_vpn(false, 17.0) && !state.begin(Source::App, None).trusts_vpn && !state.settle_vpn(99.0));
    assert!(!state.observe_vpn(true, 100.0) && !state.settle_vpn(104.0) && state.observe_vpn(true, 105.0));
}

#[test]
fn the_start_reads_the_copy_only_when_it_has_to() {
    use Saved::{Damaged, KeyGone, KeySilent, Missing, Ready};
    assert_eq!([Missing, Ready, KeySilent, KeyGone, Damaged].map(|main| start(main, None, true)),
               [Start::AsksCopy, Start::Main, Start::WaitsSilent, Start::AsksCopy, Start::AsksCopy]);
    let with = |main, was_saved| [Missing, Ready, KeySilent, KeyGone, Damaged].map(|copy| start(main, Some(copy), was_saved));
    assert_eq!(with(Missing, false), [Start::Nothing, Start::Copy, Start::WaitsSilent, Start::WaitsGone, Start::Unusable]);
    assert_eq!(with(Missing, true), [Start::Unusable, Start::Copy, Start::WaitsSilent, Start::WaitsGone, Start::Unusable]);
    for was_saved in [false, true] {
        assert_eq!(with(Damaged, was_saved), with(Missing, true));
        assert_eq!(with(KeyGone, was_saved), [Start::WaitsGone, Start::Copy, Start::WaitsSilent, Start::WaitsGone, Start::WaitsGone]);
    }
}

#[test]
fn a_silent_keychain_is_asked_for_ever_and_one_without_the_key_for_a_while() {
    let mut state = InForce::default();
    for _ in 0..30 {
        assert_eq!(state.retry(Start::WaitsSilent), Some(1));
    }
    assert_eq!((state.retry(Start::WaitsSilent), state.key_answers), (Some(10), 31));
    for _ in 0..30 {
        assert_eq!(state.retry(Start::WaitsGone), Some(1));
    }
    assert_eq!((state.retry(Start::WaitsGone), state.retry(Start::WaitsSilent)), (None, Some(10)));
    for done in [Start::Nothing, Start::Main, Start::Copy, Start::Unusable, Start::AsksCopy] {
        assert_eq!(InForce::default().retry(done), None);
    }
    assert_eq!(in_force(&[Source::App]).retry(Start::WaitsSilent), None);
}
