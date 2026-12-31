
use crate::pcap::block::Block;
use crate::registered::PublicSuffixes;
use crate::wire::Reader;

const THRESHOLD: f64 = 0.75;
const PRIOR: f64 = -0.3;

const MALICIOUS: u8 = 1;
const SUSPICIOUS: u8 = 2;
const TRACKER: u8 = 1;
const NEEDED_TRACKER: u8 = 2;

#[derive(PartialEq)]
enum Program<'a> {
    None,
    Known(&'a [u8]),
}

impl<'a> Program<'a> {
    fn read(r: &mut Reader<'a>) -> Option<Self> {
        let (bundle, path, name) = (r.optional(Reader::bytes)?, r.optional(Reader::bytes)?, r.bytes()?);
        Some(Self::Known(bundle.or(path.filter(|path| !path.is_empty())).unwrap_or(name)))
    }
}

struct Answer<'a> {
    is_deny: bool,
    program: Program<'a>,
    domain: Option<&'a [u8]>,
    port: Option<u16>,
}

#[derive(Clone, Copy)]
#[repr(u8)]
enum Reason {
    Domain,
    Program,
    Port,
    Malicious,
    Suspicious,
    NeededTracker,
    Tracker,
    Generated,
    Unsigned,
    BackdoorPort,
}

struct Evidence {
    odds: f64,
    reason: Reason,
    allowed: usize,
    denied: usize,
}

impl Evidence {
    fn known(reason: Reason, odds: f64) -> Self {
        Self { odds, reason, allowed: 0, denied: 0 }
    }

    #[allow(clippy::cast_precision_loss)]
    fn learned<'a>(reason: Reason, weight: f64, rules: impl Iterator<Item = &'a Answer<'a>>) -> Option<Self> {
        let (denied, allowed) = rules.fold((0_usize, 0_usize), |(denied, allowed), rule| {
            if rule.is_deny { (denied.saturating_add(1), allowed) } else { (denied, allowed.saturating_add(1)) }
        });
        let odds = ((denied as f64 + 1.0) / (allowed as f64 + 1.0)).ln() * weight;
        (denied != allowed).then_some(Self { odds, reason, allowed, denied })
    }
}

pub fn advise(r: &mut Reader, suffixes: &PublicSuffixes) -> Option<Block> {
    let rules = r.list(|r| {
        let (is_deny, program) = (r.bool()?, r.optional(Program::read)?.unwrap_or(Program::None));
        Some(Answer { is_deny, program, domain: r.optional(Reader::bytes)?.map(|domain| suffixes.base(domain)), port: r.optional(Reader::u16)? })
    })?;
    let (program, domain, port) = (Program::read(r)?, r.optional(Reader::bytes)?.map(|host| suffixes.base(host)), r.u16()?);
    let (threat, tracker, is_generated, is_signed, is_backdoor_port) = (r.u8()?, r.u8()?, r.bool()?, r.bool()?, r.bool()?);

    let mut evidence: Vec<Evidence> = Vec::new();
    if let Some(domain) = domain {
        evidence.extend(Evidence::learned(Reason::Domain, 2.0, rules.iter().filter(|rule| rule.domain == Some(domain))));
    }
    evidence.extend(Evidence::learned(Reason::Program, 1.0, rules.iter().filter(|rule| rule.program == program)));
    evidence.extend(Evidence::learned(Reason::Port, 0.25, rules.iter().filter(|rule| rule.port == Some(port))));
    let known = [
        (threat == MALICIOUS, Reason::Malicious, 4.0),
        (threat == SUSPICIOUS, Reason::Suspicious, 2.0),
        (tracker == NEEDED_TRACKER, Reason::NeededTracker, -0.5),
        (tracker == TRACKER, Reason::Tracker, 1.7),
        (is_generated, Reason::Generated, 1.5),
        (!is_signed, Reason::Unsigned, 1.2),
        (is_backdoor_port, Reason::BackdoorPort, 1.2),
    ];
    evidence.extend(known.into_iter().filter(|(applies, ..)| *applies).map(|(_, reason, odds)| Evidence::known(reason, odds)));

    let odds = evidence.iter().fold(PRIOR, |sum, evidence| sum + evidence.odds);
    let deny = 1.0 / (1.0 + (-odds).exp());
    let mut out = Block::default();
    out.u8(if deny >= THRESHOLD { 2 } else { u8::from(deny <= 1.0 - THRESHOLD) });
    out.f64((deny - 0.5).abs() * 2.0);
    out.optional(domain, Block::text);
    evidence.sort_by(|one, other| other.odds.abs().total_cmp(&one.odds.abs()));
    out.list(&evidence, |out, evidence| {
        out.u8(evidence.reason as u8);
        out.count(evidence.allowed);
        out.count(evidence.denied);
    });
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::Writer;

    type Rule<'a> = (bool, Option<(Option<&'a str>, Option<&'a str>, &'a str)>, Option<&'a str>, Option<u16>);
    type Known = (u8, u8, bool, bool, bool);
    const NOTHING: Known = (0, 0, false, true, false);

    fn program(w: &mut Writer, (bundle, path, name): (Option<&str>, Option<&str>, &str)) {
        w.optional_text(bundle);
        w.optional_text(path);
        w.text(name);
    }

    fn said(rules: &[Rule], host: Option<&str>, known: Known) -> (u8, f64, Vec<(u8, u64, u64)>) {
        let mut w = Writer::default();
        w.list(rules, |w, (is_deny, asks, domain, port)| {
            w.flag(*is_deny);
            w.optional(*asks, program);
            w.optional_text(*domain);
            w.optional(*port, |w, port| w.raw(&port.to_le_bytes()));
        });
        program(&mut w, (Some("com.app"), Some("/x"), "App"));
        w.optional_text(host);
        w.raw(&443_u16.to_le_bytes());
        w.raw(&[known.0, known.1, u8::from(known.2), u8::from(known.3), u8::from(known.4)]);
        let block = advise(&mut Reader::new(&w.bytes), &PublicSuffixes::default()).unwrap();
        let r = &mut Reader::new(block.bytes());
        let (action, sure) = (r.u8().unwrap(), r.f64().unwrap());
        assert_eq!(r.optional(Reader::bytes).unwrap().is_some(), host.is_some());
        (action, sure, r.list(|r| Some((r.u8()?, r.u64()?, r.u64()?))).unwrap())
    }

    const HOST: Option<&str> = Some("www.example.com");

    #[test]
    fn nothing_known_suggests_nothing() {
        let (action, sure, reasons) = said(&[], HOST, NOTHING);
        assert_eq!((action, reasons), (0, vec![]));
        assert!((sure - 0.148_885).abs() < 1e-6);
    }

    #[test]
    fn the_users_rules_count_by_domain_program_and_port() {
        let domain: Rule = (true, None, Some("api.example.com"), None);
        assert_eq!((said(&[domain], HOST, NOTHING).0, said(&[domain, domain], HOST, NOTHING).0), (0, 2));
        assert_eq!(said(&[domain], HOST, NOTHING).2, [(0, 0, 1)]);
        assert_eq!(said(&[domain], None, NOTHING).2, []);
        assert_eq!(said(&[(true, None, Some("other.com"), None), (false, None, None, Some(80))], HOST, NOTHING).2, []);
        assert_eq!(said(&[domain, (false, None, domain.2, None)], HOST, NOTHING).2, []);
        let app: Rule = (false, Some((Some("com.app"), Some("/other"), "Other")), None, Some(443));
        let (action, _, reasons) = said(&[app, app], HOST, NOTHING);
        assert_eq!((action, reasons), (1, vec![(1, 2, 0), (2, 2, 0)]));
        let of = |one| said(&[(true, Some(one), None, None)], None, NOTHING).2.len();
        assert_eq!((of((None, Some("com.app"), "x")), of((None, Some(""), "com.app")), of((None, None, "com.app")), of((None, Some("/x"), "App"))), (1, 1, 1, 0));
    }

    #[test]
    fn how_much_a_port_and_a_program_weigh() {
        let deny: Rule = (true, Some((Some("com.app"), None, "")), None, None);
        let odds = |rules: &[Rule], known| {
            let deny = said(rules, None, known).1 / 2.0 + 0.5;
            (deny / (1.0 - deny)).ln()
        };
        assert!((odds(&[deny; 3], NOTHING) - (4.0_f64.ln() - 0.3)).abs() < 1e-9);
        assert!((odds(&[(false, None, None, Some(443)); 3], NOTHING) - (4.0_f64.ln() * 0.25 + 0.3)).abs() < 1e-9);
        assert!((said(&[(true, None, HOST, None); 3], HOST, NOTHING).1 / 2.0 + 0.5 - 1.0 / (1.0 + (-(4.0_f64.ln() * 2.0 - 0.3)).exp())).abs() < 1e-9);
        for (known, weight) in [((1, 0, false, true, false), 4.0), ((2, 0, false, true, false), 2.0), ((0, 1, false, true, false), 1.7), ((0, 0, true, true, false), 1.5),
                                ((0, 0, false, false, false), 1.2), ((0, 0, false, true, true), 1.2), ((0, 0, false, false, true), 2.4)] {
            assert!((odds(&[], known) - (weight - 0.3)).abs() < 1e-9, "{known:?}");
        }
        assert!((odds(&[], (0, 2, false, true, false)) - 0.8).abs() < 1e-9);
    }

    #[test]
    fn it_has_to_be_three_quarters_sure() {
        assert_eq!((said(&[], HOST, (0, 0, false, false, false)).0, said(&[], HOST, (0, 0, true, true, false)).0), (0, 2));
        assert_eq!(said(&[], HOST, (0, 2, false, true, false)).0, 0);
        let allow: Rule = (false, Some((Some("com.app"), None, "")), None, None);
        assert_eq!((said(&[allow], None, NOTHING).0, said(&[allow, allow], None, NOTHING).0), (0, 1));
    }

    #[test]
    fn the_strongest_reason_comes_first() {
        let rules: [Rule; 1] = [(false, None, HOST, None)];
        assert_eq!(said(&rules, HOST, (1, 1, true, false, true)).2.iter().map(|reason| reason.0).collect::<Vec<_>>(), [3, 6, 7, 0, 8, 9]);
        let twice = [(false, None, HOST, None), (false, None, HOST, None)];
        assert_eq!(said(&twice, HOST, (0, 1, false, true, false)).2.iter().map(|reason| reason.0).collect::<Vec<_>>(), [0, 6]);
        assert_eq!(said(&[(true, None, None, Some(443))], HOST, (0, 2, false, true, false)).2.iter().map(|reason| reason.0).collect::<Vec<_>>(), [5, 2]);
    }
}
