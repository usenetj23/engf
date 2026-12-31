
use crate::pcap::block::Block;
use crate::plain;
use crate::punycode;
use crate::wire::Reader;

#[derive(Debug, Clone, Copy, PartialEq)]
#[repr(u8)]
enum Warning {
    Translocated,
    TemporaryPlace,
    ReplacedWhileRunning,
    BrokenSignature,
    DevelopmentCertificate,
    Unreadable,
}

struct Program<'a> {
    path: &'a str,
    is_verified: bool,
    is_broken: bool,
    is_replaced: bool,
    is_development: bool,
}

impl<'a> Program<'a> {
    fn read(r: &mut Reader<'a>) -> Option<Self> {
        Some(Self { path: std::str::from_utf8(r.bytes()?).ok()?, is_verified: r.bool()?, is_broken: r.bool()?, is_replaced: r.bool()?, is_development: r.bool()? })
    }

    fn warnings(&self) -> Vec<Warning> {
        let is_translocated = self.path.contains("/AppTranslocation/");
        let all = [
            (is_translocated, Warning::Translocated),
            (!is_translocated && !self.is_verified && is_temporary(self.path), Warning::TemporaryPlace),
            (self.is_broken && self.is_replaced, Warning::ReplacedWhileRunning),
            (self.is_broken && !self.is_replaced, Warning::BrokenSignature),
            (self.is_development, Warning::DevelopmentCertificate),
            (self.path.is_empty(), Warning::Unreadable),
        ];
        all.into_iter().filter(|(applies, _)| *applies).map(|(_, warning)| warning).collect()
    }
}

fn is_temporary(path: &str) -> bool {
    const FOLDERS: [&str; 5] = ["/tmp/", "/private/tmp/", "/private/var/tmp/", "/var/folders/", "/private/var/folders/"];
    FOLDERS.iter().any(|folder| path.starts_with(folder))
        || (path.starts_with("/Users/") && path.split('/').filter(|part| !part.is_empty()).nth(2) == Some("Downloads"))
}

pub fn visible(name: &str) -> String {
    name.chars().map(|letter| if plain::is_control(letter) || matches!(letter, '\u{2028}' | '\u{2029}') { char::REPLACEMENT_CHARACTER } else { letter }).collect()
}

fn mixes_alphabets(label: &str) -> bool {
    let has = |from, to| label.chars().any(|letter| (from..=to).contains(&letter) && letter.is_alphabetic());
    [has('A', '\u{24F}'), has('\u{370}', '\u{3FF}'), has('\u{400}', '\u{52F}')].into_iter().filter(|found| *found).count() > 1
}

fn international(host: &str) -> Option<(String, bool)> {
    let (mut is_international, mut mixes) = (false, false);
    let labels: Vec<String> = host.split('.').map(|label| {
        let decoded = label.get(..4).filter(|start| start.eq_ignore_ascii_case("xn--")).and_then(|_| punycode::decode(label.get(4..)?));
        let Some(decoded) = decoded else { return label.to_owned() };
        is_international = true;
        mixes |= mixes_alphabets(&decoded);
        visible(&decoded)
    }).collect();
    is_international.then(|| (labels.join("."), mixes))
}

pub fn warnings(r: &mut Reader) -> Option<Block> {
    let program = Program::read(r)?;
    let host = r.optional(|r| std::str::from_utf8(r.bytes()?).ok())?;
    let mut out = Block::default();
    out.list(&program.warnings(), |out, warning| out.u8(*warning as u8));
    out.optional(host.and_then(international), |out, (name, mixes)| {
        out.text(name);
        out.flag(mixes);
    });
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAIN: Program = Program { path: "/Applications/A.app", is_verified: true, is_broken: false, is_replaced: false, is_development: false };

    #[test]
    fn where_a_program_runs() {
        let of = |path, is_verified| Program { path, is_verified, ..PLAIN }.warnings();
        assert_eq!(of("/Applications/A.app", false), []);
        assert_eq!(of("/private/var/folders/x/AppTranslocation/y/A.app", false), [Warning::Translocated]);
        for path in ["/tmp/a", "/private/tmp/a", "/private/var/tmp/a", "/var/folders/a", "/private/var/folders/a", "/Users/me/Downloads/a", "/Users//me/Downloads"] {
            assert_eq!((of(path, false), of(path, true)), (vec![Warning::TemporaryPlace], vec![]), "{path}");
        }
        for path in ["/Users/me/x/Downloads/a", "/Users/me/Downloads2/a", "/x/me/Downloads/a", "/opt/tmp/a"] {
            assert_eq!(of(path, false), [], "{path}");
        }
        assert_eq!(of("", true), [Warning::Unreadable]);
    }

    #[test]
    fn what_a_signature_says() {
        assert_eq!(Program { is_broken: true, ..PLAIN }.warnings(), [Warning::BrokenSignature]);
        assert_eq!(Program { is_broken: true, is_replaced: true, is_development: true, ..PLAIN }.warnings(), [Warning::ReplacedWhileRunning, Warning::DevelopmentCertificate]);
        assert_eq!(Program { is_replaced: true, ..PLAIN }.warnings(), []);
    }

    #[test]
    fn a_name_in_other_letters() {
        let of = |host| international(host);
        assert_eq!(of("www.example.com"), None);
        assert_eq!(of("xn--.com"), None);
        assert_eq!(of("www.XN--bcher-kva.example."), Some(("www.bücher.example.".to_owned(), false)));
        assert_eq!(of("xn--pple-43d.com"), Some(("\u{430}pple.com".to_owned(), true)));
        assert_eq!(of("xn--80ak6aa92e.com").map(|name| name.1), Some(false));
        assert_eq!(of("xn--80ak6aa92e.xn--bcher-kva").map(|name| name.1), Some(false));
        assert_eq!(of("xn--pple-43d.xn--bcher-kva").map(|name| name.1), Some(true));
        assert_eq!(of("xn--paypal-dm0c.com"), Some(("pay\u{FFFD}pal.com".to_owned(), false)));
        assert!(mixes_alphabets("aα") && mixes_alphabets("αа") && !mixes_alphabets("a×1\u{37E}\u{482}") && !mixes_alphabets("規a"));
        assert_eq!(visible("a\u{2028}b\u{2029}\u{202E}"), "a\u{FFFD}b\u{FFFD}\u{FFFD}");
    }
}
