
use crate::registered::PublicSuffixes;
use crate::words::Domains;

const SHORTEST: usize = 10;
const ENTROPY: f64 = 3.0;
const FEW_VOWELS: f64 = 0.2;
const SCARCE_VOWELS: f64 = 0.3;
const LONG_RUN: u32 = 6;
const MANY_DIGITS: f64 = 0.2;

const GOOD_PARENTS: &[&str] = &[
    "amazonaws", "azure", "cloudfront", "akamaized", "akamai", "akamaihd", "fastly",
    "cloudflare", "googleusercontent", "fbcdn", "edgesuite", "edgekey", "azurewebsites",
];

const TENANTS: &[&str] = &[
    "workers.dev", "pages.dev", "github.io", "appspot.com", "netlify.app", "vercel.app", "herokuapp.com",
    "web.app", "firebaseapp.com",
];

pub const NO_VOWELS: u8 = 1;
pub const CONSONANTS: u8 = 2;
pub const INTERLEAVED: u8 = 4;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Generated {
    pub start: usize,
    pub length: usize,
    pub entropy: f64,
    pub run: u32,
    pub signs: u8,
}

fn judged<'a>(name: &'a [u8], cloud: &Domains, suffixes: &PublicSuffixes) -> Option<(usize, &'a [u8])> {
    let is_label = |label: &&[u8]| !label.is_empty();
    if let Some(left) = TENANTS.iter().find_map(|tenant| name.strip_suffix(tenant.as_bytes())?.strip_suffix(b".")) {
        let label = left.split(|byte| *byte == b'.').rfind(is_label)?;
        let after = left.iter().rev().take_while(|byte| **byte == b'.').count();
        return Some((left.len().saturating_sub(after), label));
    }
    if cloud.find(name).is_some() || name.split(|byte| *byte == b'.').filter(is_label).count() < 2 {
        return None;
    }
    let base = suffixes.base(name);
    let label = base.split(|byte| *byte == b'.').find(is_label).filter(|_| base.contains(&b'.'))?;
    let before = base.iter().take_while(|byte| **byte == b'.').count();
    Some((name.len().saturating_sub(base.len()).saturating_add(before).saturating_add(label.len()), label))
}

#[allow(clippy::cast_precision_loss)]
fn share(part: usize, whole: usize) -> f64 {
    if whole == 0 { 0.0 } else { part as f64 / whole as f64 }
}

fn entropy(label: &[u8]) -> f64 {
    let mut counts = [0usize; 256];
    for byte in label {
        if let Some(count) = counts.get_mut(usize::from(*byte)) {
            *count = count.saturating_add(1);
        }
    }
    counts.iter().filter(|count| **count > 0).fold(0.0, |total, count| {
        let p = share(*count, label.len());
        total - p * p.log2()
    })
}

fn is_vowel(byte: u8) -> bool {
    matches!(byte, b'a' | b'e' | b'i' | b'o' | b'u' | b'y')
}

pub fn generated(name: &[u8], cloud: &Domains, suffixes: &PublicSuffixes) -> Option<Generated> {
    if name.contains(&b':') {
        return None;
    }
    let (end, label) = judged(name, cloud, suffixes)?;
    let is_plain = label.iter().all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-') && !label.starts_with(b"xn--");
    if label.len() < SHORTEST || !is_plain || GOOD_PARENTS.iter().any(|known| known.as_bytes() == label) {
        return None;
    }
    let entropy = entropy(label);
    if entropy < ENTROPY {
        return None;
    }
    let letters = label.iter().filter(|byte| byte.is_ascii_alphabetic()).count();
    let vowels = share(label.iter().filter(|byte| is_vowel(**byte)).count(), letters);
    let digits = share(label.iter().filter(|byte| byte.is_ascii_digit()).count(), label.len());
    let (run, _) = label.iter().fold((0u32, 0u32), |(most, run), byte| {
        let run = if byte.is_ascii_alphabetic() && !is_vowel(*byte) { run.saturating_add(1) } else { 0 };
        (most.max(run), run)
    });
    let parts = label.split(|byte| !byte.is_ascii_alphabetic()).filter(|part| !part.is_empty()).count();
    let signs = [(letters >= 6 && vowels < FEW_VOWELS, NO_VOWELS), (run >= LONG_RUN && vowels < SCARCE_VOWELS, CONSONANTS), (digits > MANY_DIGITS && parts >= 3, INTERLEAVED)]
        .iter().filter(|(shows, _)| *shows).fold(0, |signs, (_, sign)| signs | sign);
    (signs != 0).then(|| Generated { start: end.saturating_sub(label.len()), length: label.len(), entropy, run, signs })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_label_it_judged() {
        let mut cloud = Domains::default();
        cloud.add(b"workers.dev", 0);
        cloud.add(b"r2.dev", 1);
        for (name, label) in [("xkqzrtvplmwhbnc.com", Some("xkqzrtvplmwhbnc")), ("mail.xkqzrtvplmwhbnc.com", Some("xkqzrtvplmwhbnc")), ("a.xkqzrtvplmwq.workers.dev", Some("xkqzrtvplmwq")),
                              ("a.xkqzrtvplmwq..workers.dev", Some("xkqzrtvplmwq")), ("xkqzrtvplmwhbnc.r2.dev", None), ("xkqzrtvplmwhbnc", None), (".xkqzrtvplmwhbnc.", None), ("workers.dev", None),
                              (".workers.dev", None), ("documentation.com", None), ("xn--xkqzrtvplmwhbnc.com", None), ("", None), ("1234567890.1234567890", None), ("a:xkqzrtvplmwhbnc.com", None)] {
            let found = generated(name.as_bytes(), &cloud, &PublicSuffixes::default());
            assert_eq!(found.and_then(|f| name.get(f.start..f.start + f.length)), label, "{name}");
        }
    }
}
