
const MAXIMUM_NUMBERS: usize = 6;
const MAXIMUM_LETTERS: usize = 3;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Rest {
    Early(u8, u32),
    Nothing,
    Letters(usize, String),
    Portable(u32),
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    numbers: Vec<u32>,
    rest: Rest,
}

impl Version {
    pub fn read(text: &str) -> Option<Version> {
        let mut left = text.strip_prefix('v').unwrap_or(text);
        let mut numbers = Vec::new();
        loop {
            let end = left.find(|c: char| !c.is_ascii_digit()).unwrap_or(left.len());
            let (digits, after) = left.split_at_checked(end)?;
            numbers.push(digits.parse().ok()?);
            left = after;
            match after.strip_prefix('.') {
                Some(next) if next.starts_with(|c: char| c.is_ascii_digit()) => left = next,
                _ => break,
            }
        }
        if numbers.len() > MAXIMUM_NUMBERS {
            return None;
        }
        while numbers.len() > 1 && numbers.last() == Some(&0) {
            numbers.pop();
        }
        Some(Version { numbers, rest: Rest::read(left)? })
    }

    pub fn branch_depth(&self, name: &str) -> Option<usize> {
        let mut depth = 0usize;
        for part in name.split('.') {
            let number: u32 = part.parse().ok()?;
            if self.numbers.get(depth).copied().unwrap_or(0) != number {
                return None;
            }
            depth = depth.checked_add(1)?;
        }
        Some(depth)
    }
}

impl Rest {
    fn read(text: &str) -> Option<Rest> {
        if text.is_empty() {
            return Some(Rest::Nothing);
        }
        let is_attached = text.starts_with(|c: char| c.is_ascii_lowercase());
        let text = text.strip_prefix(['-', '.']).unwrap_or(text);
        let end = text.find(|c: char| !c.is_ascii_lowercase()).unwrap_or(text.len());
        let (word, after) = text.split_at_checked(end)?;
        let digits = after.strip_prefix('.').unwrap_or(after);
        let number = if digits.is_empty() { None } else { Some(digits.parse::<u32>().ok()?) };
        match (word, number) {
            ("dev", n) => Some(Rest::Early(0, n.unwrap_or(0))),
            ("alpha", n) => Some(Rest::Early(1, n.unwrap_or(0))),
            ("beta", n) => Some(Rest::Early(2, n.unwrap_or(0))),
            ("rc" | "pre", n) => Some(Rest::Early(3, n.unwrap_or(0))),
            ("a", Some(n)) => Some(Rest::Early(1, n)),
            ("b", Some(n)) => Some(Rest::Early(2, n)),
            ("p", Some(n)) => Some(Rest::Portable(n)),
            (letters, None) if is_attached && letters.len() <= MAXIMUM_LETTERS => Some(Rest::Letters(letters.len(), letters.to_owned())),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn version(text: &str) -> Version {
        Version::read(text).unwrap()
    }

    #[test]
    fn orders_versions_as_they_were_released() {
        for order in [
            &["3.9.9", "3.15.0a7", "3.15.0b1", "3.15.0rc1", "3.15.0", "3.15.3", "3.16"][..],
            &["1.0.2", "1.0.2a", "1.0.2z", "1.0.2za", "1.0.2zg", "1.1.0-beta1", "1.1.0"][..],
            &["9.9", "9.9p1", "10.6p1", "10.6p2", "10.7"][..],
            &["v22.9.0", "22.10.0", "v26.1.0-rc.1", "v26.1.0"][..],
        ] {
            assert!(order.windows(2).all(|pair| version(pair[0]) < version(pair[1])), "{order:?}");
        }
        assert_eq!(version("3.15"), version("3.15.0"));
        assert_eq!(version("0"), version("0.0.0"));
    }

    #[test]
    fn refuses_what_is_no_version() {
        for text in ["", "v", "latest", "myenv", "3.", "3..1", "3.15.x", "3.15.3 or later", "1.2.3.4.5.6.7", "99999999999", "3.15+x", "3.15.0abcd", "3.1\u{661}"] {
            assert_eq!(Version::read(text), None, "{text}");
        }
    }

    #[test]
    fn finds_the_branch() {
        assert_eq!(version("3.15.3").branch_depth("3.15"), Some(2));
        assert_eq!(version("3.1.5").branch_depth("3.15"), None);
        assert_eq!(version("26.13.1").branch_depth("26"), Some(1));
        assert_eq!(version("3.0.0").branch_depth("3.0"), Some(2));
        assert_eq!(version("3.15.3").branch_depth("three"), None);
    }
}
