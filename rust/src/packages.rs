
use crate::json::Value;
use crate::openhash::clean;
use crate::wire::Writer;

const CELLARS: [&str; 2] = ["/opt/homebrew/Cellar/", "/usr/local/Cellar/"];
const MAXIMUM_RECEIPT_BYTES: usize = 1 << 20;
const MAXIMUM_FORMULA_BYTES: usize = 512 << 10;
const MAXIMUM_NAME_BYTES: usize = 128;
const MAXIMUM_ADDRESS_BYTES: usize = 300;

#[derive(Debug, PartialEq, Eq)]
pub struct Keg<'a> {
    pub cellar: &'a str,
    pub name: &'a str,
    pub version: &'a str,
    pub inner: &'a str,
}

impl<'a> Keg<'a> {
    pub fn of(path: &'a str) -> Option<Keg<'a>> {
        let cellar = CELLARS.into_iter().find(|cellar| path.starts_with(cellar))?;
        let mut parts = path.get(cellar.len()..)?.splitn(3, '/');
        let (name, version, inner) = (parts.next()?, parts.next()?, parts.next()?);
        let is_plain = |part: &str, allowed: fn(u8) -> bool| {
            !part.is_empty() && part.len() <= MAXIMUM_NAME_BYTES && !part.starts_with('.') && part.bytes().all(allowed)
        };
        let is_name = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b"@+._-".contains(&b);
        let is_version = |b: u8| b.is_ascii_alphanumeric() || b"._+-".contains(&b);
        let is_inside = !inner.is_empty() && !inner.split('/').any(|part| part.is_empty() || part == "." || part == "..");
        (is_plain(name, is_name) && is_plain(version, is_version) && is_inside).then_some(Keg { cellar, name, version, inner })
    }

    pub fn write(&self) -> Vec<u8> {
        let mut w = Writer::default();
        [self.cellar, self.name, self.version, self.inner].iter().for_each(|text| w.bytes(text.as_bytes()));
        w.bytes
    }
}

pub fn earlier_versions<'a>(program: &Keg<'_>, others: impl Iterator<Item = &'a str>) -> Vec<&'a str> {
    let mut found: Vec<&str> = others
        .filter_map(Keg::of)
        .filter(|other| other.cellar == program.cellar && other.name == program.name && other.inner == program.inner && other.version != program.version)
        .map(|other| other.version)
        .collect();
    found.sort_unstable();
    found.dedup();
    found
}

#[derive(Debug, Default, PartialEq)]
pub struct Receipt {
    pub tap: Option<String>,
    pub installed_at: Option<i64>,
    pub on_request: Option<bool>,
}

impl Receipt {
    pub fn read(json: &[u8]) -> Option<Receipt> {
        if json.len() > MAXIMUM_RECEIPT_BYTES {
            return None;
        }
        let value = Value::read(json)?;
        let Value::Object(_) = value else { return None };
        let tap = value.get("source").and_then(|source| source.get("tap")).and_then(Value::text).filter(|tap| is_tap(tap)).map(str::to_owned);
        let installed_at = match value.get("time") {
            Some(Value::Number(seconds)) if seconds.fract() == 0.0 && *seconds > 0.0 && *seconds < 1e11 => {
                #[allow(clippy::cast_possible_truncation)]
                Some(*seconds as i64)
            }
            _ => None,
        };
        let on_request = match value.get("installed_on_request") {
            Some(Value::Bool(flag)) => Some(*flag),
            _ => None,
        };
        Some(Receipt { tap, installed_at, on_request })
    }

    pub fn write(&self) -> Vec<u8> {
        let mut w = Writer::default();
        write_text(&mut w, self.tap.as_deref());
        w.raw(&[u8::from(self.installed_at.is_some())]);
        w.raw(&self.installed_at.unwrap_or(0).to_le_bytes());
        w.raw(&[match self.on_request {
            None => 0,
            Some(false) => 1,
            Some(true) => 2,
        }]);
        w.bytes
    }
}

fn is_tap(tap: &str) -> bool {
    tap.len() <= MAXIMUM_NAME_BYTES && tap.contains('/') && tap.bytes().all(|b| b.is_ascii_alphanumeric() || b"/._-@".contains(&b))
}

#[derive(Debug, Default, PartialEq)]
pub struct Formula {
    pub description: Option<String>,
    pub homepage: Option<String>,
}

impl Formula {
    pub fn read(ruby: &[u8]) -> Option<Formula> {
        if ruby.len() > MAXIMUM_FORMULA_BYTES {
            return None;
        }
        let text = std::str::from_utf8(ruby).ok()?;
        let mut formula = Formula::default();
        for line in text.lines() {
            let Some(statement) = line.strip_prefix("  ").filter(|rest| !rest.starts_with(' ')) else { continue };
            if formula.description.is_none() {
                formula.description = argument(statement, "desc").as_deref().and_then(clean);
            }
            if formula.homepage.is_none() {
                formula.homepage = argument(statement, "homepage").filter(|address| is_address(address));
            }
            if formula.description.is_some() && formula.homepage.is_some() {
                break;
            }
        }
        Some(formula)
    }

    pub fn write(&self) -> Vec<u8> {
        let mut w = Writer::default();
        write_text(&mut w, self.description.as_deref());
        write_text(&mut w, self.homepage.as_deref());
        w.bytes
    }
}

fn argument(statement: &str, name: &str) -> Option<String> {
    let rest = statement.strip_prefix(name)?.strip_prefix(' ')?.trim_start().strip_prefix('"')?;
    let mut text = String::new();
    let mut letters = rest.chars();
    loop {
        match letters.next()? {
            '"' => break,
            '\\' => match letters.next()? {
                letter @ ('"' | '\\') => text.push(letter),
                _ => return None,
            },
            '#' if letters.as_str().starts_with('{') => return None,
            letter => text.push(letter),
        }
    }
    let after = letters.as_str().trim();
    (after.is_empty() || after.starts_with('#')).then_some(text)
}

fn is_address(address: &str) -> bool {
    (address.starts_with("https://") || address.starts_with("http://"))
        && address.len() <= MAXIMUM_ADDRESS_BYTES
        && address.chars().all(|c| c.is_ascii_graphic())
}

fn write_text(w: &mut Writer, text: Option<&str>) {
    w.raw(&[u8::from(text.is_some())]);
    if let Some(text) = text {
        w.bytes(text.as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_keg_of_a_program() {
        let keg = Keg::of("/opt/homebrew/Cellar/python@3.15/3.15.3/Frameworks/Python.framework/Versions/3.15/bin/python3.15").unwrap();
        assert_eq!((keg.cellar, keg.name, keg.version), ("/opt/homebrew/Cellar/", "python@3.15", "3.15.3"));
        assert_eq!(keg.inner, "Frameworks/Python.framework/Versions/3.15/bin/python3.15");
        assert_eq!(Keg::of("/usr/local/Cellar/jq/1.8.2_1/bin/jq").unwrap().version, "1.8.2_1");
        assert_eq!(Keg::of("/opt/homebrew/Cellar/gtk+3/3.24.43-HEAD/bin/x").unwrap().name, "gtk+3");
    }

    #[test]
    fn refuses_what_is_not_inside_a_keg() {
        for path in [
            "/opt/homebrew/bin/jq",
            "/opt/homebrew/Cellar/jq",
            "/opt/homebrew/Cellar/jq/1.8.2",
            "/opt/homebrew/Cellar/jq/1.8.2/",
            "/opt/homebrew/Cellar/.hidden/1/bin/x",
            "/opt/homebrew/Cellar/jq/../../bin/x",
            "/opt/homebrew/Cellar/jq/1.8.2/bin/../../x",
            "/opt/homebrew/Cellar/jq/1.8.2/bin//jq",
            "/Users/me/opt/homebrew/Cellar/jq/1.8.2/bin/jq",
            "/opt/homebrew/Caskroom/firefox/1/Firefox.app",
            "/opt/homebrew/Cellar/Jq/1.8.2/bin/jq",
            "/opt/homebrew/Cellar/jq x/1.8.2/bin/jq",
            "/opt/homebrew/Cellar/jq/1.8.2\u{202e}/bin/jq",
            "/opt/homebrew/Cellar/jq/1.8\n2/bin/jq",
            "/opt/homebrew/Cellar/jq/1.8 updated/bin/jq",
        ] {
            assert!(Keg::of(path).is_none(), "{path}");
        }
    }

    #[test]
    fn finds_rules_for_earlier_versions_of_the_same_program() {
        let program = Keg::of("/opt/homebrew/Cellar/python@3.15/3.15.3/bin/python3.15").unwrap();
        let rules = [
            "/opt/homebrew/Cellar/python@3.15/3.15.2/bin/python3.15",
            "/opt/homebrew/Cellar/python@3.15/3.15.2/bin/python3.15",
            "/opt/homebrew/Cellar/python@3.15/3.15.1/bin/python3.15",
            "/opt/homebrew/Cellar/python@3.15/3.15.3/bin/python3.15",
            "/opt/homebrew/Cellar/python@3.15/3.15.2/bin/pip3",
            "/opt/homebrew/Cellar/python@3.14/3.14.9/bin/python3.15",
            "/usr/local/Cellar/python@3.15/3.15.0/bin/python3.15",
            "/usr/bin/python3",
        ];
        assert_eq!(earlier_versions(&program, rules.into_iter()), ["3.15.1", "3.15.2"]);
    }

    #[test]
    fn reads_an_install_receipt() {
        let json = br#"{"homebrew_version":"6.0.2","installed_on_request":true,"time":1785483181,"source":{"tap":"homebrew/core","spec":"stable"}}"#;
        assert_eq!(Receipt::read(json).unwrap(), Receipt { tap: Some("homebrew/core".into()), installed_at: Some(1_785_483_181), on_request: Some(true) });
    }

    #[test]
    fn a_receipt_with_odd_fields_keeps_only_what_holds() {
        let json = br#"{"time":"yesterday","installed_on_request":1,"source":{"tap":"evil tap\n"}}"#;
        assert_eq!(Receipt::read(json).unwrap(), Receipt::default());
        assert_eq!(Receipt::read(br#"{"time":1.5}"#).unwrap().installed_at, None);
        assert!(Receipt::read(b"[]").is_none());
        assert!(Receipt::read(b"{").is_none());
        assert!(Receipt::read(&vec![b' '; MAXIMUM_RECEIPT_BYTES + 1]).is_none());
    }

    #[test]
    fn reads_description_and_home_page_of_a_formula() {
        let ruby = br#"class Jq < Formula
  desc "Lightweight and flexible command-line JSON processor"
  homepage "https://jqlang.github.io/jq/"
  url "https://github.com/jqlang/jq/releases/download/jq-1.8.2/jq-1.8.2.tar.gz"

  resource "x" do
    desc "Not this one"
  end
end
"#;
        let formula = Formula::read(ruby).unwrap();
        assert_eq!(formula.description.as_deref(), Some("Lightweight and flexible command-line JSON processor"));
        assert_eq!(formula.homepage.as_deref(), Some("https://jqlang.github.io/jq/"));
    }

    #[test]
    fn only_plain_strings_are_taken() {
        let ruby = "class X < Formula\n    desc \"nested\"\n  desc \"Say \\\"hi\\\" \\\\ there\" # note\n  homepage \"javascript:alert(1)\"\n  homepage \"https://#{name}.org\"\nend\n";
        let formula = Formula::read(ruby.as_bytes()).unwrap();
        assert_eq!(formula.description.as_deref(), Some("Say \"hi\" \\ there"));
        assert_eq!(formula.homepage, None);
        assert_eq!(Formula::read(b"  desc \"a\" + other\n").unwrap().description, None);
        assert_eq!(Formula::read(b"  desc \"unterminated\n").unwrap().description, None);
        assert_eq!(Formula::read(b"  desc \"\\u0041\"\n").unwrap().description, None);
        assert!(Formula::read(&[0xff]).is_none());
    }

    #[test]
    fn writes_what_swift_reads() {
        let keg = Keg::of("/usr/local/Cellar/jq/1.8.2/bin/jq").unwrap();
        let expected: Vec<u8> = ["/usr/local/Cellar/", "jq", "1.8.2", "bin/jq"].iter().flat_map(|t| [&(t.len() as u32).to_le_bytes()[..], t.as_bytes()].concat()).collect();
        assert_eq!(keg.write(), expected);
        assert_eq!(Receipt { tap: None, installed_at: Some(9), on_request: Some(true) }.write(), [&[0u8, 1][..], &9i64.to_le_bytes(), &[2]].concat());
        assert_eq!(Formula::default().write(), [0, 0]);
    }
}
