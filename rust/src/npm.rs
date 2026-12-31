
use crate::foreign::trimmed;
use crate::json::Value;
use crate::wire::Writer;

const MAXIMUM_BYTES: usize = 1 << 20;
const MAXIMUM_VERSION_LETTERS: usize = 40;
const FOLDER: &str = "/node_modules/";

pub fn place(path: &str) -> Option<(&str, &str)> {
    let start = path.rfind(FOLDER)?.checked_add(FOLDER.len())?;
    let (folder, inside) = path.split_at_checked(start)?;
    let first = inside.find('/').unwrap_or(inside.len());
    let end = if inside.starts_with('@') {
        let rest = inside.get(first.checked_add(1)?..)?;
        first.checked_add(1)?.checked_add(rest.find('/').unwrap_or(rest.len()))?
    } else {
        first
    };
    let name = inside.get(..end)?;
    is_safe(name).then_some((folder, name))
}

fn is_safe(name: &str) -> bool {
    !name.split('/').any(|part| part.is_empty() || part == "." || part == "..")
}

pub fn owners(name: &str) -> Vec<String> {
    let Some((before, _)) = name.split_once("darwin") else { return Vec::new() };
    let parts: Vec<&str> = before.split('/').map(|part| part.trim_matches(['-', '@'])).filter(|part| !part.is_empty()).collect();
    let found = match parts.as_slice() {
        [scope, own, ..] if name.starts_with('@') => vec![format!("@{scope}/{own}"), (*own).to_owned(), (*scope).to_owned()],
        _ => parts.into_iter().map(str::to_owned).collect(),
    };
    found.into_iter().filter(|name| is_safe(name)).collect()
}

pub fn version(stated: &str) -> Option<&str> {
    let text = trimmed(stated).split([' ', '+', '(']).next()?;
    let is_plain = text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
    let is_filled = text.bytes().any(|b| b != b'0' && b != b'.');
    (is_plain && is_filled && text.len() <= MAXIMUM_VERSION_LETTERS && text.starts_with(|c: char| c.is_ascii_digit())).then_some(text)
}

#[derive(Debug, PartialEq, Eq)]
pub struct Package {
    pub version: Option<String>,
    pub is_private: bool,
    pub is_build: bool,
    pub has_build: bool,
}

impl Package {
    pub fn read(json: &[u8], name: &str, build: &str) -> Option<Package> {
        let stated = Value::foreign(MAXIMUM_BYTES, json)?;
        if stated.text_at("name") != Some(name) {
            return None;
        }
        Some(Package {
            version: stated.text_at("version").and_then(version).map(str::to_owned),
            is_private: stated.get("private").and_then(Value::flag) == Some(true),
            is_build: stated.get("os").is_some() || stated.get("cpu").is_some(),
            has_build: stated.object_at("optionalDependencies").is_some_and(|builds| builds.get(build).is_some()),
        })
    }

    pub fn write(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.optional_text(self.version.as_deref());
        [self.is_private, self.is_build, self.has_build].iter().for_each(|flag| w.flag(*flag));
        w.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_innermost_package_counts() {
        assert_eq!(place("/a/node_modules/x/node_modules/y/bin/z"), Some(("/a/node_modules/x/node_modules/", "y")));
        assert_eq!(place("/a/node_modules/@s/y/bin/z"), Some(("/a/node_modules/", "@s/y")));
        assert_eq!(place("/a/node_modules/y"), Some(("/a/node_modules/", "y")));
        for path in ["/a/y", "/a/node_modules/", "/a/node_modules/../z", "/a/node_modules/@s", "/a/node_modules/@s/../z", "/a/node_modules/@s//z", "/a/node_modules/./z"] {
            assert_eq!(place(path), None, "{path}");
        }
    }

    #[test]
    fn a_build_names_its_owners() {
        assert_eq!(owners("@esbuild/darwin-arm64"), ["esbuild"]);
        assert_eq!(owners("@openai/codex-darwin-arm64"), ["@openai/codex", "codex", "openai"]);
        assert_eq!(owners("tool-darwin-x64"), ["tool"]);
        assert!(owners("esbuild").is_empty());
        assert!(owners("darwin").is_empty());
        assert!(owners("../darwin").is_empty());
        assert!(owners("@../..-darwin").is_empty());
    }

    #[test]
    fn a_file_is_read_only_as_the_package_of_its_folder() {
        let json = br#"{"name":"a","version":"1.2.3+x","private":0,"os":null,"optionalDependencies":{"@a/darwin":"1"}}"#;
        let read = |name, build| Package::read(json, name, build);
        assert_eq!(read("a", "@a/darwin"), Some(Package { version: Some("1.2.3".into()), is_private: false, is_build: true, has_build: true }));
        assert!(read("a", "@b/darwin").is_some_and(|p| !p.has_build));
        assert_eq!(read("b", ""), None);
        let of = |rest: &str| Package::read(format!(r#"{{"name":"a"{rest}}}"#).as_bytes(), "a", "").unwrap();
        assert!(!of("").is_private && !of(r#","private":"yes""#).is_private && !of("").is_build && of(r#","cpu":["arm64"]"#).is_build);
        assert_eq!(Package::read(b"[]", "a", ""), None);
        assert!(Package::read(br#"{"name":"a","private":true,"version":7}"#, "a", "").is_some_and(|p| p.is_private && p.version.is_none() && !p.is_build));
    }

    #[test]
    fn a_version_is_plain_and_filled_in() {
        for (stated, found) in [
            (" 4.2.1 (1234)", Some("4.2.1")), ("4.2.1+b", Some("4.2.1")), ("1.28b", Some("1.28b")), ("0.0.0", None), ("", None), ("v1", None),
            ("1.2/3", None), ("1\u{e9}", None), ("1..2", Some("1..2")),
        ] {
            assert_eq!(version(stated), found, "{stated}");
        }
        assert!(version(&"1".repeat(41)).is_none() && version(&"1".repeat(40)).is_some());
    }
}
