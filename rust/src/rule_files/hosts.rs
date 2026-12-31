
use crate::foreign::trimmed;
use crate::json::Value;
use crate::wire::Writer;

const MAXIMUM_BYTES: usize = 20_000_000;
const MAXIMUM_VALUES: usize = 100_000;
const MAXIMUM_PROFILES: usize = 100;

pub fn read(bytes: &[u8]) -> Option<Vec<u8>> {
    let root = Value::foreign_up_to(MAXIMUM_VALUES, MAXIMUM_BYTES, bytes)?;
    let items: Option<Vec<_>> = root.get("profiles")?.items()?.iter().map(|item| Some((trimmed(item.text_at("name")?), item.text_at("content")?))).collect();
    let kept: Vec<_> = items?.into_iter().take(MAXIMUM_PROFILES).filter(|(name, _)| !name.is_empty()).collect();
    let mut w = Writer::default();
    w.list(&kept, |w, (name, content)| {
        w.text(name);
        w.text(content);
    });
    Some(w.bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::Reader;

    #[test]
    fn named_profiles_come_in() {
        let read_names = |text: &str| {
            let written = read(text.as_bytes())?;
            Reader::new(&written).list(|r| Some((r.bytes()?.to_vec(), r.bytes()?.to_vec())))
        };
        let found = read_names(r#"{"profiles":[{"name":" a ","content":"x","id":1},{"name":" ","content":""}],"v":2}"#).unwrap();
        assert_eq!(found, [(b"a".to_vec(), b"x".to_vec())]);
        assert_eq!(read_names(r#"{"profiles":[{"name":"a"}]}"#), None);
        assert_eq!(read_names(r#"{"profiles":{}}"#), None);
    }
}
