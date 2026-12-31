
use crate::foreign::{cut, trimmed};
use crate::json::Value;
use crate::wire::Writer;

const MAXIMUM_BYTES: usize = 16 << 20;
const MAXIMUM_LOCAL: usize = 1 << 20;
const MAXIMUM_WRITTEN: usize = 100_000;

#[derive(Debug, Default, PartialEq)]
pub struct Reply {
    pub text: String,
    pub reasoning: String,
    pub is_cut_off: bool,
}

impl Reply {
    pub fn write(&self, w: &mut Writer) {
        w.text(&self.text);
        w.text(&self.reasoning);
        w.flag(self.is_cut_off);
    }
}

pub fn chat(bytes: &[u8], is_anthropic: bool) -> Reply {
    let Some(root) = Value::foreign(MAXIMUM_BYTES, bytes) else { return Reply::default() };
    if is_anthropic {
        let blocks = root.objects_at("content").iter().filter(|block| block.text_at("type") == Some("text"));
        let texts: Vec<&str> = blocks.filter_map(|block| block.text_at("text")).collect();
        return Reply { text: trimmed(&texts.join("\n")).to_owned(), reasoning: String::new(), is_cut_off: root.text_at("stop_reason") == Some("max_tokens") };
    }
    let Some(choice) = root.objects_at("choices").first() else { return Reply::default() };
    let said = |name| trimmed(choice.object_at("message").and_then(|message| message.text_at(name)).unwrap_or("")).to_owned();
    Reply { text: said("content"), reasoning: said("reasoning_content"), is_cut_off: choice.text_at("finish_reason") == Some("length") }
}

pub fn hosted(bytes: &[u8]) -> Vec<String> {
    let Some(root) = Value::foreign(MAXIMUM_BYTES, bytes) else { return Vec::new() };
    let ids = root.objects_at("data").iter().filter_map(|model| model.text_at("id"));
    let mut names: Vec<String> = ids.map(|id| id.strip_prefix("models/").unwrap_or(id).to_owned()).collect();
    names.sort_unstable();
    names
}

pub fn local(bytes: &[u8]) -> Option<Vec<String>> {
    let root = Value::foreign(MAXIMUM_LOCAL, bytes)?;
    Some(root.get("data")?.all_objects()?.iter().filter_map(|model| Some(cut(model.text_at("id")?, 200).to_owned())).collect())
}

pub fn json_in(written: &str) -> Option<&str> {
    let answer = written.rsplit_once("</think>").map_or(written, |(_, answer)| answer);
    if answer.len() > MAXIMUM_WRITTEN {
        return None;
    }
    let (mut depth, mut start, mut is_text, mut is_escaped) = (0_usize, 0, false, false);
    let mut found = None;
    for (index, byte) in answer.bytes().enumerate() {
        match byte {
            _ if is_escaped => is_escaped = false,
            b'\\' if is_text => is_escaped = true,
            b'"' => is_text = !is_text && depth > 0,
            _ if is_text => {}
            b'{' | b'[' => {
                if depth == 0 {
                    start = index;
                }
                depth = depth.checked_add(1)?;
            }
            b'}' | b']' if depth > 0 => {
                depth = depth.checked_sub(1)?;
                if depth == 0 && found.replace(answer.get(start..=index)?).is_some() {
                    return None;
                }
            }
            _ => {}
        }
    }
    found.filter(|json| depth == 0 && Value::foreign(MAXIMUM_WRITTEN, json.as_bytes()).is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replies_of_both_forms() {
        let reply = |text: &str, reasoning: &str, is_cut_off| Reply { text: text.into(), reasoning: reasoning.into(), is_cut_off };
        let anthropic = br#"{"stop_reason":"max_tokens","content":[{"type":"text","text":" a"},{"type":"tool","text":"x"},{"type":"text","text":"b\n"}]}"#;
        assert_eq!(chat(anthropic, true), reply("a\nb", "", true));
        let open = br#"{"choices":[{"finish_reason":"length","message":{"content":" ","reasoning_content":" why "}},{"message":{"content":"2"}}]}"#;
        assert_eq!(chat(open, false), reply("", "why", true));
        assert_eq!(chat(br#"{"choices":[{"message":{"content":"hi"}}]}"#, false), reply("hi", "", false));
        for other in [&b"<html>"[..], b"{}", br#"{"choices":[1]}"#, br#"{"content":"x"}"#] {
            assert_eq!((chat(other, true), chat(other, false)), (Reply::default(), Reply::default()));
        }
    }

    #[test]
    fn lists_of_models() {
        let list = br#"{"data":[{"id":"models/b"},{"id":"a"},{"name":"c"}]}"#;
        assert_eq!(hosted(list), ["a", "b"]);
        assert_eq!(local(list), Some(vec!["models/b".into(), "a".into()]));
        assert_eq!((hosted(b"<html>"), local(b"<html>"), local(br#"{"data":[1]}"#)), (vec![], None, None));
    }

    #[test]
    fn finds_the_one_value_a_model_wrote() {
        assert_eq!(json_in("<think>{\"a\":1}</think>\n```json\n[{\"a\":\"x ] \\\" y\"}]\n```"), Some("[{\"a\":\"x ] \\\" y\"}]"));
        assert_eq!(json_in("the \"best\" is {}"), Some("{}"));
        for other in ["", "no", "[1] [2]", "{\"a\":", "] x", "{\"a\" 1}", "[\"]", "}{", "[1] [", "{} {\"a\":"] {
            assert_eq!(json_in(other), None, "{other}");
        }
        assert_eq!((json_in(&"[".repeat(100_000)), json_in(&"[".repeat(100_001))), (None, None));
    }
}
