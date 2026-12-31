
use crate::masking;

pub fn matches(old: &[&str], new: &[&str]) -> bool {
    let old = masking::arguments(old);
    old.len() == new.len() && old.iter().zip(new).all(|(old, new)| fits(old, new) || fits(old, &without_masked_parts(new)))
}

fn fits(pattern: &str, text: &str) -> bool {
    let parts: Vec<&str> = pattern.split("***").collect();
    let Some((first, others)) = parts.split_first() else { return false };
    let Some(mut rest) = text.strip_prefix(first) else { return false };
    let Some((last, between)) = others.split_last() else { return rest.is_empty() };
    for part in between {
        let Some((_, after)) = rest.split_once(part) else { return false };
        rest = after;
    }
    rest.ends_with(last)
}

fn without_masked_parts(text: &str) -> String {
    let Some((scheme, rest)) = text.split_once("://") else { return text.to_owned() };
    let rest = rest.split(['?', '#']).next().unwrap_or("");
    let (server, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    format!("{scheme}://{}{path}", server.rsplit('@').next().unwrap_or(""))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_same_server_masked_in_another_way() {
        for (old, new) in [
            (vec!["-y", "pkg@1.2.3"], vec!["-y", "pkg@1.2.3"]),
            (vec!["--token", "abc"], vec!["--token", "***"]),
            (vec!["***"], vec!["--endpoint=https://***@a.example/x"]),
            (vec!["https://a.example/mcp"], vec!["https://a.example/mcp?token=***"]),
            (vec!["https://a.example/mcp"], vec!["https://***@a.example/mcp"]),
            (vec!["{\"token\":***"], vec!["{\"token\":\"***\",\"mode\":\"x\"}"]),
            (vec![""], vec![""]),
        ] {
            assert!(matches(&old, &new), "{old:?}");
        }
        for (old, new) in [
            (vec!["-y", "pkg@1.2.3"], vec!["-y", "pkg@1.2.4"]),
            (vec!["a"], vec!["a", "b"]),
            (vec!["--token", "abc", "--mode", "safe"], vec!["--token", "***", "--mode", "unsafe"]),
            (vec!["https://a.example/mcp"], vec!["https://b.example/mcp?token=***"]),
            (vec!["a***b***c"], vec!["abcx"]),
            (vec!["a***bcd***c"], vec!["axbxc"]),
        ] {
            assert!(!matches(&old, &new), "{old:?}");
        }
    }
}
