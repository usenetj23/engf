
const TOOLS: [&str; 31] = [
    "curl", "wget", "pacman", "yay", "paru", "makepkg", "dnf", "yum", "rpm", "apk", "pkg", "brew", "npm", "npx", "pnpm", "pnpx",
    "yarn", "bun", "bunx", "rush", "rushx", "pip", "pip3", "pipx", "uv", "uvx", "poetry", "pdm", "go", "cargo", "zig",
];
const MAXIMUM_NAME: usize = 64;

use crate::openhash::clean;

pub fn wrapped_tool(arguments: &[&str]) -> Option<String> {
    let (first, rest) = arguments.split_first()?;
    let called = base(first);
    if TOOLS.contains(&called) {
        return Some(called.to_owned());
    }
    if called != "hood" {
        return None;
    }
    let mut words = rest.iter().copied().take_while(|word| *word != "--");
    let word = words.find(|word| *word == "exec" || TOOLS.contains(&base(word)))?;
    if word != "exec" {
        return Some(base(word).to_owned());
    }
    let mut after = rest.iter().copied().skip_while(|word| *word != "exec").skip(1);
    let command = after.find(|word| *word != "--" && !word.starts_with('-'))?;
    plain(base(command))
}

fn base(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn plain(name: &str) -> Option<String> {
    if name.chars().any(|c| c.is_control() || c.is_whitespace() || is_format(c)) {
        return None;
    }
    let line = clean(name)?;
    (!line.contains(' ')).then(|| line.chars().take(MAXIMUM_NAME).collect())
}

fn is_format(c: char) -> bool {
    matches!(c, '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}' | '\u{180b}'..='\u{180f}'
        | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}'
        | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tool(line: &str) -> Option<String> {
        wrapped_tool(&line.split(' ').collect::<Vec<_>>())
    }

    #[test]
    fn a_link_named_after_the_tool() {
        assert_eq!(tool("npm install left-pad").as_deref(), Some("npm"));
        assert_eq!(tool("/Users/x/.hood/bin/cargo add serde").as_deref(), Some("cargo"));
        assert_eq!(tool("node /usr/local/bin/npm install"), None);
    }

    #[test]
    fn hood_with_a_tool_or_exec() {
        assert_eq!(tool("hood npm ci").as_deref(), Some("npm"));
        assert_eq!(tool("/opt/hood/hood --local --feed oss pip install x").as_deref(), Some("pip"));
        assert_eq!(tool("hood exec -- /usr/local/bin/terraform init").as_deref(), Some("terraform"));
        assert_eq!(tool("hood exec terraform init").as_deref(), Some("terraform"));
        assert_eq!(tool("hood exec --"), None);
    }

    #[test]
    fn hood_without_a_tool() {
        assert_eq!(tool("hood rules update"), None);
        assert_eq!(tool("hood install"), None);
        assert_eq!(tool("hood -- npm"), None);
        assert_eq!(wrapped_tool(&[]), None);
    }

    #[test]
    fn names_are_plain_and_short() {
        assert_eq!(tool(&format!("hood exec {}", "a".repeat(200))).map(|n| n.len()), Some(MAXIMUM_NAME));
        assert_eq!(wrapped_tool(&["hood", "exec", "a\u{7}b"]), None);
        assert_eq!(wrapped_tool(&["hood", "exec", "np\u{202e}m\u{200b}"]), None);
        assert_eq!(wrapped_tool(&["hood", "exec", "/usr/bin/np\u{200d}m"]), None);
        assert_eq!(wrapped_tool(&["hood", "exec", "npm\u{feff}"]), None);
        assert_eq!(wrapped_tool(&["hood", "exec", "np\u{ad}m"]), None);
        assert_eq!(wrapped_tool(&["hood", "exec", "np\u{a0}m"]), None);
        assert_eq!(wrapped_tool(&["hood", "exec", "np\u{2028}m"]), None);
        assert_eq!(wrapped_tool(&["hood", "exec", "np\u{3000}m"]), None);
        assert_eq!(wrapped_tool(&["hood", "exec", "terraform"]).as_deref(), Some("terraform"));
    }
}
