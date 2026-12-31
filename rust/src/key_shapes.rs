
pub const SAMPLE: usize = 65536;

pub type Kinds = u32;
const ANTHROPIC: Kinds = 1;
const OPENAI: Kinds = 1 << 1;
const AWS: Kinds = 1 << 2;
const GITHUB: Kinds = 1 << 3;
const GITLAB: Kinds = 1 << 4;
const GOOGLE: Kinds = 1 << 5;
const HUGGING_FACE: Kinds = 1 << 6;
const SLACK: Kinds = 1 << 7;
const STRIPE: Kinds = 1 << 8;
const PEM: Kinds = 1 << 9;
const NAMES: [&str; 10] = ["Anthropic", "OpenAI", "AWS", "GitHub", "GitLab", "Google", "Hugging Face", "Slack", "Stripe", "PEM"];

struct Shape {
    start: &'static [u8],
    least: usize,
    more: &'static [u8],
    kind: Kinds,
}

const fn shape(start: &'static [u8], least: usize, more: &'static [u8], kind: Kinds) -> Shape {
    Shape { start, least, more, kind }
}

const SHAPES: [Shape; 30] = [
    shape(b"sk-ant-", 40, b"-_", ANTHROPIC),
    shape(b"sk-proj-", 40, b"-_", OPENAI),
    shape(b"sk-svcacct-", 40, b"-_", OPENAI),
    shape(b"sk-admin-", 40, b"-_", OPENAI),
    shape(b"sk-", 40, b"", OPENAI),
    shape(b"ghp_", 36, b"", GITHUB),
    shape(b"gho_", 36, b"", GITHUB),
    shape(b"ghu_", 36, b"", GITHUB),
    shape(b"ghr_", 36, b"", GITHUB),
    shape(b"ghs_", 36, b"._-", GITHUB),
    shape(b"github_pat_", 40, b"_", GITHUB),
    shape(b"glpat-", 20, b"._-", GITLAB),
    shape(b"gldt-", 20, b"._-", GITLAB),
    shape(b"glrt-", 20, b"._-", GITLAB),
    shape(b"glptt-", 20, b"._-", GITLAB),
    shape(b"glcbt-", 20, b"._-", GITLAB),
    shape(b"gloas-", 20, b"._-", GITLAB),
    shape(b"glsoat-", 20, b"._-", GITLAB),
    shape(b"glagent-", 20, b"._-", GITLAB),
    shape(b"AIza", 35, b"-_", GOOGLE),
    shape(b"hf_", 30, b"", HUGGING_FACE),
    shape(b"xoxb-", 20, b"-", SLACK),
    shape(b"xoxp-", 20, b"-", SLACK),
    shape(b"xapp-", 20, b"-", SLACK),
    shape(b"xoxe.", 25, b"-.", SLACK),
    shape(b"xoxe-", 20, b"-", SLACK),
    shape(b"whsec_", 24, b"+/=_-", STRIPE),
    shape(b"sk_live_", 20, b"_", STRIPE),
    shape(b"rk_live_", 20, b"_", STRIPE),
    shape(b"sk_org_live_", 20, b"_", STRIPE),
];

const PLACEHOLDERS: [&[u8]; 9] = [b"your", b"xxxx", b"example", b"changeme", b"placeholder", b"replace", b"dummy", b"123456", b"abcdef"];
const PUBLIC: [&[u8]; 7] = [b"NEXT_PUBLIC_", b"NUXT_PUBLIC_", b"EXPO_PUBLIC_", b"PUBLIC_", b"VITE_", b"REACT_APP_", b"GATSBY_"];
const DISTINCT: usize = 10;
const AWS_SECRET: usize = 40;
const AWS_NAMES: [&[u8]; 2] = [b"SECRET_ACCESS_KEY", b"AWS_SECRET_KEY"];
const PEM_START: &[u8] = b"-----BEGIN ";
const PEM_END: &[u8] = b"PRIVATE KEY-----";
const PEM_HEADERS: usize = 4;

fn contains(text: &[u8], word: &[u8]) -> bool {
    text.windows(word.len()).any(|part| part.eq_ignore_ascii_case(word))
}

fn is_random(text: &[u8]) -> bool {
    let mut seen = [false; 256];
    for byte in text {
        if let Some(seen) = seen.get_mut(usize::from(*byte)) {
            *seen = true;
        }
    }
    seen.iter().filter(|seen| **seen).count() >= DISTINCT
        && text.iter().any(u8::is_ascii_digit)
        && text.iter().any(u8::is_ascii_alphabetic)
        && !PLACEHOLDERS.iter().any(|word| contains(text, word))
}

fn is_made_of(text: &[u8], more: &[u8]) -> bool {
    text.iter().all(|byte| byte.is_ascii_alphanumeric() || more.contains(byte))
}

fn kind_of(name: &[u8], value: &[u8]) -> Kinds {
    let value = match value.split_at_checked(7) {
        Some((scheme, token)) if scheme.eq_ignore_ascii_case(b"Bearer ") => token.trim_ascii(),
        _ => value,
    };
    if let Some((shape, rest)) = SHAPES.iter().find_map(|shape| value.strip_prefix(shape.start).map(|rest| (shape, rest))) {
        let is_public = shape.kind == GOOGLE && contains(name, b"FIREBASE");
        return if !is_public && rest.len() >= shape.least && is_made_of(rest, shape.more) && is_random(rest) { shape.kind } else { 0 };
    }
    let is_named = AWS_NAMES.iter().any(|known| contains(name, known));
    if is_named && value.len() == AWS_SECRET && is_made_of(value, b"/+") && is_random(value) && !value.iter().all(u8::is_ascii_hexdigit) {
        return AWS;
    }
    0
}

fn assignment(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let line = line.trim_ascii();
    if line.first() == Some(&b'#') {
        return None;
    }
    let equals = line.iter().position(|byte| *byte == b'=')?;
    let (name, rest) = line.split_at_checked(equals)?;
    let name = name.trim_ascii();
    let name = name.strip_prefix(b"export ").unwrap_or(name).trim_ascii();
    let value = rest.get(1..)?.trim_ascii();
    let value = match value.split_first() {
        Some((quote @ (b'"' | b'\'' | b'`'), inside)) => inside.split(|byte| byte == quote).next()?,
        _ => value.split(|byte| *byte == b'#').next()?,
    };
    let value = value.trim_ascii();
    (!name.is_empty()).then(|| (name, value.strip_suffix(b";").unwrap_or(value).trim_ascii()))
}

pub fn kinds(text: &[u8]) -> Kinds {
    let text = text.get(..SAMPLE).unwrap_or(text);
    let mut lines = text.split(|byte| matches!(byte, b'\n' | b'\r')).map(<[u8]>::trim_ascii);
    let mut found = 0;
    while let Some(line) = lines.next() {
        let named = assignment(line);
        if line.starts_with(b"#") || named.is_some_and(|(name, _)| PUBLIC.iter().any(|start| name.starts_with(start))) {
            continue;
        }
        if holds_pem(line, lines.clone()) {
            found |= if contains(line, b"service_account") { GOOGLE } else { PEM };
        } else if let Some((name, value)) = named {
            found |= kind_of(name, value);
        }
    }
    found
}

fn holds_pem<'a>(line: &'a [u8], next: impl Iterator<Item = &'a [u8]>) -> bool {
    let Some(start) = line.windows(PEM_START.len()).position(|part| part == PEM_START).and_then(|at| line.get(at..)) else { return false };
    let Some(end) = start.windows(PEM_END.len()).position(|part| part == PEM_END) else { return false };
    let rest = end.checked_add(PEM_END.len()).and_then(|end| start.get(end..)).unwrap_or_default();
    let written = rest.split(|byte| *byte == b'\\').map(|part| part.strip_prefix(b"n").or_else(|| part.strip_prefix(b"r")).unwrap_or(part));
    let is_header = |part: &[u8]| [&b"Proc-Type:"[..], b"DEK-Info:"].iter().any(|start| part.starts_with(start));
    let body = written.chain(next).map(<[u8]>::trim_ascii).filter(|part| part.len() > 1).take(PEM_HEADERS).find(|part| !is_header(part));
    body.and_then(|body| body.get(..40)).is_some_and(|start| is_made_of(start, b"/+=") && is_random(start))
}

pub fn names(kinds: Kinds) -> String {
    let named: Vec<&str> = NAMES.iter().enumerate().filter(|(bit, _)| kinds.checked_shr(u32::try_from(*bit).unwrap_or(u32::MAX)).is_some_and(|rest| rest & 1 == 1)).map(|(_, name)| *name).collect();
    named.join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn random(length: usize) -> String {
        "q7Zk2Lw9Tn4Rb8Vc3Hs6Jd1Mf5Gp0Xy".chars().cycle().take(length).collect()
    }

    fn found(text: &str) -> String {
        names(kinds(text.as_bytes()))
    }

    #[test]
    fn keys_of_every_provider_by_their_shape() {
        for (start, least, name) in [
            ("sk-ant-api03-", 90, "Anthropic"), ("sk-proj-", 120, "OpenAI"), ("sk-", 48, "OpenAI"), ("ghp_", 36, "GitHub"), ("github_pat_", 80, "GitHub"),
            ("glpat-", 20, "GitLab"), ("AIzaSy", 33, "Google"), ("hf_", 34, "Hugging Face"), ("xoxb-", 50, "Slack"), ("sk_live_", 24, "Stripe"),
        ] {
            assert_eq!(found(&format!("KEY={start}{}", random(least))), name, "{start}");
            assert_eq!(found(&format!("KEY={start}{}", random(8))), "", "{start}");
        }
        assert_eq!(found(&format!("AWS_SECRET_ACCESS_KEY={}", random(40))), "AWS");
        assert_eq!(found(&format!("BUILD_HASH={}", random(40))), "");
    }

    #[test]
    fn every_shape_counts_and_needs_its_length() {
        let shapes = [
            ("Anthropic", 40, &["sk-ant-"][..]), ("OpenAI", 40, &["sk-proj-", "sk-svcacct-", "sk-admin-", "sk-"]), ("GitHub", 36, &["ghp_", "gho_", "ghu_", "ghr_", "ghs_"]),
            ("GitHub", 40, &["github_pat_"]), ("GitLab", 20, &["glpat-", "gldt-", "glrt-", "glptt-", "glcbt-", "gloas-", "glsoat-", "glagent-"]),
            ("Google", 35, &["AIza"]), ("Hugging Face", 30, &["hf_"]), ("Slack", 20, &["xoxb-", "xoxp-", "xapp-", "xoxe-"]), ("Slack", 25, &["xoxe."]),
            ("Stripe", 24, &["whsec_"]), ("Stripe", 20, &["sk_live_", "rk_live_", "sk_org_live_"]),
        ];
        assert_eq!(shapes.iter().map(|(_, _, starts)| starts.len()).sum::<usize>(), SHAPES.len());
        for (name, least, starts) in shapes {
            for start in starts {
                assert_eq!(found(&format!("KEY={start}{}", random(least))), name, "{start}");
                assert_eq!(found(&format!("KEY={start}{}", random(least - 1))), "", "{start}");
                assert_eq!(found(&format!("KEY={start}{}%", random(least))), "", "{start}");
            }
        }
        assert_eq!(found(&format!("KEY=xoxe.xoxb-1-{}", random(40))), "Slack");
        for name in ["AWS_SECRET_ACCESS_KEY", "aws_secret_access_key", "AWS_SECRET_KEY"] {
            assert_eq!(found(&format!("{name}={}", random(40))), "AWS");
        }
        assert_eq!(found(&format!("AWS_SECRET_ACCESS_KEY={}", random(39))), "");
    }

    #[test]
    fn what_is_public_or_an_id_is_no_key() {
        assert_eq!(found(&format!("FIREBASE_API_KEY=AIza{}", random(35))), "");
        assert_eq!(found(&format!("GEMINI_API_KEY=AIza{}", random(35))), "Google");
        assert_eq!(found(&format!("AWS_SECRET_ACCESS_KEY={}", "3f8a1c0b9d7e6f5a4b2c".repeat(2))), "");
        for start in PUBLIC {
            assert_eq!(found(&format!("{}TOKEN=ghp_{}", std::str::from_utf8(start).unwrap(), random(36))), "");
        }
    }

    #[test]
    fn ways_to_write_a_line() {
        let key = format!("ghp_{}", random(36));
        for line in [
            format!("A=1\r\nexport TOKEN = \"{key}\" # mine\r\n"), format!("TOKEN='{key}'"), format!("  TOKEN={key} # note"), format!("TOKEN: x\nTOKEN={key}"),
            format!("TOKEN={key};"), format!("TOKEN={key}; # note"), format!("TOKEN=\"{key}\";"), format!("AUTH=\"Bearer {key}\""), format!("AUTH=bearer {key}"),
        ] {
            assert_eq!(found(&line), "GitHub", "{line}");
        }
        for line in [format!("# TOKEN={key}"), format!("={key}"), key.clone(), format!("VITE_TOKEN={key}"), String::new(), "TOKEN=".into(), "TOKEN=\"".into()] {
            assert_eq!(found(&line), "", "{line}");
        }
    }

    #[test]
    fn placeholders_are_no_keys() {
        for value in [
            "changeme".into(), "xxx".into(), "<key>".into(), "${OPENAI_API_KEY}".into(), format!("sk-ant-{}", "x".repeat(95)), format!("ghp_{}", "x".repeat(36)),
            format!("sk-proj-your-key-goes-here-{}", random(60)), format!("hf_{}", "a1".repeat(17)), "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_string(),
            format!("sk_test_{}", random(40)), format!("sk-or-v1-{}", random(64)), "$(security find-generic-password -w)".into(),
        ] {
            assert_eq!(found(&format!("AWS_SECRET_ACCESS_KEY={value}")), "", "{value}");
        }
    }

    #[test]
    fn a_private_key_needs_its_body() {
        let begin = "-----BEGIN PRIVATE KEY-----";
        assert_eq!(found(&format!("K=\"{begin}\\n{}\\n\"", random(64))), "PEM");
        assert_eq!(found(&format!("K=\"{begin}\n{}\n\"", random(64))), "PEM");
        assert_eq!(found(&format!("K=\"{begin}\\n...\"\nB=2")), "");
        assert_eq!(found(&format!("K=\"-----BEGIN CERTIFICATE-----\\n{}\"", random(64))), "");
        assert_eq!(found(&format!("# {begin}\\n{}", random(64))), "");
        assert_eq!(found(&format!("VITE_K=\"{begin}\\n{}\"", random(64))), "");
        for text in [
            format!("K=\"{begin}\r\n{}\r\n\"", random(64)), format!("K=\"{begin}\\r\\n{}\"", random(64)), format!("K=\"-----BEGIN ENCRYPTED PRIVATE KEY-----\n{}\"", random(64)),
            format!("K=\"-----BEGIN RSA PRIVATE KEY-----\r\nProc-Type: 4,ENCRYPTED\r\nDEK-Info: AES-128-CBC,00\r\n\r\n{}\"", random(64)),
            format!("K=\"-----BEGIN RSA PRIVATE KEY-----\\nProc-Type: 4,ENCRYPTED\\nDEK-Info: AES-128-CBC,00\\n\\n{}\"", random(64)),
            format!("K='{{\n  \"private_key\": \"{begin}\\n{}\"\n}}'", random(64)),
        ] {
            assert_eq!(found(&text), "PEM", "{text}");
        }
        let account = |newline: &str| format!("{{\"type\":\"service_account\",\"private_key\":\"{begin}{newline}{}\"}}", random(64));
        assert_eq!(found(&format!("G='{}'", account("\\n"))), "Google");
        assert_eq!(found(&format!("G=\"{}\"", account("\\\\n").replace('"', "\\\""))), "Google");
        assert_eq!(found(&format!("G='{}'", account("\\n...\\n"))), "");
    }

    #[test]
    fn several_kinds_and_a_bounded_look() {
        let text = format!("A=sk_live_{}\nB=sk-ant-{}\n", random(30), random(90));
        assert_eq!(found(&text), "Anthropic, Stripe");
        assert_eq!(found(&format!("{}\n{text}", "#".repeat(SAMPLE))), "");
        assert_eq!(kinds(&[0xFF; 4096]), 0);
    }
}
