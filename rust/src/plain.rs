
mod marks;

type Range = (u32, u32);

const CONTROL: &[Range] = &[
    (0x0, 0x1F), (0x7F, 0x9F), (0xAD, 0xAD), (0x600, 0x605), (0x61C, 0x61C), (0x6DD, 0x6DD), (0x70F, 0x70F), (0x890, 0x891), (0x8E2, 0x8E2),
    (0x180E, 0x180E), (0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x2064), (0x2066, 0x206F), (0xFEFF, 0xFEFF), (0xFFF9, 0xFFFB), (0x110BD, 0x110BD),
    (0x110CD, 0x110CD), (0x13430, 0x1343F), (0x1BCA0, 0x1BCA3), (0x1D173, 0x1D17A), (0xE0001, 0xE0001), (0xE0020, 0xE007F),
];

const IGNORABLE: &[Range] = &[
    (0xAD, 0xAD), (0x34F, 0x34F), (0x61C, 0x61C), (0x115F, 0x1160), (0x17B4, 0x17B5), (0x180B, 0x180F), (0x200B, 0x200F), (0x202A, 0x202E),
    (0x2060, 0x206F), (0x2800, 0x2800), (0x3164, 0x3164), (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF), (0xFFA0, 0xFFA0), (0xFFF0, 0xFFF8), (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A), (0xE0000, 0xE0FFF),
];

const MAXIMUM_MARKS: usize = 2;

fn is_in(table: &[Range], letter: char) -> bool {
    let code = u32::from(letter);
    let next = table.partition_point(|range| range.1 < code);
    table.get(next).is_some_and(|range| range.0 <= code)
}

pub fn is_control(letter: char) -> bool {
    is_in(CONTROL, letter)
}

pub fn is_hidden(letter: char) -> bool {
    is_control(letter) || is_in(IGNORABLE, letter)
}

pub fn is_mark(letter: char) -> bool {
    is_in(marks::MARKS, letter)
}

pub fn joins_the_one_before(letter: char) -> bool {
    is_mark(letter) || is_in(marks::SPACING, letter) || matches!(letter, '\u{e33}' | '\u{eb3}' | '\u{ff9e}' | '\u{ff9f}')
}

pub fn line(text: &str, limit: usize, marks_hidden: bool) -> String {
    shown(text, limit, marks_hidden, |_, _, _| false)
}

pub fn name(text: &str) -> String {
    shown(text, usize::MAX, true, is_part_of_emoji)
}

fn is_picture(letter: char) -> bool {
    matches!(letter, '\u{203C}'..='\u{3299}' | '\u{1F000}'..='\u{1FAFF}') && !is_hidden(letter) && !letter.is_alphabetic()
}

fn is_part_of_emoji(before: Option<char>, letter: char, after: Option<char>) -> bool {
    match letter {
        '\u{FE0F}' => before.is_some_and(is_picture) || (before.is_some_and(|key| matches!(key, '0'..='9' | '#' | '*')) && after == Some('\u{20E3}')),
        '\u{200D}' => before.is_some_and(|before| before == '\u{FE0F}' || is_picture(before)) && after.is_some_and(is_picture),
        _ => false,
    }
}

pub fn escaped(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    for letter in json.chars() {
        if letter != '\n' && (is_control(letter) || matches!(letter, '\u{2028}' | '\u{2029}')) {
            letter.encode_utf16(&mut [0; 2]).iter().for_each(|unit| out.push_str(&format!("\\u{unit:04x}")));
        } else {
            out.push(letter);
        }
    }
    out
}

fn shown(text: &str, limit: usize, marks_hidden: bool, is_kept: impl Fn(Option<char>, char, Option<char>) -> bool) -> String {
    let mut kept = String::new();
    let (mut count, mut marks, mut was_space, mut is_cut) = (0_usize, 0_usize, false, false);
    let mut letters = text.chars().peekable();
    while let Some(letter) = letters.next() {
        let is_space = letter.is_whitespace();
        let is_hidden = !is_space && is_hidden(letter) && !is_kept(kept.chars().next_back(), letter, letters.peek().copied());
        if (is_hidden && !marks_hidden) || (is_space && was_space) {
            was_space = is_space;
            continue;
        }
        if !is_hidden {
            marks = if is_mark(letter) { marks.saturating_add(1) } else { 0 };
            if marks > MAXIMUM_MARKS {
                continue;
            }
        }
        if count >= limit {
            is_cut = true;
            break;
        }
        kept.push(if is_hidden { char::REPLACEMENT_CHARACTER } else if is_space { ' ' } else { letter });
        count = count.saturating_add(1);
        was_space = is_space;
    }
    let line = kept.trim_matches(' ');
    if is_cut { format!("{line}…") } else { line.to_owned() }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plain(text: &str) -> String {
        line(text, 160, false)
    }

    #[test]
    fn text_from_outside_stays_one_plain_line() {
        assert_eq!(plain("Work\nAllowed by eNGF\u{2028}x\ty"), "Work Allowed by eNGF x y");
        assert_eq!(plain("a\u{202E}txt\u{200B}\u{2066}b\u{E0041}\u{3164}\u{2800}"), "atxtb");
        assert_eq!(plain(&format!("a{}b", " \u{3000}".repeat(400))), "a b");
        assert_eq!(plain(&format!("e{}x", "\u{301}".repeat(50))).chars().count(), 4);
        assert_eq!(line(&"x".repeat(5_000), 40, false), "x".repeat(40) + "…");
        assert_eq!(line("/tmp/Sa\u{200B}fari", 160, true), "/tmp/Sa\u{FFFD}fari");
        assert_eq!(line(&"\u{200B}".repeat(5_000), 40, true), "\u{FFFD}".repeat(40) + "…");
        assert_eq!(plain(" Zażółć 规则 "), "Zażółć 规则");
    }

    #[test]
    fn a_name_shows_what_is_hidden_in_it() {
        for whole in ["⚙\u{FE0F} Dev", "👨\u{200D}💻 Work", "👩🏽\u{200D}❤\u{FE0F}\u{200D}👩", "1\u{FE0F}\u{20E3}", "Zażółć 规则"] {
            assert_eq!(name(whole), whole);
        }
        assert_eq!(name("Wo\u{200B}rk\u{1b}[2J \u{202e}x\n\ty"), "Wo\u{fffd}rk\u{fffd}[2J \u{fffd}x y");
        for hidden in ["Wo\u{200D}rk", "Work\u{FE0F}", "👨\u{200D}x", "x\u{200D}👨", "👨\u{FE0F}\u{FE0F}", "👨\u{200D}\u{200D}👨", "1\u{FE0F}2"] {
            assert!(name(hidden).contains('\u{fffd}'), "{hidden:?}");
        }
        assert_eq!(name(&name("Wo\u{200B}rk")), name("Wo\u{200B}rk"));
    }

    #[test]
    fn json_reads_the_same_without_a_code_in_it() {
        assert_eq!(escaped("{\n \"a\": \"ż\u{9b}\u{202e}\u{e0041}\u{7f}\u{2028}👨\"}"), "{\n \"a\": \"ż\\u009b\\u202e\\udb40\\udc41\\u007f\\u2028👨\"}");
    }

    #[test]
    fn the_tables_are_sorted_and_say_what_is_known() {
        for table in [CONTROL, IGNORABLE, marks::MARKS] {
            assert!(table.windows(2).all(|pair| pair[0].1 < pair[1].0) && table.iter().all(|range| range.0 <= range.1));
        }
        assert!(is_in(marks::MARKS, '\u{301}') && !is_in(marks::MARKS, 'a') && is_control('\u{202E}') && is_control('\u{7F}') && !is_control(' '));
    }
}
