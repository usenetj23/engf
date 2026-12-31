
use super::yaml::Node;
use super::Why;
use crate::alerts::allowed::MOST_CLAUSES;

pub type Part = (usize, usize);
pub type Way = Vec<Part>;

pub const LONGEST: usize = 1_000;
pub const MOST_WAYS: usize = 64;
const MOST_PAIRS: usize = 2_048;
const DEEPEST: usize = 32;

struct Parser<'a> {
    words: Vec<&'a str>,
    at: usize,
    depth: usize,
    pairs: usize,
    selections: &'a [(String, Node)],
}

fn words(text: &str) -> Vec<&str> {
    let mut words = Vec::new();
    for word in text.split_whitespace() {
        let mut rest = word;
        while let Some(at) = rest.find(['(', ')']) {
            let (before, from) = rest.split_at(at);
            let (bracket, after) = from.split_at(1);
            words.extend([before, bracket].into_iter().filter(|word| !word.is_empty()));
            rest = after;
        }
        words.extend(Some(rest).filter(|word| !word.is_empty()));
    }
    words
}

pub fn ways(condition: &str, selections: &[(String, Node)]) -> Result<Vec<Way>, Why> {
    let words = words(condition);
    let is = |word: &str, name: &str| word.eq_ignore_ascii_case(name);
    let counts = words.windows(2).any(|pair| matches!(pair, [count, bracket] if is(count, "count") && *bracket == "("));
    if counts || condition.contains('|') || words.iter().any(|word| is(word, "near")) {
        return Err(Why::Aggregation(condition.to_owned()));
    }
    let mut parser = Parser { words, at: 0, depth: 0, pairs: 0, selections };
    let unclear = |unclear: Unclear| match unclear {
        Unclear::Not => Why::Negation(condition.to_owned()),
        Unclear::Condition => Why::Condition(condition.to_owned()),
        Unclear::Missing(name) => Why::Missing(name),
        Unclear::TooMany => Why::TooManyRules(MOST_WAYS),
        Unclear::TooLong => Why::TooManyClauses,
    };
    let ways = parser.either().map_err(unclear)?;
    if parser.word().is_some() { Err(Why::Condition(condition.to_owned())) } else { Ok(ways) }
}

enum Unclear {
    Not,
    Condition,
    Missing(String),
    TooMany,
    TooLong,
}

impl<'a> Parser<'a> {
    fn word(&self) -> Option<&'a str> {
        self.words.get(self.at).copied()
    }

    fn takes(&mut self, word: &str) -> bool {
        let is_next = self.word().is_some_and(|next| next.eq_ignore_ascii_case(word));
        self.at = self.at.saturating_add(usize::from(is_next));
        is_next
    }

    fn either(&mut self) -> Result<Vec<Way>, Unclear> {
        let mut ways = self.both()?;
        while self.takes("or") {
            let more = self.both()?;
            add(&mut ways, more)?;
        }
        Ok(ways)
    }

    fn both(&mut self) -> Result<Vec<Way>, Unclear> {
        let mut ways = self.one()?;
        while self.takes("and") {
            let more = self.one()?;
            ways = self.together(&ways, &more)?;
        }
        Ok(ways)
    }

    fn one(&mut self) -> Result<Vec<Way>, Unclear> {
        if self.takes("not") {
            return Err(Unclear::Not);
        }
        if self.takes("(") {
            self.depth = self.depth.saturating_add(1);
            if self.depth > DEEPEST {
                return Err(Unclear::Condition);
            }
            let ways = self.either()?;
            self.depth = self.depth.saturating_sub(1);
            return if self.takes(")") { Ok(ways) } else { Err(Unclear::Condition) };
        }
        let word = self.word().ok_or(Unclear::Condition)?;
        self.at = self.at.saturating_add(1);
        if self.takes("of") {
            let is_all = word.eq_ignore_ascii_case("all");
            if !is_all && word != "1" && !word.eq_ignore_ascii_case("any") {
                return Err(Unclear::Condition);
            }
            return self.of(is_all);
        }
        let is_name = !word.contains('*') && !["and", "or", "of", ")"].iter().any(|other| word.eq_ignore_ascii_case(other));
        if !is_name {
            return Err(Unclear::Condition);
        }
        let place = self.selections.iter().position(|(name, _)| name == word)
            .ok_or_else(|| if word.eq_ignore_ascii_case("them") { Unclear::Condition } else { Unclear::Missing(word.to_owned()) })?;
        self.selection(place)
    }

    fn of(&mut self, is_all: bool) -> Result<Vec<Way>, Unclear> {
        let word = self.word().filter(|word| !word.contains(['(', ')'])).ok_or(Unclear::Condition)?;
        self.at = self.at.saturating_add(1);
        let is_meant = |name: &str| match word.strip_suffix('*') {
            Some(start) => name.starts_with(start),
            None if word.eq_ignore_ascii_case("them") => !name.starts_with('_'),
            None => name == word,
        };
        if word.strip_suffix('*').unwrap_or(word).contains('*') {
            return Err(Unclear::Condition);
        }
        let mut ways: Option<Vec<Way>> = None;
        for (place, _) in self.selections.iter().enumerate().filter(|(_, (name, _))| is_meant(name)) {
            let more = self.selection(place)?;
            ways = Some(match ways {
                None => more,
                Some(ways) if is_all => self.together(&ways, &more)?,
                Some(mut ways) => {
                    add(&mut ways, more)?;
                    ways
                }
            });
        }
        ways.ok_or_else(|| Unclear::Missing(word.to_owned()))
    }

    fn together(&mut self, ways: &[Way], more: &[Way]) -> Result<Vec<Way>, Unclear> {
        self.pairs = self.pairs.saturating_add(ways.len().saturating_mul(more.len()));
        if self.pairs > MOST_PAIRS {
            return Err(Unclear::Condition);
        }
        let mut all = Vec::new();
        for way in ways {
            for other in more {
                let new: Way = way.iter().chain(other.iter().filter(|part| !way.contains(part))).copied().collect();
                if new.len() > MOST_CLAUSES {
                    return Err(Unclear::TooLong);
                }
                add(&mut all, vec![new])?;
            }
        }
        Ok(all)
    }

    fn selection(&self, place: usize) -> Result<Vec<Way>, Unclear> {
        let count = match self.selections.get(place) {
            Some((_, Node::List(items))) => items.len().max(1),
            _ => 1,
        };
        if count > MOST_WAYS { Err(Unclear::TooMany) } else { Ok((0..count).map(|item| vec![(place, item)]).collect()) }
    }
}

fn add(ways: &mut Vec<Way>, more: Vec<Way>) -> Result<(), Unclear> {
    for way in more {
        if !ways.contains(&way) {
            ways.push(way);
        }
    }
    if ways.len() > MOST_WAYS { Err(Unclear::TooMany) } else { Ok(()) }
}
