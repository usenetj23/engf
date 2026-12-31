
use crate::blocked::Address;
use crate::wire::{Reader, Text};

const FIELDS: usize = 8;
const DIRECTION: usize = 5;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Operator {
    Equals, NotEquals, Contains, StartsWith, EndsWith, DomainSuffix, Cidr, GreaterThan, LessThan, Between,
}

impl Operator {
    pub fn read(r: &mut Reader) -> Option<Self> {
        use Operator::{Between, Cidr, Contains, DomainSuffix, EndsWith, Equals, GreaterThan, LessThan, NotEquals, StartsWith};
        [Equals, NotEquals, Contains, StartsWith, EndsWith, DomainSuffix, Cidr, GreaterThan, LessThan, Between].get(usize::from(r.u8()?)).copied()
    }
}

struct Value {
    text: Text,
    number: Option<i64>,
    upper: Option<i64>,
    range: Option<(Address, u32)>,
}

struct Clause {
    field: usize,
    operator: Operator,
    values: Vec<Value>,
}

struct Rule {
    is_enabled: bool,
    is_any: bool,
    clauses: Vec<Clause>,
}

pub struct CustomRules {
    rules: Vec<Rule>,
    is_needed: [bool; FIELDS],
}

struct Fact<'a> {
    text: &'a [u8],
    address: Option<Address>,
}

fn number(text: &[u8]) -> Option<i64> {
    std::str::from_utf8(text).ok()?.parse().ok()
}

fn direction(text: &[u8]) -> &[u8] {
    [&b"out"[..], b"in"].into_iter().find(|name| text.starts_with(name)).unwrap_or(text)
}

impl Value {
    fn read(r: &mut Reader) -> Option<Self> {
        let text = r.text()?;
        Some(Self {
            number: number(&text), text, upper: r.optional(Reader::bytes)?.and_then(number),
            range: r.optional(|r| {
                let (address, prefix) = (Address::from_bytes(r.bytes()?)?, u32::from(r.u8()?));
                Some((address.masked(prefix)?, prefix))
            })?,
        })
    }

    fn matches(&self, operator: Operator, field: usize, fact: &Fact) -> bool {
        let compare = |matches: fn(i64, i64) -> bool| number(fact.text).zip(self.number).is_some_and(|(actual, wanted)| matches(actual, wanted));
        match operator {
            Operator::Equals | Operator::NotEquals if field == DIRECTION => direction(fact.text) == direction(&self.text),
            Operator::Equals | Operator::NotEquals => *fact.text == *self.text,
            Operator::Contains => !self.text.is_empty() && fact.text.windows(self.text.len()).any(|part| *part == *self.text),
            Operator::StartsWith => fact.text.starts_with(&self.text),
            Operator::EndsWith => fact.text.ends_with(&self.text),
            Operator::DomainSuffix => {
                let host = fact.text.strip_suffix(b".").unwrap_or(fact.text);
                !self.text.is_empty() && host.strip_suffix(&*self.text).is_some_and(|rest| rest.is_empty() || rest.ends_with(b"."))
            }
            Operator::Cidr => fact.address.zip(self.range).is_some_and(|(address, (network, prefix))| address.masked(prefix) == Some(network)),
            Operator::GreaterThan => compare(|actual, wanted| actual > wanted),
            Operator::LessThan => compare(|actual, wanted| actual < wanted),
            Operator::Between => number(fact.text).zip(self.number).zip(self.upper)
                .is_some_and(|((actual, a), b)| actual >= a.min(b) && actual <= a.max(b)),
        }
    }
}

impl Clause {
    fn matches(&self, facts: &[Vec<Fact>; FIELDS]) -> bool {
        let Some(facts) = facts.get(self.field).filter(|facts| !facts.is_empty()) else { return false };
        let is_any = self.values.iter().any(|value| facts.iter().any(|fact| value.matches(self.operator, self.field, fact)));
        is_any != (self.operator == Operator::NotEquals)
    }
}

impl CustomRules {
    pub fn read(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes);
        let mut is_needed = [false; FIELDS];
        let rules = r.list(|r| Some(Rule {
            is_enabled: r.bool()?, is_any: r.bool()?,
            clauses: r.list(|r| {
                let field = usize::from(r.u8()?);
                *is_needed.get_mut(field)? = true;
                Some(Clause { field, operator: Operator::read(r)?, values: r.list(Value::read)? })
            })?,
        }))?;
        r.is_empty().then_some(Self { rules, is_needed })
    }

    pub fn first(&self, connection: &[u8]) -> Option<Option<usize>> {
        let mut r = Reader::new(connection);
        let mut facts: [Vec<Fact>; FIELDS] = Default::default();
        for (facts, _) in facts.iter_mut().zip(self.is_needed).filter(|(_, is_needed)| *is_needed) {
            *facts = r.list(|r| Some(Fact { text: r.bytes()?, address: Address::from_bytes(r.bytes()?) }))?;
        }
        let found = self.rules.iter().position(|rule| {
            let mut clauses = rule.clauses.iter();
            rule.is_enabled && !rule.clauses.is_empty()
                && if rule.is_any { clauses.any(|clause| clause.matches(&facts)) } else { clauses.all(|clause| clause.matches(&facts)) }
        });
        r.is_empty().then_some(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn survives_any_bytes() {
        let mut state = 3u64;
        for _ in 0..20_000 {
            let bytes: Vec<u8> = (0..40).map(|_| {
                state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                let random = (state >> 40) as u8;
                if random & 1 == 0 { (random >> 1) % 3 } else { 0 }
            }).collect();
            let _ = CustomRules::read(&bytes).and_then(|rules| rules.first(&bytes));
        }
    }

    #[test]
    fn compares_numbers_and_domains() {
        let value = |text: &str, upper: Option<i64>| Value { text: text.as_bytes().into(), number: number(text.as_bytes()), upper, range: None };
        let matches = |v: &Value, op, text: &str| v.matches(op, 1, &Fact { text: text.as_bytes(), address: None });
        assert!(matches(&value("9", Some(3)), Operator::Between, "3") && !matches(&value("9", None), Operator::Between, "9"));
        assert!(!matches(&value("5", None), Operator::GreaterThan, "x") && matches(&value("-5", None), Operator::GreaterThan, "+5"));
        assert!(matches(&value("b.c", None), Operator::DomainSuffix, "a.b.c.") && !matches(&value("b.c", None), Operator::DomainSuffix, "ab.c"));
        assert!(!matches(&value("", None), Operator::DomainSuffix, "") && !matches(&value("", None), Operator::Contains, "a"));
    }
}
