
use super::custom::Operator;
use crate::address::Range;
use crate::wire::{Reader, Writer};
use Operator::{Between, Cidr, Contains, DomainSuffix, EndsWith, Equals, GreaterThan, LessThan, NotEquals, StartsWith};

pub const MOST_CLAUSES: usize = 16;
pub const LONGEST_VALUE: usize = 200;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Field {
    RemoteIp, RemotePort, ProcessName, Domain, Protocol, Direction, Size, Ja3,
}

impl Field {
    pub fn read(r: &mut Reader) -> Option<Self> {
        use Field::{Direction, Domain, Ja3, ProcessName, Protocol, RemoteIp, RemotePort, Size};
        [RemoteIp, RemotePort, ProcessName, Domain, Protocol, Direction, Size, Ja3].get(usize::from(r.u8()?)).copied()
    }

    pub fn operators(self) -> &'static [Operator] {
        match self {
            Field::RemoteIp => &[Equals, NotEquals, Contains, Cidr],
            Field::RemotePort => &[Equals, NotEquals, GreaterThan, LessThan, Between],
            Field::ProcessName | Field::Ja3 => &[Equals, NotEquals, Contains, StartsWith, EndsWith],
            Field::Domain => &[Equals, NotEquals, Contains, StartsWith, EndsWith, DomainSuffix],
            Field::Protocol | Field::Direction => &[Equals, NotEquals],
            Field::Size => &[Equals, GreaterThan, LessThan, Between],
        }
    }

    fn is_number(self) -> bool {
        matches!(self, Field::RemotePort | Field::Size)
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
#[repr(u8)]
pub enum Fault {
    None, NoTitle, NoClause, TooManyClauses, NoValue, WrongOperator, EmptyValue, LongValue, NoUpper, EmptyUpper, NotANumber, NotARange,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Found {
    pub fault: Fault,
    field: u8,
    operator: u8,
    value: String,
}

impl Found {
    fn of_rule(fault: Fault) -> Self {
        Self { fault, field: 0, operator: 0, value: String::new() }
    }

    pub fn write(&self, w: &mut Writer) {
        w.u8(self.fault as u8);
        w.u8(self.field);
        w.u8(self.operator);
        w.text(&self.value);
        w.count(match self.fault { Fault::TooManyClauses => MOST_CLAUSES, Fault::LongValue => LONGEST_VALUE, _ => 0 });
    }
}

pub type Value<'a> = (&'a str, usize);

pub fn check_clause(field: Field, operator: Operator, values: &[Value], uppers: &[&str]) -> Option<Found> {
    let found = |fault, value: &str| Some(Found { fault, field: field as u8, operator: operator as u8, value: value.to_owned() });
    if values.is_empty() {
        return found(Fault::NoValue, "");
    }
    if !field.operators().contains(&operator) {
        return found(Fault::WrongOperator, "");
    }
    if values.iter().any(|(value, _)| value.is_empty()) {
        return found(Fault::EmptyValue, "");
    }
    if values.iter().any(|(_, letters)| *letters > LONGEST_VALUE) {
        return found(Fault::LongValue, "");
    }
    let uppers = if operator == Between { uppers } else { &[] };
    if operator == Between && uppers.len() != values.len() {
        return found(Fault::NoUpper, "");
    }
    if uppers.iter().any(|upper| upper.is_empty()) {
        return found(Fault::EmptyUpper, "");
    }
    values.iter().map(|(value, _)| *value).chain(uppers.iter().copied()).find_map(|value| {
        if field.is_number() && value.parse::<i64>().is_err() {
            return found(Fault::NotANumber, value);
        }
        if operator == Cidr && Range::read(value).is_none() { found(Fault::NotARange, value) } else { None }
    })
}

pub fn check(r: &mut Reader) -> Option<Found> {
    let text = |r: &mut Reader<'_>| r.bytes().map(String::from_utf8_lossy).map(std::borrow::Cow::into_owned);
    let has_title = r.bool()?;
    let clauses = r.list(|r| {
        let (field, operator) = (Field::read(r)?, Operator::read(r)?);
        Some((field, operator, r.list(|r| Some((text(r)?, r.u32()? as usize)))?, r.list(text)?))
    })?;
    if !r.is_empty() {
        return None;
    }
    if !has_title {
        return Some(Found::of_rule(Fault::NoTitle));
    }
    if clauses.is_empty() {
        return Some(Found::of_rule(Fault::NoClause));
    }
    if clauses.len() > MOST_CLAUSES {
        return Some(Found::of_rule(Fault::TooManyClauses));
    }
    let found = clauses.iter().find_map(|(field, operator, values, uppers)| {
        let values: Vec<Value> = values.iter().map(|(value, letters)| (value.as_str(), *letters)).collect();
        check_clause(*field, *operator, &values, &uppers.iter().map(String::as_str).collect::<Vec<_>>())
    });
    Some(found.unwrap_or(Found::of_rule(Fault::None)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fault(field: Field, operator: Operator, values: &[&str], uppers: &[&str]) -> Option<Fault> {
        let values: Vec<Value> = values.iter().map(|value| (*value, value.chars().count())).collect();
        check_clause(field, operator, &values, uppers).map(|found| found.fault)
    }

    #[test]
    fn values_have_to_mean_something() {
        use Field::{Domain, ProcessName, RemoteIp, RemotePort, Size};
        let long = "é".repeat(LONGEST_VALUE + 1);
        let fits = "é".repeat(LONGEST_VALUE);
        for (field, operator, values, uppers, expected) in [
            (RemotePort, Equals, &["22"][..], &[][..], None),
            (RemotePort, Equals, &["+22", "-1"], &["ignored"], None),
            (RemotePort, Equals, &[], &[], Some(Fault::NoValue)),
            (RemotePort, Contains, &["2"], &[], Some(Fault::WrongOperator)),
            (RemotePort, Equals, &["22", ""], &[], Some(Fault::EmptyValue)),
            (Domain, Equals, &[&long], &[], Some(Fault::LongValue)),
            (Domain, Equals, &[&fits], &[], None),
            (RemotePort, Between, &["1", "2"], &["3"], Some(Fault::NoUpper)),
            (RemotePort, Between, &["1"], &["2", "3"], Some(Fault::NoUpper)),
            (Size, NotEquals, &["1"], &[], Some(Fault::WrongOperator)),
            (RemotePort, Between, &["1"], &[""], Some(Fault::EmptyUpper)),
            (Size, Between, &["1"], &["x"], Some(Fault::NotANumber)),
            (Size, GreaterThan, &["9223372036854775808"], &[], Some(Fault::NotANumber)),
            (RemoteIp, Cidr, &["10.0.0.0/8", "10.0.0.0/33"], &[], Some(Fault::NotARange)),
            (RemoteIp, Equals, &["anything"], &[], None),
            (ProcessName, Cidr, &["10.0.0.0/8"], &[], Some(Fault::WrongOperator)),
        ] {
            assert_eq!(fault(field, operator, values, uppers), expected, "{field:?} {operator:?} {values:?}");
        }
    }

    #[test]
    fn a_rule_needs_a_title_and_some_clauses() {
        let block = |has_title: bool, clauses: usize| {
            let mut w = Writer::default();
            w.flag(has_title);
            w.list(&vec![(); clauses], |w, ()| {
                w.raw(&[1, 0]);
                w.list(&["22"], |w, value| { w.text(value); w.count(2); });
                w.count(0);
            });
            w.bytes
        };
        for (has_title, clauses, expected) in [(true, 1, Fault::None), (false, 0, Fault::NoTitle), (true, 0, Fault::NoClause), (true, 16, Fault::None), (true, 17, Fault::TooManyClauses)] {
            assert_eq!(check(&mut Reader::new(&block(has_title, clauses))).map(|found| found.fault), Some(expected));
        }
        let whole = block(true, 1);
        for end in 0..whole.len() {
            assert_eq!(check(&mut Reader::new(&whole[..end])), None);
        }
        assert_eq!(check(&mut Reader::new(&[whole, vec![0]].concat())), None);
    }
}
