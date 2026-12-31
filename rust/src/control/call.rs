
use super::catalog::{self, Command};
use super::text;
use crate::wire::{Reader, Writer};

const MAXIMUM_TEXT: usize = 1_024;
const MAXIMUM_VALUES: usize = 64;

#[derive(Default, Debug, PartialEq, Clone)]
pub struct Call<'a> {
    pub path: Vec<&'a str>,
    pub arguments: Vec<&'a str>,
    pub options: Vec<(&'a str, Vec<&'a str>)>,
    pub json: bool,
}

#[derive(Debug, PartialEq)]
pub enum Problem {
    UnknownCommand,
    WrongArguments(String),
    UnknownOption(String, String),
    MissingValue(String),
    Repeated(String),
    TooLong,
}

impl Problem {
    pub fn message(&self) -> String {
        match self {
            Self::UnknownCommand => "Unknown command.".into(),
            Self::WrongArguments(usage) => format!("Wrong arguments: {usage}"),
            Self::UnknownOption(name, usage) => format!("Unknown option --{name}: {usage}"),
            Self::MissingValue(name) => format!("--{name} needs a value."),
            Self::Repeated(name) => format!("--{name} may be given only once."),
            Self::TooLong => "A value is too long, holds a control character or there are too many.".into(),
        }
    }
}

impl<'a> Call<'a> {
    pub fn parse(words: &[&'a str]) -> Result<Self, Problem> {
        let (count, command) = catalog::starting(words).ok_or(Problem::UnknownCommand)?;
        let (path, rest) = words.split_at_checked(count).ok_or(Problem::UnknownCommand)?;
        let mut call = Self { path: path.to_vec(), ..Self::default() };
        let mut rest = rest.iter().copied();
        while let Some(word) = rest.next() {
            if word == "--" {
                call.arguments.extend(rest);
                break;
            }
            let Some(option) = word.strip_prefix("--") else {
                call.arguments.push(word);
                continue;
            };
            let (name, value) = option.split_once('=').map_or((option, None), |(name, value)| (name, Some(value)));
            if name == "json" && value.is_none() {
                call.json = true;
                continue;
            }
            if !command.has_option(name) {
                return Err(Problem::UnknownOption(name.into(), command.usage()));
            }
            let value = value.or_else(|| if command.has_flag(name) { Some("on") } else { rest.next() });
            call.add(name, value.ok_or_else(|| Problem::MissingValue(name.into()))?);
        }
        call.check_by(command)?;
        Ok(call)
    }

    fn add(&mut self, name: &'a str, value: &'a str) {
        match self.options.iter_mut().find(|(known, _)| *known == name) {
            Some((_, values)) => values.push(value),
            None => self.options.push((name, vec![value])),
        }
    }

    pub fn option(&self, name: &str) -> Option<&'a str> {
        self.options.iter().find(|(known, _)| *known == name).and_then(|(_, values)| values.last().copied())
    }

    pub fn has(&self, name: &str) -> bool {
        self.options.iter().any(|(known, _)| *known == name)
    }

    pub fn check(&self) -> Result<usize, Problem> {
        let (place, command) = catalog::exactly(&self.path).ok_or(Problem::UnknownCommand)?;
        self.check_by(command)?;
        Ok(place)
    }

    fn check_by(&self, command: &Command) -> Result<(), Problem> {
        if !command.takes_words(self.arguments.len()) {
            return Err(Problem::WrongArguments(command.usage()));
        }
        if let Some((name, _)) = self.options.iter().find(|(name, _)| !command.has_option(name)) {
            return Err(Problem::UnknownOption((*name).into(), command.usage()));
        }
        if let Some((name, _)) = self.options.iter().find(|(_, values)| values.is_empty()) {
            return Err(Problem::MissingValue((*name).into()));
        }
        if let Some((name, _)) = self.options.iter().find(|(name, values)| values.len() > 1 && !command.may_repeat(name)) {
            return Err(Problem::Repeated((*name).into()));
        }
        let values = || self.arguments.iter().chain(self.options.iter().flat_map(|(_, values)| values));
        let is_unsafe = |text: &&str| text.chars().nth(MAXIMUM_TEXT).is_some() || text.chars().any(char::is_control);
        if values().nth(MAXIMUM_VALUES).is_some() || values().any(is_unsafe) { Err(Problem::TooLong) } else { Ok(()) }
    }

    pub fn read(r: &mut Reader<'a>) -> Option<Self> {
        let (path, arguments) = (r.list(text)?, r.list(text)?);
        let options = r.list(|r| Some((text(r)?, r.list(text)?)))?;
        let mut names: Vec<&str> = options.iter().map(|(name, _)| *name).collect();
        names.sort_unstable();
        names.dedup();
        (names.len() == options.len()).then_some(Self { path, arguments, options, json: r.bool()? })
    }

    pub fn write(&self, w: &mut Writer) {
        w.texts(&self.path);
        w.texts(&self.arguments);
        w.list(&self.options, |w, (name, values)| {
            w.text(name);
            w.texts(values);
        });
        w.flag(self.json);
    }
}
