
pub mod held;
mod keys;
mod launch;
mod network;
pub mod older;
mod paths;
pub mod settings;

use crate::masking;
use crate::openhash::clean;

const MAXIMUM_HINTS: usize = 16;
const MAXIMUM_DETAIL: usize = 120;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Package = 0,
    Image = 1,
    PlainHttp = 2,
    PlainHttpLocal = 3,
    KeyInEnvironment = 4,
    KeyInHeader = 5,
    KeyInArgument = 6,
    KeyInArgumentAt = 7,
    KeyInAddress = 8,
    WholeDisk = 9,
    WholeHome = 10,
    KeyInField = 11,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Hint {
    pub kind: Kind,
    pub detail: String,
}

#[derive(Default)]
pub struct Entry<'a> {
    pub name: &'a str,
    pub command: &'a str,
    pub arguments: Vec<&'a str>,
    pub url: &'a str,
    pub headers: Vec<(&'a str, &'a str)>,
    pub environment: Vec<(&'a str, &'a str)>,
    pub others: Vec<(&'a str, &'a str)>,
}

impl Entry<'_> {
    pub fn hints(&self) -> Vec<Hint> {
        let mut hints = Hints::default();
        let launch = launch::Launch::of(self.command, &self.arguments);
        let words: Vec<&str> = std::iter::once(self.command).chain(self.arguments.iter().copied()).collect();
        let masked = masking::arguments(&words);
        let is_open = |text: &str| {
            let is_whole = words.contains(&text);
            let alone = masking::arguments(&[text]).concat();
            words.iter().zip(&masked).filter(|(word, _)| if is_whole { **word == text } else { word.contains(text) }).all(|(_, masked)| masked.contains(&alone))
        };
        launch.packages.iter().filter(|package| is_open(package)).for_each(|package| hints.add(Kind::Package, &shown(package)));
        launch.images.iter().filter(|image| is_open(image)).for_each(|image| hints.add(Kind::Image, &shown(image)));

        for address in std::iter::once(self.url).chain(network::addresses(&self.arguments)) {
            if let Some((host, is_local)) = network::plain_http(address) {
                hints.add(if is_local { Kind::PlainHttpLocal } else { Kind::PlainHttp }, &shown(host));
            }
        }

        if keys::in_address(self.url) {
            hints.add(Kind::KeyInAddress, "");
        }
        for (name, _) in self.headers.iter().filter(|(name, value)| keys::is_key(name, value)) {
            hints.add(Kind::KeyInHeader, &masking::name(name));
        }
        for (name, _) in self.environment.iter().filter(|(name, value)| keys::is_key(name, value)) {
            hints.add(Kind::KeyInEnvironment, &masking::name(name));
        }
        if !keys::in_arguments(&[self.command]).is_empty() {
            hints.add(Kind::KeyInArgumentAt, "0");
        }
        for found in keys::in_arguments(&self.arguments) {
            match found {
                Ok(name) => hints.add(Kind::KeyInArgument, &masking::name(&name)),
                Err(number) => hints.add(Kind::KeyInArgumentAt, &number.to_string()),
            }
        }
        for (name, _) in self.others.iter().filter(|(name, value)| keys::is_key(name, value)) {
            hints.add(Kind::KeyInField, &masking::name(name));
        }

        let opened = launch.mounts.iter().map(String::as_str).chain(launch.folders(self.name)).filter(|path| is_open(path));
        for (path, reach) in opened.filter_map(|path| paths::reach(path).map(|reach| (path, reach))) {
            hints.add(if reach == paths::Reach::Disk { Kind::WholeDisk } else { Kind::WholeHome }, &shown(path));
        }
        hints.found
    }
}

#[derive(Default)]
struct Hints {
    found: Vec<Hint>,
}

impl Hints {
    fn add(&mut self, kind: Kind, detail: &str) {
        let hint = Hint { kind, detail: detail.to_owned() };
        if self.found.len() < MAXIMUM_HINTS && !self.found.contains(&hint) {
            self.found.push(hint);
        }
    }
}

fn shown(text: &str) -> String {
    let text = masking::arguments(&[text]).pop().unwrap_or_default();
    clean(&text).unwrap_or_default().chars().take(MAXIMUM_DETAIL).collect()
}

#[cfg(test)]
mod tests;
