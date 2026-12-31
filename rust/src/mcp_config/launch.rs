
use crate::masking::names::words;
use options::{after_option, option_and_value, Known, BUN, DENO, DOCKER, DOCKER_RUN, NPM, NPX, PNPM, PYTHON, WRAPPERS, YARN};

mod options;

const MAXIMUM_DEPTH: usize = 3;
const MAXIMUM_LINE: usize = 16 * 1024;

const FILE_WORDS: [&str; 10] = ["filesystem", "filesystems", "file", "files", "fs", "folder", "folders", "directory", "directories", "disk"];
const GENERAL_NAMES: [&str; 12] = ["index", "main", "server", "cli", "app", "run", "start", "dist", "build", "src", "bin", "lib"];
const FOLDER_OPTIONS: [&str; 15] = [
    "root", "roots", "path", "paths", "dir", "dirs", "directory", "directories", "folder", "folders", "allow", "allowed", "workspace", "workspaces", "mount",
];
const OTHER_OPTIONS: [&str; 14] = ["exclude", "excluded", "ignore", "deny", "denied", "block", "blocked", "base", "sep", "separator", "prefix", "url", "no", "not"];

#[derive(Default)]
pub struct Launch {
    pub packages: Vec<String>,
    pub images: Vec<String>,
    pub mounts: Vec<String>,
    programs: Vec<String>,
    arguments: Vec<String>,
    is_named: bool,
}

impl Launch {
    pub fn of(command: &str, arguments: &[&str]) -> Self {
        let mut launch = Self::default();
        if arguments.is_empty() && command.trim().contains(char::is_whitespace) {
            launch.line(command, 0);
        } else {
            let words: Vec<&str> = std::iter::once(command).chain(arguments.iter().copied()).collect();
            launch.run(&words, 0);
        }
        launch
    }

    pub fn folders<'a>(&'a self, name: &str) -> Vec<&'a str> {
        let is_for_files = std::iter::once(name).chain(self.programs.iter().map(|program| own_name(program))).any(is_about_files);
        let mut folders = Vec::new();
        let mut before: Option<bool> = None;
        for argument in self.arguments.iter().filter(|_| is_for_files) {
            let option = before.take();
            let value = if argument.starts_with('-') {
                let (name, value) = option_and_value(argument);
                if value.is_none() {
                    before = Some(is_folder_option(name));
                }
                value.filter(|_| is_folder_option(name)).unwrap_or("")
            } else if option == Some(false) {
                ""
            } else {
                argument
            };
            folders.extend(value.split(','));
        }
        folders
    }

    fn line(&mut self, line: &str, depth: usize) {
        for command in commands(line) {
            let words: Vec<&str> = command.iter().map(String::as_str).collect();
            self.run(&words, depth);
        }
    }

    fn run(&mut self, words: &[&str], depth: usize) {
        let Some((command, rest)) = words.split_first() else { return };
        let program = command.rsplit('/').next().unwrap_or(command).to_ascii_lowercase();
        match program.as_str() {
            _ if is_assignment(command) => self.run(rest, depth),
            "sh" | "bash" | "zsh" | "dash" | "fish" => {
                let place = rest.iter().position(|word| word.starts_with('-') && !word.starts_with("--") && word.ends_with('c'));
                match place.and_then(|place| rest.get(place.saturating_add(1))) {
                    Some(line) if depth < MAXIMUM_DEPTH => self.line(line, depth.saturating_add(1)),
                    _ => self.program(command, rest),
                }
            }
            "npx" | "pnpx" => self.node(rest, &NPX),
            "bunx" => self.node(rest, &BUN),
            "npm" => self.after(rest, &["exec", "x"], &NPM, |launch, rest| launch.node(rest, &NPX)),
            "pnpm" => {
                self.named_packages(rest, "dlx");
                self.after(rest, &["dlx"], &PNPM, |launch, rest| launch.node(rest, &PNPM));
            }
            "yarn" => self.after(rest, &["dlx"], &YARN, |launch, rest| launch.node(rest, &YARN)),
            "bun" => self.after(rest, &["x"], &BUN, |launch, rest| launch.node(rest, &BUN)),
            "uvx" => self.python(rest, &["--from"], true),
            "uv" => match subcommand(rest, &PYTHON) {
                Some(("tool", rest)) => self.after(rest, &["run"], &PYTHON, |launch, rest| launch.python(rest, &["--from"], true)),
                Some(("run", rest)) => self.python(rest, &[], false),
                _ => {}
            },
            "pipx" => self.after(rest, &["run"], &PYTHON, |launch, rest| launch.python(rest, &["--spec"], true)),
            "deno" => self.deno(rest),
            "docker" | "podman" | "nerdctl" | "container" => match subcommand(rest, &DOCKER) {
                Some(("run" | "create", rest)) => self.container(rest),
                Some(("container", rest)) => self.after(rest, &["run", "create"], &DOCKER, Self::container),
                _ => {}
            },
            "mise" | "op" | "doppler" | "infisical" => {
                let place = rest.iter().position(|word| *word == "--").map_or(rest.len(), |place| place.saturating_add(1));
                self.run(rest.get(place..).unwrap_or(&[]), depth);
            }
            _ => match WRAPPERS.iter().find(|(name, ..)| *name == program) {
                Some((_, known, words)) => {
                    if let Some(rest) = after_wrapper(rest, known, *words) {
                        self.run(rest, depth);
                    }
                }
                None => self.program(command, rest),
            },
        }
    }

    fn after(&mut self, rest: &[&str], names: &[&str], known: &Known, read: impl FnOnce(&mut Self, &[&str])) {
        if let Some((_, rest)) = subcommand(rest, known).filter(|(name, _)| names.contains(name)) {
            read(self, rest);
        }
    }

    fn program(&mut self, program: &str, arguments: &[&str]) {
        self.programs.push(program.to_owned());
        self.programs.extend(arguments.iter().find(|word| !word.starts_with('-')).map(|word| (*word).to_owned()));
        self.arguments.extend(arguments.iter().map(|word| (*word).to_owned()));
    }

    fn package(&mut self, package: &str, is_fixed: bool) {
        self.programs.push(package.to_owned());
        if !is_fixed && !package.is_empty() && !package.contains('$') {
            self.packages.push(package.to_owned());
        }
    }

    fn node(&mut self, words: &[&str], known: &Known) {
        let (mut is_named, mut is_installed_only) = (self.is_named, false);
        let mut rest = words;
        while let Some((word, after)) = rest.split_first() {
            let (option, value) = option_and_value(word);
            match option {
                "--no-install" | "--no" => is_installed_only = true,
                "-p" | "--package" => {
                    is_named = true;
                    let package = value.or_else(|| after.first().copied()).unwrap_or("");
                    self.package(package, is_installed_only || is_fixed_node(package));
                }
                _ if word.starts_with('-') => {}
                _ => {
                    if !is_named {
                        self.package(word, is_installed_only || is_fixed_node(word));
                    }
                    self.arguments.extend(after.iter().map(|word| (*word).to_owned()));
                    return;
                }
            }
            let Some(next) = after_option(rest, known) else { return };
            rest = next;
        }
    }

    fn named_packages(&mut self, words: &[&str], command: &str) {
        let Some(place) = words.iter().position(|word| *word == command) else { return };
        for (at, word) in words.iter().enumerate().take(place) {
            let (option, value) = option_and_value(word);
            if option == "--package" {
                let package = value.or_else(|| words.get(at.saturating_add(1)).copied()).unwrap_or("");
                self.package(package, is_fixed_node(package));
                self.is_named = true;
            }
        }
    }

    fn python(&mut self, words: &[&str], sources: &[&str], runs_package: bool) {
        let mut is_named = !runs_package;
        let mut rest = words;
        while let Some((word, after)) = rest.split_first() {
            let (option, value) = option_and_value(word);
            let is_source = sources.contains(&option);
            if is_source || matches!(option, "--with" | "-w") {
                is_named |= is_source;
                for package in value.or_else(|| after.first().copied()).unwrap_or("").split(',') {
                    self.package(package, is_fixed_python(package));
                }
            } else if !word.starts_with('-') {
                if is_named {
                    self.programs.push((*word).to_owned());
                    self.programs.extend(after.iter().find(|word| !word.starts_with('-')).map(|word| (*word).to_owned()));
                } else {
                    self.package(word, is_fixed_python(word));
                }
                self.arguments.extend(after.iter().map(|word| (*word).to_owned()));
                return;
            }
            let Some(next) = after_option(rest, &PYTHON) else { return };
            rest = next;
        }
    }

    fn deno(&mut self, words: &[&str]) {
        let Some((name, rest)) = subcommand(words, &DENO) else { return };
        let mut rest = if matches!(name, "run" | "serve" | "x") { rest } else { words };
        while rest.first().is_some_and(|word| word.starts_with('-')) {
            let Some(next) = after_option(rest, &DENO) else { return };
            rest = next;
        }
        let Some((script, rest)) = rest.split_first() else { return };
        if script.starts_with("npm:") || script.starts_with("jsr:") {
            self.package(script, is_fixed_node(script));
        } else if let Some((_, address)) = script.split_once("://") {
            let has_version = |part: &str| part.rsplit_once('@').is_some_and(|(_, version)| is_exact(version, 3) || is_commit(version));
            self.package(script, script.starts_with("file:") || address.split('/').skip(1).any(|part| has_version(part) || (part.len() == 40 && is_commit(part))));
        }
        self.program(script, rest);
    }

    fn container(&mut self, words: &[&str]) {
        let mut rest = words;
        while let Some((word, after)) = rest.split_first() {
            if *word == "--" {
                rest = after;
                continue;
            }
            if !word.starts_with('-') {
                if !is_fixed_image(word) {
                    self.images.push((*word).to_owned());
                }
                return;
            }
            if word.starts_with("--") {
                let (option, value) = option_and_value(word);
                let given = value.or_else(|| after.first().copied()).unwrap_or("");
                match option {
                    "--volume" => self.volume(given),
                    "--mount" => self.mounts.extend(
                        given.split(',').filter_map(|part| part.split_once('=')).filter(|(name, _)| matches!(*name, "src" | "source")).map(|(_, path)| path.to_owned()),
                    ),
                    _ => {}
                }
                if value.is_none() && DOCKER_RUN.is_switch(option) && matches!(given, "true" | "false") {
                    return;
                }
                let Some(next) = after_option(rest, &DOCKER_RUN) else { return };
                rest = next;
            } else {
                let option = word.trim_start_matches('-').trim_start_matches(['i', 't', 'd', 'P', 'q']);
                rest = after;
                let Some(letter) = option.chars().next() else { continue };
                let glued = option.get(letter.len_utf8()..).unwrap_or("").trim_start_matches('=');
                let value = if glued.is_empty() { after.first().copied().unwrap_or("") } else { glued };
                if letter == 'v' {
                    self.volume(value);
                }
                if glued.is_empty() {
                    rest = after.get(1..).unwrap_or(&[]);
                }
            }
        }
    }

    fn volume(&mut self, value: &str) {
        let end = value.rfind('}').map_or(0, |place| place.saturating_add(1));
        if let Some((name, rest)) = value.split_at_checked(end) {
            if let Some((path, _)) = rest.split_once(':') {
                self.mounts.push(format!("{name}{path}"));
            }
        }
    }
}

fn subcommand<'a, 'b>(words: &'b [&'a str], known: &Known) -> Option<(&'a str, &'b [&'a str])> {
    let mut rest = words;
    loop {
        let (word, after) = rest.split_first()?;
        if !word.starts_with('-') {
            return Some((word, after));
        }
        rest = after_option(rest, known)?;
    }
}

fn after_wrapper<'a, 'b>(words: &'b [&'a str], known: &Known, own: usize) -> Option<&'b [&'a str]> {
    let mut rest = words;
    while rest.first().is_some_and(|word| word.starts_with('-') || is_assignment(word)) {
        rest = if rest.first().is_some_and(|word| is_assignment(word)) { rest.get(1..)? } else { after_option(rest, known)? };
    }
    rest.get(own..)
}

fn is_about_files(name: &str) -> bool {
    words(name).iter().any(|word| FILE_WORDS.contains(&word.as_str()))
}

fn is_folder_option(name: &str) -> bool {
    let words = words(name);
    let has = |list: &[&str]| words.iter().any(|word| list.contains(&word.as_str()));
    has(&FOLDER_OPTIONS) && !has(&OTHER_OPTIONS)
}

fn own_name(program: &str) -> &str {
    let is_telling = |part: &&str| !part.is_empty() && !GENERAL_NAMES.contains(&part.split('.').next().unwrap_or(part));
    if program.starts_with(['/', '.', '~']) { program.rsplit('/').find(is_telling).unwrap_or("") } else { program }
}

fn is_assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
}

pub(super) fn commands(line: &str) -> Vec<Vec<String>> {
    let mut commands = vec![Vec::new()];
    let (mut word, mut is_word, mut quote) = (String::new(), false, None);
    let mut letters = line.chars().take(MAXIMUM_LINE);
    let mut end = |word: &mut String, is_word: &mut bool, ends_command: bool| {
        if std::mem::take(is_word) {
            if let Some(command) = commands.last_mut() {
                command.push(std::mem::take(word));
            }
        }
        if ends_command {
            commands.push(Vec::new());
        }
    };
    while let Some(letter) = letters.next() {
        match (quote, letter) {
            (Some(open), _) if letter == open => quote = None,
            (Some('"') | None, '\\') => {
                word.extend(letters.next());
                is_word = true;
            }
            (Some(_), _) => word.push(letter),
            (None, '"' | '\'') => {
                quote = Some(letter);
                is_word = true;
            }
            (None, ';' | '&' | '|' | '\n') => end(&mut word, &mut is_word, true),
            (None, _) if letter.is_whitespace() => end(&mut word, &mut is_word, false),
            _ => {
                word.push(letter);
                is_word = true;
            }
        }
    }
    end(&mut word, &mut is_word, true);
    commands.retain(|command| !command.is_empty());
    commands
}

fn is_local(package: &str) -> bool {
    ["./", "../", "/", "~", "file:"].iter().any(|start| package.starts_with(start)) || package == "."
}

fn is_exact(version: &str, parts: usize) -> bool {
    let version = version.trim_start_matches(['v', '=']);
    let core = version.split(['-', '+']).next().unwrap_or("");
    let numbers: Vec<&str> = core.split('.').collect();
    let is_plain = version.bytes().all(|b| b.is_ascii_alphanumeric() || b".-+".contains(&b));
    is_plain && numbers.len() >= parts && numbers.iter().take(parts).all(|part| part.starts_with(|c: char| c.is_ascii_digit())) && !numbers.contains(&"x")
}

fn is_commit(text: &str) -> bool {
    (7..=64).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_fixed_node(package: &str) -> bool {
    if is_local(package) {
        return true;
    }
    let package = package.split_once("@npm:").map_or(package, |(_, target)| target);
    let package = package.strip_prefix("npm:").or_else(|| package.strip_prefix("jsr:")).unwrap_or(package).trim_start_matches('/');
    let is_source = package.contains(':') || (package.contains('/') && !package.starts_with('@'));
    if is_source && !package.split('/').next().is_some_and(|name| name.contains('@') && !name.contains(':')) {
        return package.rsplit_once('#').is_some_and(|(_, place)| is_commit(place));
    }
    let name = package.get(1..).unwrap_or("");
    name.rsplit_once('@').is_some_and(|(_, version)| is_exact(version.split('/').next().unwrap_or(""), 3))
}

fn is_fixed_python(package: &str) -> bool {
    let package = package.trim();
    if is_local(package) {
        return true;
    }
    if let Some((_, address)) = package.split_once("://") {
        let path = address.split('#').next().unwrap_or("").split_once('/').map_or("", |(_, path)| path);
        return path.rsplit_once('@').is_some_and(|(_, place)| is_commit(place));
    }
    match package.split_once("==") {
        Some((_, version)) => is_exact(version.trim_start_matches('=').trim(), 1),
        None => package.split_once('@').is_some_and(|(_, version)| is_exact(version.trim(), 1)),
    }
}

fn is_fixed_image(image: &str) -> bool {
    let is_hash = |text: &str| text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit());
    image.contains('$') || is_hash(image.strip_prefix("sha256:").unwrap_or(image)) || image.rsplit_once("@sha256:").is_some_and(|(_, hash)| is_hash(hash))
}
