
#[derive(Clone, Copy, PartialEq, Debug)]
#[repr(u8)]
pub enum Access {
    Read,
    History,
    Change,
}

use Access::{Change, History, Read};

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum File {
    None,
    Optional,
    Needed,
}

pub struct Command {
    pub path: &'static str,
    signature: &'static str,
    least: usize,
    most: usize,
    options: &'static [&'static str],
    flags: &'static [&'static str],
    repeatable: &'static [&'static str],
    pub access: Access,
    pub file: File,
    pub is_harmless: bool,
}

const fn command(path: &'static str, access: Access) -> Command {
    Command { path, signature: "", least: 0, most: 0, options: &[], flags: &[], repeatable: &[], access, file: File::None, is_harmless: false }
}

impl Command {
    const fn words(mut self, signature: &'static str, least: usize, most: usize) -> Self {
        (self.signature, self.least, self.most) = (signature, least, most);
        self
    }

    const fn options(mut self, options: &'static [&'static str]) -> Self {
        self.options = options;
        self
    }

    const fn flags(mut self, flags: &'static [&'static str]) -> Self {
        self.flags = flags;
        self
    }

    const fn repeatable(mut self, repeatable: &'static [&'static str]) -> Self {
        self.repeatable = repeatable;
        self
    }

    const fn harmless(mut self) -> Self {
        self.is_harmless = true;
        self
    }

    const fn file(mut self, file: File) -> Self {
        self.file = file;
        self
    }

    pub fn takes_words(&self, count: usize) -> bool {
        (self.least..=self.most).contains(&count)
    }

    pub fn has_flag(&self, name: &str) -> bool {
        self.flags.contains(&name)
    }

    pub fn has_option(&self, name: &str) -> bool {
        self.options.contains(&name) || self.has_flag(name) || (name == "file" && self.file != File::None)
    }

    pub fn may_repeat(&self, name: &str) -> bool {
        self.repeatable.contains(&name)
    }

    pub fn is(&self, path: &[&str]) -> bool {
        self.path.split(' ').eq(path.iter().copied())
    }

    pub fn usage(&self) -> String {
        let mut words = vec!["engfctl".to_owned(), self.path.to_owned()];
        if !self.signature.is_empty() {
            words.push(self.signature.to_owned());
        }
        match self.file {
            File::None => {}
            File::Optional => words.push("[--file <path or ->]".into()),
            File::Needed => words.push("--file <path or ->".into()),
        }
        words.extend(self.flags.iter().map(|name| format!("[--{name}]")));
        words.extend(self.options.iter().map(|name| format!("[--{name} <value>]")));
        words.push("[--json]".into());
        words.join(" ")
    }
}

pub const ALL: &[Command] = &[
    command("status", Read),
    command("rules list", Read).options(&["group", "action", "text"]),
    command("rules show", Read).words("<rule>", 1, 1),
    command("rules add", Change).file(File::Needed),
    command("rules edit", Change).words("<rule>", 1, 1).options(&["name", "notes", "action", "priority", "enabled"]).file(File::Optional),
    command("rules enable", Change).words("<rule>", 1, 1),
    command("rules disable", Change).words("<rule>", 1, 1),
    command("rules delete", Change).words("<rule>", 1, 1),
    command("rules move", Change).words("<rule>", 1, 1).options(&["group", "before"]),
    command("rules import", Change).file(File::Needed),
    command("group list", Read),
    command("group add", Change).words("<name>", 1, 1).options(&["color"]).harmless(),
    command("group rename", Change).words("<name> <new name>", 2, 2).harmless(),
    command("group delete", Change).words("<name>", 1, 1),
    command("tag list", Read),
    command("tag set", Change).words("<application group>", 1, 1).options(&["tags", "category"]),
    command("appgroup list", Read),
    command("appgroup show", Read).words("<name>", 1, 1),
    command("appgroup add", Change).words("<name>", 1, 1).options(&["apps"]).harmless(),
    command("appgroup delete", Change).words("<name>", 1, 1),
    command("appgroup add-app", Change).words("<name> <application>", 2, 2),
    command("appgroup remove-app", Change).words("<name> <application>", 2, 2),
    command("hostgroup list", Read),
    command("hostgroup show", Read).words("<name>", 1, 1),
    command("hostgroup add", Change).words("<name>", 1, 1).options(&["kind", "entries", "ports"]).harmless(),
    command("hostgroup set", Change).words("<name>", 1, 1).options(&["entries", "ports"]),
    command("hostgroup delete", Change).words("<name>", 1, 1),
    command("portgroup list", Read),
    command("portgroup show", Read).words("<name>", 1, 1),
    command("portgroup add", Change).words("<name>", 1, 1).options(&["entries"]).harmless(),
    command("portgroup set", Change).words("<name>", 1, 1).options(&["entries"]),
    command("portgroup delete", Change).words("<name>", 1, 1),
    command("schedule list", Read),
    command("schedule add", Change).words("<name>", 1, 1).options(&["days", "windows"]).harmless(),
    command("schedule set", Change).words("<name>", 1, 1).options(&["days", "windows"]),
    command("schedule delete", Change).words("<name>", 1, 1),
    command("profile list", Read),
    command("profile show", Read).words("<name>", 1, 1),
    command("blocklist list", Read),
    command("blocklist on", Change).words("<name>", 1, 1).harmless(),
    command("blocklist off", Change).words("<name>", 1, 1),
    command("blocklist update", Change).words("[name]", 0, 1),
    command("service list", Read),
    command("service block", Change).words("<service>", 1, 1),
    command("service unblock", Change).words("<service>", 1, 1),
    command("mode show", Read),
    command("mode set", Change).words("<ask|allow|deny>", 1, 1),
    command("lockdown", Change).words("<on|off>", 1, 1),
    command("risky show", Read),
    command("risky keep", Change).harmless(),
    command("risky revert", Change),
    command("pause", Change).words("<duration>", 1, 1),
    command("resume", Change).harmless(),
    command("detection list", Read),
    command("detection set", Change).words("<kind>", 1, 1).options(&["enabled", "priority", "block", "notify", "webhook", "capture"]),
    command("incident list", History),
    command("alerts list", History),
    command("alerts pending", History),
    command("alerts answer", Change).words("<id> <allow|deny>", 2, 2).options(&["for", "scope"]),
    command("log query", History)
        .options(&["action", "text", "app", "host", "address", "port", "protocol", "direction", "country", "interface", "reason", "since", "limit", "format"])
        .repeatable(&["action", "text", "app", "host", "address", "port", "protocol", "direction", "country", "interface", "reason"]),
    command("explain", History).words("[log entry id]", 0, 1).options(&["app", "host", "port", "proto"]).flags(&["last-denied", "last"]),
    command("traffic summary", History).options(&["range", "app"]),
    command("ai inventory", History),
    command("ai models", History).options(&["range"]),
    command("dns show", Read),
    command("settings get", Read).words("[key]", 0, 1),
];

pub fn exactly(path: &[&str]) -> Option<(usize, &'static Command)> {
    ALL.iter().enumerate().find(|(_, command)| command.is(path))
}

pub fn starting(words: &[&str]) -> Option<(usize, &'static Command)> {
    let length = |command: &Command| command.path.split(' ').count();
    ALL.iter().map(|command| (length(command), command)).find(|(count, command)| words.get(..*count).is_some_and(|path| command.is(path)))
}

pub fn usage() -> String {
    let mut text = String::from(
        "usage: engfctl status
       engfctl rules list | rules export
       engfctl alerts list
       engfctl block <host or address> --ttl <number>m|h|d
       engfctl verify-audit
       engfctl profile list | profile use <name>
       engfctl group list | group on <name> | group off <name>
       engfctl log [number of entries] | log stream
       engfctl capture app <name> | capture address <address> [seconds]
       engfctl capture stop
       engfctl settings | settings set <name> <value>
       engfctl backup > file.json | restore <file.json>
       engfctl mcp
and more, listed with --json support in docs/ENGFCTL.md:",
    );
    for command in ALL {
        text.push('\n');
        text.push_str(&command.usage());
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_each_command_takes_and_touches_was_decided() {
        let row = |command: &Command| {
            let usage = command.usage();
            let repeatable = if command.repeatable.is_empty() { String::new() } else { format!(" * {}", command.repeatable.join(" ")) };
            format!("{:?} {}-{} {}{repeatable}", command.access, command.least, command.most, usage.strip_suffix(" [--json]").unwrap_or_default())
        };
        assert_eq!(ALL.iter().map(row).collect::<Vec<_>>(), TABLE.trim().lines().collect::<Vec<_>>());
    }

    #[test]
    fn only_these_changes_go_on_without_a_look_at_what_they_do() {
        let harmless: Vec<_> = ALL.iter().filter(|command| command.is_harmless).map(|command| command.path).collect();
        let expected = ["group add", "group rename", "appgroup add", "hostgroup add", "portgroup add", "schedule add", "blocklist on", "risky keep", "resume"];
        assert_eq!(harmless, expected);
        assert!(ALL.iter().all(|command| !command.is_harmless || command.access == Change));
    }

    const TABLE: &str = "
Read 0-0 engfctl status
Read 0-0 engfctl rules list [--group <value>] [--action <value>] [--text <value>]
Read 1-1 engfctl rules show <rule>
Change 0-0 engfctl rules add --file <path or ->
Change 1-1 engfctl rules edit <rule> [--file <path or ->] [--name <value>] [--notes <value>] [--action <value>] [--priority <value>] [--enabled <value>]
Change 1-1 engfctl rules enable <rule>
Change 1-1 engfctl rules disable <rule>
Change 1-1 engfctl rules delete <rule>
Change 1-1 engfctl rules move <rule> [--group <value>] [--before <value>]
Change 0-0 engfctl rules import --file <path or ->
Read 0-0 engfctl group list
Change 1-1 engfctl group add <name> [--color <value>]
Change 2-2 engfctl group rename <name> <new name>
Change 1-1 engfctl group delete <name>
Read 0-0 engfctl tag list
Change 1-1 engfctl tag set <application group> [--tags <value>] [--category <value>]
Read 0-0 engfctl appgroup list
Read 1-1 engfctl appgroup show <name>
Change 1-1 engfctl appgroup add <name> [--apps <value>]
Change 1-1 engfctl appgroup delete <name>
Change 2-2 engfctl appgroup add-app <name> <application>
Change 2-2 engfctl appgroup remove-app <name> <application>
Read 0-0 engfctl hostgroup list
Read 1-1 engfctl hostgroup show <name>
Change 1-1 engfctl hostgroup add <name> [--kind <value>] [--entries <value>] [--ports <value>]
Change 1-1 engfctl hostgroup set <name> [--entries <value>] [--ports <value>]
Change 1-1 engfctl hostgroup delete <name>
Read 0-0 engfctl portgroup list
Read 1-1 engfctl portgroup show <name>
Change 1-1 engfctl portgroup add <name> [--entries <value>]
Change 1-1 engfctl portgroup set <name> [--entries <value>]
Change 1-1 engfctl portgroup delete <name>
Read 0-0 engfctl schedule list
Change 1-1 engfctl schedule add <name> [--days <value>] [--windows <value>]
Change 1-1 engfctl schedule set <name> [--days <value>] [--windows <value>]
Change 1-1 engfctl schedule delete <name>
Read 0-0 engfctl profile list
Read 1-1 engfctl profile show <name>
Read 0-0 engfctl blocklist list
Change 1-1 engfctl blocklist on <name>
Change 1-1 engfctl blocklist off <name>
Change 0-1 engfctl blocklist update [name]
Read 0-0 engfctl service list
Change 1-1 engfctl service block <service>
Change 1-1 engfctl service unblock <service>
Read 0-0 engfctl mode show
Change 1-1 engfctl mode set <ask|allow|deny>
Change 1-1 engfctl lockdown <on|off>
Read 0-0 engfctl risky show
Change 0-0 engfctl risky keep
Change 0-0 engfctl risky revert
Change 1-1 engfctl pause <duration>
Change 0-0 engfctl resume
Read 0-0 engfctl detection list
Change 1-1 engfctl detection set <kind> [--enabled <value>] [--priority <value>] [--block <value>] [--notify <value>] [--webhook <value>] [--capture <value>]
History 0-0 engfctl incident list
History 0-0 engfctl alerts list
History 0-0 engfctl alerts pending
Change 2-2 engfctl alerts answer <id> <allow|deny> [--for <value>] [--scope <value>]
History 0-0 engfctl log query [--action <value>] [--text <value>] [--app <value>] [--host <value>] [--address <value>] [--port <value>] [--protocol <value>] [--direction <value>] [--country <value>] [--interface <value>] [--reason <value>] [--since <value>] [--limit <value>] [--format <value>] * action text app host address port protocol direction country interface reason
History 0-1 engfctl explain [log entry id] [--last-denied] [--last] [--app <value>] [--host <value>] [--port <value>] [--proto <value>]
History 0-0 engfctl traffic summary [--range <value>] [--app <value>]
History 0-0 engfctl ai inventory
History 0-0 engfctl ai models [--range <value>]
Read 0-0 engfctl dns show
Read 0-1 engfctl settings get [key]
";

    #[test]
    fn the_table_is_consistent() {
        for (place, command) in ALL.iter().enumerate() {
            let path: Vec<&str> = command.path.split(' ').collect();
            assert_eq!(exactly(&path).map(|(at, _)| at), Some(place), "{} is there once", command.path);
            assert_eq!(ALL.iter().filter(|other| format!("{} ", command.path).starts_with(&format!("{} ", other.path))).count(), 1, "{}", command.path);
            assert!(command.file == File::None || command.access == Change, "{}", command.path);
            assert!(command.repeatable.iter().all(|name| command.options.contains(name)), "{}", command.path);
            assert!(command.least <= command.most && command.usage().starts_with(&format!("engfctl {}", command.path)));
            assert!(!command.has_option("json") && !command.has_option(""), "{}", command.path);
        }
        assert!(exactly(&[]).is_none() && exactly(&["rules"]).is_none() && exactly(&["rules list"]).is_none() && exactly(&["rules", "list", "x"]).is_none());
        assert_eq!(starting(&["rules", "list", "x"]).map(|(count, command)| (count, command.path)), Some((2, "rules list")));
        assert!(starting(&[]).is_none() && starting(&["rules"]).is_none());
    }

    #[test]
    fn a_change_names_what_it_changes() {
        let without: Vec<&str> = ALL.iter().filter(|command| command.access == Change && command.takes_words(0)).map(|command| command.path).collect();
        assert_eq!(without, ["rules add", "rules import", "blocklist update", "risky keep", "risky revert", "resume"]);
        assert!(ALL.iter().all(|command| !command.takes_words(3)));
    }

    #[test]
    fn usage_says_what_a_command_takes() {
        let of = |path: &[&str]| exactly(path).map(|(_, command)| command.usage()).unwrap_or_default();
        assert_eq!(of(&["rules", "add"]), "engfctl rules add --file <path or -> [--json]");
        assert_eq!(of(&["group", "add"]), "engfctl group add <name> [--color <value>] [--json]");
        assert_eq!(of(&["rules", "edit"]), "engfctl rules edit <rule> [--file <path or ->] [--name <value>] [--notes <value>] [--action <value>] [--priority <value>] [--enabled <value>] [--json]");
        assert_eq!(of(&["explain"]), "engfctl explain [log entry id] [--last-denied] [--last] [--app <value>] [--host <value>] [--port <value>] [--proto <value>] [--json]");
        assert!(usage().starts_with("usage: engfctl status\n       engfctl rules list") && usage().ends_with("engfctl settings get [key] [--json]"));
    }
}
