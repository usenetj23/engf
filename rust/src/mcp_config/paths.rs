
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Reach {
    Disk,
    Home,
}

const HOMES: [&str; 6] = ["~", "$HOME", "${HOME}", "${userHome}", "${env:HOME}", "%HOME%"];

pub fn reach(path: &str) -> Option<Reach> {
    let path = path.trim().trim_matches(['"', '\'']);
    let path = path.strip_prefix("file://").unwrap_or(path);
    let home = HOMES.iter().find_map(|home| path.strip_prefix(home).filter(|rest| rest.is_empty() || rest.starts_with('/')));
    if home.is_none() && !path.starts_with('/') {
        return None;
    }
    let mut parts: Vec<&str> = if home.is_some() { vec!["Users", "~"] } else { Vec::new() };
    for part in home.unwrap_or(path).split('/') {
        match part {
            "" | "." | "*" | "**" => {}
            ".." => {
                parts.pop();
            }
            _ => parts.push(part),
        }
    }
    let parts = parts.strip_prefix(&["System", "Volumes", "Data"]).unwrap_or(&parts);
    match parts {
        [] | ["Volumes", "Macintosh HD"] => Some(Reach::Disk),
        ["Users"] | ["var", "root"] | ["private", "var", "root"] => Some(Reach::Home),
        ["Users", name] if *name != "Shared" => Some(Reach::Home),
        _ => None,
    }
}
