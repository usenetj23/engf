
use crate::wire::{Reader, Writer};
use std::collections::HashMap;

struct Runtime {
    name: &'static str,
    bundles: &'static [&'static str],
    apps: &'static [&'static str],
    files: &'static [&'static str],
    folders: &'static [&'static str],
    modules: &'static [&'static str],
}

const RUNTIMES: [Runtime; 14] = [
    Runtime { name: "oMLX", bundles: &["app.omlx"], apps: &["omlx"], files: &["omlx", "omlx-server", "omlx-cli"], folders: &[".omlx"], modules: &["omlx"] },
    Runtime { name: "Splash", bundles: &["ai.inco.splash"], apps: &[], files: &[], folders: &[], modules: &[] },
    Runtime { name: "Ollama", bundles: &["com.electron.ollama"], apps: &["ollama"], files: &["ollama", "ollama_llama_server"], folders: &[".ollama"], modules: &[] },
    Runtime { name: "LM Studio", bundles: &["ai.elementlabs.lmstudio"], apps: &["lm studio"], files: &["llmster"], folders: &[".lmstudio"], modules: &[] },
    Runtime { name: "Jan", bundles: &["jan.ai.app"], apps: &[], files: &[], folders: &[], modules: &[] },
    Runtime { name: "GPT4All", bundles: &["com.nomic-ai.gpt4all"], apps: &["gpt4all"], files: &["gpt4all"], folders: &[], modules: &[] },
    Runtime { name: "Msty", bundles: &["app.msty.app", "com.mstystudio.app"], apps: &["msty", "mstystudio"], files: &[], folders: &[], modules: &[] },
    Runtime { name: "llama.cpp", bundles: &[], apps: &[], files: &["llama-server", "llama-cli"], folders: &[], modules: &[] },
    Runtime { name: "llamafile", bundles: &[], apps: &[], files: &["llamafile"], folders: &[], modules: &[] },
    Runtime { name: "KoboldCpp", bundles: &[], apps: &[], files: &["koboldcpp", "koboldcpp-mac-arm64"], folders: &[], modules: &[] },
    Runtime { name: "LocalAI", bundles: &[], apps: &["localai"], files: &["local-ai", "localai"], folders: &[], modules: &[] },
    Runtime { name: "MLX LM", bundles: &[], apps: &[], files: &[], folders: &[], modules: &["mlx_lm"] },
    Runtime { name: "MLX VLM", bundles: &[], apps: &[], files: &[], folders: &[], modules: &["mlx_vlm"] },
    Runtime { name: "vLLM", bundles: &[], apps: &[], files: &[], folders: &[], modules: &["vllm"] },
];

const GENERAL: [&str; 14] = ["sh", "bash", "zsh", "dash", "ksh", "fish", "java", "bun", "deno", "uv", "uvx", "osascript", "env", "swift"];
const GENERAL_VERSIONED: [&str; 6] = ["python", "node", "ruby", "perl", "php", "lua"];

pub mod role {
    pub const OWN: u8 = 0;
    pub const STARTED: u8 = 1;
    pub const NONE: u8 = 255;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Offer {
    Program = 0,
    Script = 1,
    Shared = 2,
    Moving = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reach {
    Started = 0,
    Unsure = 1,
    Itself = 2,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Seen<'a> {
    pub path: &'a str,
    pub pattern: Option<&'a str>,
    pub bundle: Option<&'a str>,
    pub container: Option<&'a str>,
    pub script: Option<&'a str>,
    pub is_script_versioned: bool,
    pub command: Option<&'a str>,
    pub starters: Vec<&'a str>,
    pub is_listening: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Model {
    pub name: &'static str,
    pub key: String,
    pub place: String,
    pub script: Option<String>,
    pub offer: Offer,
    pub is_file: bool,
    pub is_exact: bool,
    pub is_listening: bool,
    pub reach: Reach,
    pub is_application: bool,
    pub sample: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Member {
    pub model: u32,
    pub role: u8,
}

impl Member {
    const NONE: Self = Self { model: u32::MAX, role: role::NONE };
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    App,
    Program,
    Folder,
    Script,
    Moving,
    Shared,
}

struct Found {
    runtime: &'static Runtime,
    kind: Kind,
    key: String,
    place: String,
    script: Option<String>,
}

pub fn find(seen: &[Seen]) -> (Vec<Model>, Vec<Member>) {
    let own: Vec<Option<Found>> = seen.iter().map(identify).collect();
    let mut list = Models::default();
    let mut members: Vec<Member> = seen.iter().zip(&own).zip(0u32..).map(|((program, found), number)| match found {
        Some(found) if found.kind != Kind::Folder => Member { model: list.put(found, sample(program, found, number), program.is_listening), role: role::OWN },
        _ => Member::NONE,
    }).collect();
    for (((program, found), number), member) in seen.iter().zip(&own).zip(0u32..).zip(members.iter_mut()) {
        if member.role != role::NONE {
            continue;
        }
        let starter = list.starter(program, found.as_ref().map(|f| f.runtime.name));
        *member = match (starter, found) {
            (Some(model), _) => Member { model, role: role::STARTED },
            (None, Some(found)) => Member { model: list.put(found, sample(program, found, number), program.is_listening), role: role::OWN },
            (None, None) => Member::NONE,
        };
    }
    (list.models, members)
}

fn sample(program: &Seen, found: &Found, number: u32) -> u32 {
    if found.kind == Kind::App && program.container.is_some() { u32::MAX } else { number }
}

#[derive(Default)]
struct Models {
    models: Vec<Model>,
    places: HashMap<String, u32>,
    folders: Vec<(String, u32)>,
}

impl Models {
    fn put(&mut self, found: &Found, sample: u32, is_listening: bool) -> u32 {
        if let Some(place) = self.places.get(&found.key) {
            if let Some(model) = self.models.get_mut(*place as usize) {
                model.sample = model.sample.min(sample);
                model.is_listening |= is_listening;
            }
            return *place;
        }
        let place = u32::try_from(self.models.len()).unwrap_or(u32::MAX);
        self.places.insert(found.key.clone(), place);
        if found.kind == Kind::App {
            self.folders.push((format!("{}/", found.place), place));
        }
        let offer = match found.kind {
            Kind::Shared => Offer::Shared,
            Kind::Moving => Offer::Moving,
            Kind::Script => Offer::Script,
            Kind::App | Kind::Program | Kind::Folder => Offer::Program,
        };
        let is_application = found.kind == Kind::App;
        let is_file = !is_application && application(&found.place).is_some();
        let reach = match offer {
            Offer::Program if is_application => Reach::Started,
            Offer::Program if !is_file => Reach::Unsure,
            _ => Reach::Itself,
        };
        self.models.push(Model {
            name: found.runtime.name,
            key: found.key.clone(),
            place: found.place.clone(),
            script: found.script.clone(),
            offer,
            is_file,
            is_exact: offer == Offer::Program,
            reach,
            is_application,
            is_listening,
            sample,
        });
        place
    }

    fn starter(&mut self, program: &Seen, only: Option<&str>) -> Option<u32> {
        for path in &program.starters {
            let known = self.folders.iter().find(|(folder, _)| path.starts_with(folder.as_str())).map(|(_, model)| *model);
            let model = match known {
                Some(model) => model,
                None => {
                    let Some(found) = identify(&Seen { path, ..Seen::default() }) else { continue };
                    if only.is_some_and(|name| name != found.runtime.name) || *path == program.path {
                        continue;
                    }
                    self.put(&found, u32::MAX, false)
                }
            };
            if only.is_none_or(|name| self.models.get(model as usize).is_some_and(|m| m.name == name)) {
                return Some(model);
            }
        }
        None
    }
}

fn identify(program: &Seen) -> Option<Found> {
    let app = application(program.path);
    let at_app = |runtime, place: &str| Found { runtime, kind: Kind::App, key: place.to_owned(), place: place.to_owned(), script: None };
    let itself = |runtime, kind| Found { runtime, kind, key: any_version(program), place: program.path.to_owned(), script: None };
    let claimed = |bundle: Option<&str>| bundle.and_then(|claimed| RUNTIMES.iter().find(|r| r.bundles.iter().any(|b| is_bundle(claimed, b))));
    let of_application = if program.container.is_some() { program.container } else { program.bundle };
    if let Some(runtime) = claimed(of_application) {
        return Some(app.map_or_else(|| itself(runtime, Kind::Program), |app| at_app(runtime, app)));
    }
    if let Some(app) = app {
        let name = file_name(app).to_lowercase();
        let name = name.strip_suffix(".app").unwrap_or(&name);
        if let Some(runtime) = RUNTIMES.iter().find(|r| r.apps.contains(&name)) {
            return Some(at_app(runtime, app));
        }
    }
    let name = file_name(program.path).to_lowercase();
    if is_general(&name) {
        return given(program);
    }
    let named = RUNTIMES.iter().find(|r| r.files.iter().any(|file| *file == name) || (r.name == "llamafile" && name.ends_with(".llamafile")));
    if let Some(runtime) = claimed(program.bundle).or(named) {
        return Some(itself(runtime, Kind::Program));
    }
    let runtime = RUNTIMES.iter().find(|r| folders(program.path).any(|folder| r.folders.contains(&folder)))?;
    Some(itself(runtime, Kind::Folder))
}

fn given(program: &Seen) -> Option<Found> {
    if let Some(script) = program.script {
        let runtime = of_script(script)?;
        let kind = if program.is_script_versioned { Kind::Moving } else { Kind::Script };
        return Some(Found { runtime, kind, key: script.to_owned(), place: program.path.to_owned(), script: Some(script.to_owned()) });
    }
    let mut words = program.command?.split_ascii_whitespace().skip(1);
    let runtime = loop {
        let word = words.next()?;
        if word == "-m" {
            break of_module(words.next()?)?;
        }
        if word == "-c" {
            return None;
        }
        if !word.starts_with('-') {
            break of_script(word)?;
        }
    };
    Some(Found { runtime, kind: Kind::Shared, key: format!("{} {}", runtime.name, any_version(program)), place: program.path.to_owned(), script: None })
}

fn of_module(module: &str) -> Option<&'static Runtime> {
    let first = module.split('.').next()?;
    RUNTIMES.iter().find(|r| r.modules.contains(&first))
}

fn of_script(script: &str) -> Option<&'static Runtime> {
    let mut parts = script.rsplit('/');
    let name = parts.next()?;
    if !name.ends_with(".py") {
        return of_module(name);
    }
    let mut above = parts.collect::<Vec<_>>().into_iter().rev().skip_while(|part| *part != "site-packages");
    above.next()?;
    of_module(above.next()?)
}

fn any_version(program: &Seen) -> String {
    program.pattern.unwrap_or(program.path).to_owned()
}

fn is_bundle(claimed: &str, known: &str) -> bool {
    let claimed = claimed.to_lowercase();
    claimed.strip_prefix(known).is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
}

fn is_general(name: &str) -> bool {
    let is_version = |rest: &str| rest.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    GENERAL.contains(&name) || GENERAL_VERSIONED.iter().any(|known| name.strip_prefix(known).is_some_and(is_version))
}

fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn folders(path: &str) -> impl Iterator<Item = &str> {
    path.rsplit_once('/').map_or("", |(folder, _)| folder).split('/')
}

fn application(path: &str) -> Option<&str> {
    let mut end = 0usize;
    for part in path.split_inclusive('/') {
        end = end.saturating_add(part.len());
        if let Some(name) = part.strip_suffix('/') {
            if name.len() > 4 && name.to_lowercase().ends_with(".app") {
                return path.get(..end.saturating_sub(1));
            }
        }
    }
    None
}

impl<'a> Seen<'a> {
    fn read(r: &mut Reader<'a>) -> Option<Self> {
        fn text<'a>(r: &mut Reader<'a>) -> Option<&'a str> {
            std::str::from_utf8(r.bytes()?).ok()
        }
        Some(Self {
            path: text(r)?,
            pattern: r.optional(text)?,
            bundle: r.optional(text)?,
            container: r.optional(text)?,
            script: r.optional(text)?,
            is_script_versioned: r.bool()?,
            command: r.optional(text)?,
            starters: r.list(text)?,
            is_listening: r.bool()?,
        })
    }
}

pub fn answer(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut r = Reader::new(bytes);
    let seen = r.list(Seen::read)?;
    if !r.is_empty() {
        return None;
    }
    let (models, members) = find(&seen);
    let mut w = Writer::default();
    w.count(models.len());
    for model in &models {
        w.bytes(model.name.as_bytes());
        w.bytes(model.key.as_bytes());
        w.bytes(model.place.as_bytes());
        w.raw(&[u8::from(model.script.is_some())]);
        if let Some(script) = &model.script {
            w.bytes(script.as_bytes());
        }
        w.raw(&[model.offer as u8, u8::from(model.is_file), u8::from(model.is_exact), u8::from(model.is_listening), model.reach as u8, u8::from(model.is_application)]);
        w.raw(&model.sample.to_le_bytes());
    }
    w.count(members.len());
    for member in &members {
        w.raw(&member.model.to_le_bytes());
        w.raw(&[member.role]);
    }
    Some(w.bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(path: &str) -> Seen<'_> {
        Seen { path, ..Seen::default() }
    }

    fn names(seen: &[Seen]) -> Vec<&'static str> {
        find(seen).0.iter().map(|m| m.name).collect()
    }

    const OMLX: &str = "/Applications/oMLX.app/Contents/MacOS/oMLX";
    const PYTHON: &str = "/opt/homebrew/bin/python3.13";

    #[test]
    fn knows_the_usual_programs() {
        for (path, name) in [
            (OMLX, "oMLX"),
            ("/Applications/Ollama.app/Contents/Resources/ollama", "Ollama"),
            ("/opt/homebrew/bin/ollama", "Ollama"),
            ("/Applications/LM Studio.app/Contents/Frameworks/LM Studio Helper.app/Contents/MacOS/LM Studio Helper", "LM Studio"),
            ("/Users/me/.lmstudio/bin/lms", "LM Studio"),
            ("/opt/homebrew/bin/llama-server", "llama.cpp"),
            ("/Applications/gpt4all/bin/gpt4all.app/Contents/MacOS/gpt4all", "GPT4All"),
            ("/usr/local/bin/local-ai", "LocalAI"),
            ("/Users/me/Downloads/mistral-7b.llamafile", "llamafile"),
        ] {
            assert_eq!(names(&[at(path)]), [name], "{path}");
        }
    }

    #[test]
    fn a_name_that_only_looks_like_a_model_is_none() {
        for path in [
            "/usr/local/bin/ollama-exporter",
            "/Users/me/ollama/notes",
            "/Applications/Ollama Helper Tool.app/Contents/MacOS/tool",
            "/Applications/Splash.app/Contents/MacOS/Splash",
            "/Applications/Jan.app/Contents/MacOS/Jan",
            "/Users/me/lmstudio/run",
            "/usr/local/bin/llama-server-monitor",
            "/usr/local/bin/vllm-dashboard",
            "/usr/bin/curl",
            PYTHON,
        ] {
            assert!(names(&[at(path)]).is_empty(), "{path}");
        }
        let splash = Seen { bundle: Some("ai.inco.splash"), ..at("/Applications/Splash.app/Contents/MacOS/Splash") };
        assert_eq!(names(&[splash]), ["Splash"]);
        let other = Seen { bundle: Some("ai.inco.splashscreen"), ..at("/Applications/Splash.app/Contents/MacOS/Splash") };
        assert!(names(&[other]).is_empty());
    }

    #[test]
    fn a_python_inside_the_application_is_the_model_and_another_is_not() {
        let inside = Seen { container: Some("ai.inco.splash"), ..at("/Applications/Splash.app/Contents/Resources/splash/python/bin/python3.13") };
        let (models, members) = find(&[at(PYTHON), inside]);
        assert_eq!(models.len(), 1);
        assert_eq!((models[0].place.as_str(), models[0].offer, models[0].is_exact, models[0].sample), ("/Applications/Splash.app", Offer::Program, true, u32::MAX));
        assert_eq!(members, [Member::NONE, Member { model: 0, role: role::OWN }]);
    }

    #[test]
    fn one_python_runs_a_model_and_another_does_not() {
        let model = Seen { script: Some("/Users/me/venv/bin/mlx_lm.server"), ..at(PYTHON) };
        let other = Seen { script: Some("/Users/me/bin/backup.py"), ..at(PYTHON) };
        let (models, members) = find(&[other, model.clone(), at(PYTHON)]);
        assert_eq!(models.len(), 1);
        assert_eq!((models[0].name, models[0].offer, models[0].is_exact, models[0].sample), ("MLX LM", Offer::Script, false, 1));
        assert_eq!(models[0].script.as_deref(), Some("/Users/me/venv/bin/mlx_lm.server"));
        assert_eq!(members, [Member::NONE, Member { model: 0, role: role::OWN }, Member::NONE]);
        let versioned = Seen { is_script_versioned: true, ..model };
        assert_eq!(find(&[versioned]).0[0].offer, Offer::Moving);
    }

    #[test]
    fn a_module_is_known_from_the_command_line_and_gets_no_switch() {
        let running = |command| Seen { command: Some(command), is_listening: true, ..at(PYTHON) };
        let (models, _) = find(&[running("python3 -u -m mlx_lm.server --port 8080"), at(PYTHON)]);
        assert_eq!(models.len(), 1);
        assert_eq!((models[0].name, models[0].offer, models[0].is_exact, models[0].is_listening), ("MLX LM", Offer::Shared, false, true));
        for command in ["python3 -m http.server", "python3 serve.py --model mlx_lm", "python3 mlx_lm.py", "python3 -c mlx_lm", "python3 -m mlx_lm_tools", "python3", ""] {
            assert!(names(&[running(command)]).is_empty(), "{command}");
        }
        assert_eq!(names(&[running("python3 /v/lib/python3.13/site-packages/vllm/entrypoints/cli/main.py serve")]), ["vLLM"]);
        assert!(names(&[Seen { command: Some("vim -m mlx_lm.server"), ..at("/usr/bin/vim") }]).is_empty());
    }

    #[test]
    fn two_versions_are_one_model_and_two_programs_are_two() {
        let one = Seen { pattern: Some("/opt/homebrew/Cellar/ollama/*/bin/ollama"), ..at("/opt/homebrew/Cellar/ollama/0.9.1/bin/ollama") };
        let two = Seen { pattern: Some("/opt/homebrew/Cellar/ollama/*/bin/ollama"), ..at("/opt/homebrew/Cellar/ollama/0.9.2/bin/ollama") };
        let app = at("/Applications/Ollama.app/Contents/MacOS/Ollama");
        let (models, members) = find(&[one, two, app]);
        assert_eq!(models.iter().map(|m| m.name).collect::<Vec<_>>(), ["Ollama", "Ollama"]);
        assert_eq!(members.iter().map(|m| m.model).collect::<Vec<_>>(), [0, 0, 1]);
    }

    #[test]
    fn programs_a_model_started_are_told_apart_from_it() {
        let curl = |starters: &[&'static str]| Seen { starters: starters.to_vec(), ..at("/usr/bin/curl") };
        let splash = Seen { bundle: Some("ai.inco.splash"), ..at("/Applications/Splash.app/Contents/MacOS/Splash") };
        let seen = [
            curl(&["/bin/sh", OMLX]),
            curl(&["/Applications/iTerm.app/Contents/MacOS/iTerm2"]),
            curl(&["/Applications/Splash.app/Contents/MacOS/Splash"]),
            splash,
            curl(&[PYTHON]),
        ];
        let (models, members) = find(&seen);
        let of = |place: usize| (members[place].role, models.get(members[place].model as usize).map(|m| m.name));
        assert_eq!(of(0), (role::STARTED, Some("oMLX")));
        assert_eq!(of(1), (role::NONE, None));
        assert_eq!(of(2), (role::STARTED, Some("Splash")));
        assert_eq!(of(3), (role::OWN, Some("Splash")));
        assert_eq!(of(4), (role::NONE, None));
        assert_eq!(models.iter().find(|m| m.name == "oMLX").map(|m| (m.sample, m.place.as_str())), Some((u32::MAX, "/Applications/oMLX.app")));
    }

    #[test]
    fn a_model_started_by_another_program_stays_itself() {
        let server = Seen { starters: vec![OMLX], ..at("/opt/homebrew/bin/llama-server") };
        let (models, members) = find(&[server]);
        assert_eq!((models.len(), models[0].name, members[0].role), (1, "llama.cpp", role::OWN));
    }

    #[test]
    fn a_tool_known_by_its_folder_belongs_to_the_application_that_started_it() {
        let lmstudio = "/Applications/LM Studio.app/Contents/MacOS/LM Studio";
        let worker = "/Users/me/.lmstudio/bin/lms";
        let (models, members) = find(&[Seen { starters: vec![lmstudio], ..at(worker) }, at(lmstudio)]);
        assert_eq!((models.len(), members[0].role, members[1].role), (1, role::STARTED, role::OWN));
        let (models, members) = find(&[at(worker), at(lmstudio)]);
        assert_eq!((models.len(), members[0].role), (2, role::OWN));
    }

    #[test]
    fn a_model_inside_another_application_is_not_that_application() {
        let foo = Some("com.example.foo");
        for path in [
            "/Applications/Foo.app/Contents/MacOS/llama-server",
            "/Applications/Foo.app/Contents/Helpers/llama-server",
            "/Applications/Foo.app/Contents/Frameworks/Engine.framework/llama-server",
            "/Applications/Foo.app/Contents/Resources/Ollama.app/Contents/MacOS/Ollama",
        ] {
            let (models, _) = find(&[Seen { bundle: foo, ..at(path) }]);
            assert_eq!((models[0].place.as_str(), models[0].is_file), (path, true), "{path}");
        }
        let path = "/Applications/Foo.app/Contents/Resources/engine";
        let tool = Seen { container: foo, bundle: Some("com.electron.ollama.engine"), ..at(path) };
        assert_eq!(find(&[tool]).0[0].place, path);
        assert_eq!(find(&[Seen { container: foo, script: Some("/v/bin/mlx_lm.server"), ..at("/Applications/Foo.app/Contents/Resources/python3") }]).0[0].reach, Reach::Itself);
        assert_eq!([OMLX, "/opt/homebrew/bin/ollama", "/Applications/Foo.app/Contents/MacOS/llama-server"].map(|path| find(&[at(path)]).0[0].reach),
                   [Reach::Started, Reach::Unsure, Reach::Itself]);
        assert!(!find(&[at(OMLX)]).0[0].is_file && !find(&[at("/opt/homebrew/bin/ollama")]).0[0].is_file);
    }

    #[test]
    fn a_general_program_in_a_folder_of_a_model_is_known_only_by_what_it_runs() {
        let python = "/Users/me/.omlx/venv/bin/python3.13";
        assert!(names(&[at(python)]).is_empty());
        assert!(names(&[Seen { script: Some("/Users/me/bin/backup.py"), ..at(python) }]).is_empty());
        assert_eq!(names(&[Seen { command: Some("python3.13 -m mlx_lm.server"), ..at(python) }]), ["MLX LM"]);
    }

    #[test]
    fn a_folder_is_compared_whole_and_the_nearest_starter_counts() {
        let backup = "/Volumes/Backup/Applications/oMLX.app.old/tool";
        let elsewhere = "/Volumes/Backup/Applications/oMLX.app/Contents/MacOS/tool";
        let curl = |starters: Vec<&'static str>| Seen { starters, ..at("/usr/bin/curl") };
        let (models, members) = find(&[at(OMLX), curl(vec![elsewhere]), curl(vec![backup])]);
        assert_eq!((models.len(), members[1].model, members[2]), (2, 1, Member::NONE));
        let ollama = "/Applications/Ollama.app/Contents/MacOS/Ollama";
        let (models, members) = find(&[at(OMLX), at(ollama), curl(vec![ollama, OMLX]), curl(vec![OMLX, ollama])]);
        assert_eq!((models.len(), members[2].model, members[3].model), (2, 1, 0));
        let server = "/opt/homebrew/bin/llama-server";
        assert_eq!(find(&[Seen { starters: vec![server], ..at(server) }]).1, [Member { model: 0, role: role::OWN }]);
        let lms = "/Users/me/.lmstudio/bin/lms";
        assert_eq!(find(&[Seen { starters: vec![lms], ..at(lms) }]).1, [Member { model: 0, role: role::OWN }]);
    }

    #[test]
    fn one_program_that_listens_is_enough_and_the_first_is_the_sample() {
        let quiet = at(OMLX);
        let listening = Seen { is_listening: true, ..at(OMLX) };
        for seen in [[quiet.clone(), listening.clone()], [listening, quiet]] {
            let (models, _) = find(&seen);
            assert_eq!((models.len(), models[0].is_listening, models[0].sample), (1, true, 0));
        }
        let started = Seen { starters: vec![OMLX], ..at("/usr/bin/curl") };
        assert_eq!(find(&[started, at("/bin/ls"), at(OMLX), at(OMLX)]).0[0].sample, 2);
    }

    #[test]
    fn an_application_needs_a_name() {
        assert_eq!(application("/x/.app/tool"), None);
        assert_eq!(application("/x/a.app/tool"), Some("/x/a.app"));
        assert_eq!(application("/x/a.app"), None);
        assert_eq!(application("/x/A.APP/y.app/tool"), Some("/x/A.APP"));
    }

    #[test]
    fn broken_bytes_give_no_answer() {
        assert_eq!(answer(&[1, 0, 0, 0, 9]), None);
        assert_eq!(answer(&[0, 0, 0, 0, 1]), None);
        assert_eq!(answer(&[0, 0, 0, 0]), Some(vec![0; 8]));
    }
}
