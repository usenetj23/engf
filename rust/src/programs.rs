
use crate::wire::{Reader, Text};

const DEVELOPER_ID: u8 = 0;
const APPLE_SYSTEM: u8 = 1;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action {
    Allow,
    Deny,
    Ask,
    Pass,
}

impl Action {
    pub fn read(r: &mut Reader) -> Option<Self> {
        Some(match r.u8()? {
            0 => Self::Allow,
            1 => Self::Deny,
            2 => Self::Ask,
            3 => Self::Pass,
            _ => return None,
        })
    }
}

pub struct Reference {
    by_path: bool,
    bundle: Option<Text>,
    team: Option<Text>,
    path: Option<Text>,
    pin: Option<Text>,
    is_simulator: bool,
    is_pattern: bool,
}

pub struct Program<'a> {
    bundle: Option<&'a [u8]>,
    path: &'a [u8],
    helper: Option<&'a [u8]>,
    container: Option<&'a [u8]>,
    team: Option<&'a [u8]>,
    code: Option<&'a [u8]>,
    signing: u8,
    is_development: bool,
    is_simulator: bool,
    is_sealed: bool,
    pattern: Option<&'a [u8]>,
}

pub struct Script<T> {
    path: T,
    contents: Option<T>,
    stamp: Option<T>,
}

pub struct App<'a> {
    pub program: Program<'a>,
    pub is_apple_service: bool,
    pub is_shared_helper: bool,
    pub user: Option<u32>,
    pub script: Option<Script<&'a [u8]>>,
    pub starter: Option<Program<'a>>,
    pub ancestors: Vec<Program<'a>>,
}

impl<'a> Program<'a> {
    fn read(r: &mut Reader<'a>) -> Option<Self> {
        Some(Self {
            bundle: r.optional(Reader::bytes)?,
            path: r.bytes()?,
            helper: r.optional(Reader::bytes)?,
            container: r.optional(Reader::bytes)?,
            team: r.optional(Reader::bytes)?,
            code: r.optional(Reader::bytes)?,
            signing: r.u8()?,
            is_development: r.bool()?,
            is_simulator: r.bool()?,
            is_sealed: r.bool()?,
            pattern: r.optional(Reader::bytes)?,
        })
    }

    pub fn is_verified(&self) -> bool {
        self.signing == DEVELOPER_ID || self.signing == APPLE_SYSTEM
    }

    pub fn is_apple(&self) -> bool {
        self.signing == APPLE_SYSTEM
    }

    pub fn has_verified_developer(&self) -> bool {
        self.is_verified() && !self.is_development
    }

    pub fn path(&self) -> &'a [u8] {
        self.path
    }

    pub fn team(&self) -> Option<&'a [u8]> {
        self.team
    }

    pub fn is_by(&self, team: &[u8]) -> bool {
        self.is_verified() && self.team == Some(team)
    }

    pub fn bundles(&self) -> impl Iterator<Item = &'a [u8]> {
        [self.bundle, self.helper, self.container].into_iter().flatten()
    }

    pub fn paths(&self) -> impl Iterator<Item = &'a [u8]> {
        [Some(self.path), self.pattern].into_iter().flatten()
    }
}

impl<'a> App<'a> {
    pub fn read(bytes: &'a [u8]) -> Option<Self> {
        let mut r = Reader::new(bytes);
        let app = Self {
            program: Program::read(&mut r)?,
            is_apple_service: r.bool()?,
            is_shared_helper: r.bool()?,
            user: r.optional(Reader::u32)?,
            script: r.optional(|r| Some(Script { path: r.bytes()?, contents: r.optional(Reader::bytes)?, stamp: r.optional(Reader::bytes)? }))?,
            starter: r.optional(Program::read)?,
            ancestors: r.list(Program::read)?,
        };
        r.is_empty().then_some(app)
    }
}

impl Script<Text> {
    pub fn read(r: &mut Reader) -> Option<Self> {
        Some(Self { path: r.text()?, contents: r.optional(Reader::text)?, stamp: r.optional(Reader::text)? })
    }

    pub fn matches(&self, running: Option<&Script<&[u8]>>, action: Action) -> bool {
        running.is_some_and(|running| *self.path == *running.path && (action != Action::Allow || self.is_unchanged(running)))
    }

    fn is_unchanged(&self, running: &Script<&[u8]>) -> bool {
        match (self.contents.as_deref(), running.contents) {
            (Some(ours), Some(theirs)) => ours == theirs,
            _ => self.stamp.is_some() && self.stamp.as_deref() == running.stamp,
        }
    }
}

impl Reference {
    pub fn read(r: &mut Reader) -> Option<Self> {
        Some(Self {
            by_path: r.bool()?,
            bundle: r.optional(Reader::text)?,
            team: r.optional(Reader::text)?,
            path: r.optional(Reader::text)?,
            pin: r.optional(Reader::text)?,
            is_simulator: r.bool()?,
            is_pattern: r.bool()?,
        })
    }

    pub fn key(&self) -> Option<(bool, &[u8])> {
        let text = if self.by_path { &self.path } else { &self.bundle };
        text.as_deref().map(|text| (self.by_path, text))
    }

    pub fn pinned_path(&self) -> Option<&[u8]> {
        if self.by_path && self.pin.is_some() { self.path.as_deref() } else { None }
    }

    pub fn unpinned(&self) -> Self {
        Self {
            by_path: self.by_path,
            bundle: self.bundle.clone(),
            team: self.team.clone(),
            path: self.path.clone(),
            pin: None,
            is_simulator: self.is_simulator,
            is_pattern: self.is_pattern,
        }
    }

    pub fn matches(&self, program: &Program) -> bool {
        (self.by_path || self.is_simulator == program.is_simulator) && self.matches_in_either_world(program)
    }

    fn matches_in_either_world(&self, program: &Program) -> bool {
        if self.by_path { self.matches_path(program) } else { self.matches_signature(program) }
    }

    fn matches_signature(&self, program: &Program) -> bool {
        let Some(bundle) = self.bundle.as_deref() else { return false };
        if program.bundle.is_none() || (program.bundle != Some(bundle) && program.helper != Some(bundle)) || !program.is_verified() {
            return false;
        }
        match self.team.as_deref() {
            Some(team) => program.team == Some(team),
            None => program.is_apple(),
        }
    }

    fn matches_path(&self, program: &Program) -> bool {
        let Some(path) = self.path.as_deref() else { return false };
        if self.is_pattern {
            return self.is_version(program) && self.team.as_deref().is_some_and(|team| program.is_by(team));
        }
        path == program.path && (self.pin.is_none() || program.is_sealed || self.pin.as_deref() == program.code)
    }

    pub fn contains(&self, program: &Program) -> bool {
        !self.by_path && self.bundle.is_some() && self.bundle.as_deref() == program.container
    }

    fn is_version(&self, program: &Program) -> bool {
        self.by_path && self.pin.is_none() && self.is_pattern && self.path.is_some() && self.path.as_deref() == program.pattern
    }

    pub fn is_changed(&self, program: &Program) -> bool {
        self.pinned_path() == Some(program.path) && !program.is_sealed && self.pin.as_deref() != program.code
    }

    pub fn covers(&self, app: &App, action: Action, helpers: Option<Helpers>) -> bool {
        let program = &app.program;
        self.matches(program)
            || (action != Action::Allow && (self.matches_in_either_world(program) || self.contains(program) || self.is_version(program)))
            || helpers.is_some_and(|helpers| self.has_helper(app, action, helpers))
    }

    fn has_helper(&self, app: &App, action: Action, helpers: Helpers) -> bool {
        let is_tool = self.contains(&app.program);
        let is_started = app.starter.as_ref().is_some_and(|starter| {
            self.matches(starter) || (action != Action::Allow && (self.matches_in_either_world(starter) || self.is_version(starter) || self.contains(starter)))
        });
        if !is_tool && !is_started {
            return false;
        }
        if action != Action::Allow || (is_started && helpers == Helpers::AnyProgram) {
            return true;
        }
        if !app.program.is_verified() {
            return false;
        }
        match self.team.as_deref() {
            Some(team) => app.program.team == Some(team),
            None => is_tool && app.program.is_apple(),
        }
    }
}

pub struct Named {
    reference: Reference,
    name: Text,
    pattern: Option<Text>,
}

impl Named {
    pub fn read(r: &mut Reader) -> Option<Self> {
        Some(Self { reference: Reference::read(r)?, name: r.text()?, pattern: r.optional(Reader::text)? })
    }

    pub fn is_same(&self, other: &Self) -> bool {
        let (ours, theirs) = (&self.reference, &other.reference);
        let both = |a: &Option<Text>, b: &Option<Text>| a.as_deref().zip(b.as_deref()).map(|(a, b)| a == b);
        both(&ours.bundle, &theirs.bundle).or_else(|| both(&ours.path, &theirs.path)).unwrap_or_else(|| self.name == other.name)
    }

    pub fn covers_version(&self, other: &Self) -> bool {
        self.reference.by_path && self.reference.is_pattern && self.reference.path.is_some() && self.reference.path == other.pattern
    }

    pub fn has_same_developer(&self, other: &Self) -> bool {
        self.reference.team.is_some() && self.reference.team == other.reference.team
    }

    pub fn holds_on_as(&self, other: &Self) -> bool {
        self.reference.by_path == other.reference.by_path && (self.reference.pin.is_none() || self.reference.pin == other.reference.pin)
    }

    pub fn is_signed_by(&self, team: &[u8]) -> bool {
        !self.reference.by_path && self.reference.team.as_deref() == Some(team)
    }

    pub fn has_other_bundle(&self, other: &Self) -> bool {
        self.reference.bundle.as_deref().zip(other.reference.bundle.as_deref()).is_some_and(|(a, b)| a != b)
    }

    pub fn unpinned_path(&self) -> Option<&[u8]> {
        if self.reference.by_path && self.reference.pin.is_none() { self.reference.path.as_deref() } else { None }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Helpers {
    SameDeveloper,
    AnyProgram,
}
