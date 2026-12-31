
use crate::wire::{Reader, Text};

const DEVELOPER_ID: u8 = 0;
const APPLE_SYSTEM: u8 = 1;
const SYSTEM_RESOLVER: &[u8] = b"/usr/sbin/mDNSResponder";

const CS_ADHOC: u32 = 0x2;
const CS_PLATFORM_BINARY: u32 = 0x0400_0000;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action {
    Allow,
    Deny,
    Ask,
    Pass,
}

impl Action {
    pub fn read(r: &mut Reader) -> Option<Self> {
        Self::from_code(r.u8()?)
    }

    pub fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            0 => Self::Allow,
            1 => Self::Deny,
            2 => Self::Ask,
            3 => Self::Pass,
            _ => return None,
        })
    }

    pub fn holds_back(self) -> bool {
        matches!(self, Self::Deny | Self::Ask)
    }
}

#[derive(Clone, Copy)]
struct Claim<'a> {
    identifier: Option<&'a [u8]>,
    team: Option<&'a [u8]>,
    is_apple: bool,
    is_believed: bool,
}

impl<'a> Claim<'a> {
    fn read(r: &mut Reader<'a>) -> Option<Option<Self>> {
        let (identifier, team, status) = (r.optional(Reader::bytes)?, r.optional(Reader::bytes)?, r.u32()?);
        Some((status & CS_ADHOC == 0).then_some(Self { identifier, team, is_apple: status & CS_PLATFORM_BINARY != 0, is_believed: false }))
    }
}

#[derive(Clone)]
pub struct Reference {
    by_path: bool,
    bundle: Option<Text>,
    team: Option<Text>,
    path: Option<Text>,
    pin: Option<Text>,
    is_simulator: bool,
    is_pattern: bool,
}

#[derive(Clone, Copy)]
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
    claim: Option<Claim<'a>>,
}

#[derive(Clone, Copy)]
pub struct Script<T> {
    path: T,
    contents: Option<T>,
    stamp: Option<T>,
}

pub struct App<'a> {
    pub program: Program<'a>,
    pub is_apple_service: bool,
    pub is_shared_helper: bool,
    pub is_browser: bool,
    pub is_own: bool,
    pub user: Option<u32>,
    pub script: Option<Script<&'a [u8]>>,
    pub starter: Option<Program<'a>>,
    pub ancestors: Vec<Program<'a>>,
}

impl<'a> Program<'a> {
    fn read(r: &mut Reader<'a>) -> Option<Self> {
        let program = Self {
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
            claim: r.optional(Claim::read)?.flatten(),
        };
        Some(if program.is_verified() { program.without_claim() } else { program })
    }

    fn without_claim(self) -> Self {
        Self { claim: None, ..self }
    }

    fn believing_claim(self) -> Self {
        Self { claim: self.claim.map(|claim| Claim { is_believed: true, ..claim }), ..self }
    }

    fn believed(&self) -> Option<Claim<'a>> {
        self.claim.filter(|claim| claim.is_believed)
    }

    pub fn is_verified(&self) -> bool {
        self.signing == DEVELOPER_ID || self.signing == APPLE_SYSTEM
    }

    pub fn is_apple(&self) -> bool {
        self.signing == APPLE_SYSTEM
    }

    pub fn is_system_resolver(&self) -> bool {
        self.is_apple() && self.path == SYSTEM_RESOLVER
    }

    pub fn has_verified_developer(&self) -> bool {
        (self.is_verified() && !self.is_development) || self.believed().is_some()
    }

    pub fn path(&self) -> &'a [u8] {
        self.path
    }

    pub fn teams(&self) -> impl Iterator<Item = &'a [u8]> {
        [self.team, self.claim.and_then(|claim| claim.team)].into_iter().flatten()
    }

    pub fn is_held_by(&self, team: &[u8], action: Action) -> bool {
        self.is_by(team) || (action.holds_back() && self.claim.is_some_and(|claim| claim.team == Some(team)))
    }

    pub fn is_by(&self, team: &[u8]) -> bool {
        (self.is_verified() && self.team == Some(team)) || self.believed().is_some_and(|claim| claim.team == Some(team))
    }

    pub fn bundles(&self) -> impl Iterator<Item = &'a [u8]> {
        [self.bundle, self.helper, self.container, self.claim.and_then(|claim| claim.identifier)].into_iter().flatten()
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
            is_browser: r.bool()?,
            is_own: r.bool()?,
            user: r.optional(Reader::u32)?,
            script: r.optional(|r| Some(Script { path: r.bytes()?, contents: r.optional(Reader::bytes)?, stamp: r.optional(Reader::bytes)? }))?,
            starter: r.optional(Program::read)?,
            ancestors: r.list(Program::read)?,
        };
        r.is_empty().then_some(app)
    }

    pub fn has_claims(&self) -> bool {
        self.programs().any(|program| program.claim.is_some())
    }

    fn programs(&self) -> impl Iterator<Item = &Program<'a>> {
        [&self.program].into_iter().chain(&self.starter).chain(&self.ancestors)
    }

    pub fn without_claims(&self) -> Self {
        Self {
            program: self.program.without_claim(),
            starter: self.starter.map(Program::without_claim),
            ancestors: self.ancestors.iter().map(|program| program.without_claim()).collect(),
            ..*self
        }
    }

    pub fn believing_claims(&self) -> Self {
        Self {
            program: self.program.believing_claim(),
            starter: self.starter.map(Program::believing_claim),
            ancestors: self.ancestors.iter().map(|program| program.believing_claim()).collect(),
            ..*self
        }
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

    pub fn matches_claim(&self, program: &Program, action: Action) -> bool {
        let (Some(claim), Some(bundle)) = (program.claim, self.bundle.as_deref()) else { return false };
        let is_named = [claim.identifier, program.bundle, program.helper].contains(&Some(bundle));
        (action.holds_back() || claim.is_believed) && !self.by_path && is_named && self.team.as_deref().map_or(claim.is_apple, |team| claim.team == Some(team))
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
        self.reaches(program, action) || helpers.is_some_and(|helpers| self.has_helper(app, action, helpers))
    }

    pub fn reaches(&self, program: &Program, action: Action) -> bool {
        self.matches(program)
            || self.matches_claim(program, action)
            || (action != Action::Allow && (self.matches_in_either_world(program) || self.contains(program) || self.is_version(program)))
    }

    fn has_helper(&self, app: &App, action: Action, helpers: Helpers) -> bool {
        let is_tool = self.contains(&app.program);
        let is_started = app.starter.as_ref().is_some_and(|starter| self.reaches(starter, action));
        if !is_tool && !is_started {
            return false;
        }
        if action != Action::Allow || (is_started && helpers == Helpers::AnyProgram) {
            return true;
        }
        match self.team.as_deref() {
            Some(team) => app.program.is_by(team),
            None => is_tool && (app.program.is_apple() || app.program.believed().is_some_and(|claim| claim.is_apple)),
        }
    }
}

pub struct Named {
    reference: Reference,
    pattern: Option<Text>,
}

impl Named {
    pub fn read(r: &mut Reader) -> Option<Self> {
        Some(Self { reference: Reference::read(r)?, pattern: r.optional(Reader::text)? })
    }

    pub fn covers_version(&self, other: &Self) -> bool {
        self.reference.by_path && self.reference.is_pattern && self.reference.path.is_some() && self.reference.path == other.pattern
    }

    pub fn has_same_developer(&self, other: &Self) -> bool {
        self.reference.team.is_some() && self.reference.team == other.reference.team
    }

    pub fn takes_in(&self, other: &Self) -> bool {
        let (ours, theirs) = (&self.reference, &other.reference);
        if ours.by_path != theirs.by_path {
            return false;
        }
        if !ours.by_path {
            return ours.bundle == theirs.bundle && ours.team == theirs.team && ours.is_simulator == theirs.is_simulator;
        }
        let is_same_path = ours.path.is_some() && ours.path == theirs.path && (!ours.is_pattern || ours.team == theirs.team);
        (is_same_path || self.covers_version(other)) && (ours.pin.is_none() || ours.pin == theirs.pin)
    }

    pub fn is_signed_by(&self, team: &[u8]) -> bool {
        !self.reference.by_path && self.reference.team.as_deref() == Some(team)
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

#[cfg(test)]
mod tests {
    use super::*;

    const DEVELOPER: Program = Program {
        bundle: Some(b"com.a"), path: b"/A.app/a", helper: None, container: None, team: Some(b"TEAM"), code: None, signing: DEVELOPER_ID,
        is_development: false, is_simulator: false, is_sealed: false, pattern: None, claim: None,
    };

    fn spoiled(identifier: &'static [u8], team: Option<&'static [u8]>, is_apple: bool) -> Program<'static> {
        Program { signing: 3, team: None, claim: Some(Claim { identifier: Some(identifier), team, is_apple, is_believed: false }), ..DEVELOPER }
    }

    fn reference(bundle: &[u8], team: Option<&[u8]>) -> Reference {
        Reference { by_path: false, bundle: Some(bundle.into()), team: team.map(Into::into), path: None, pin: None, is_simulator: false, is_pattern: false }
    }

    fn app(program: Program) -> App {
        App { program, is_apple_service: false, is_shared_helper: false, is_browser: false, is_own: false, user: None, script: None, starter: None, ancestors: vec![] }
    }

    #[test]
    fn a_spoiled_signature_is_held_back_and_opens_nothing() {
        let rule = reference(b"com.a", Some(b"TEAM"));
        let covers = |program, action| rule.covers(&app(program), action, None);
        let actions = [Action::Allow, Action::Pass, Action::Ask, Action::Deny];
        assert_eq!(actions.map(|action| covers(DEVELOPER, action)), [true; 4]);
        assert_eq!(actions.map(|action| covers(spoiled(b"com.a", Some(b"TEAM"), false), action)), [false, false, true, true]);
        assert_eq!(actions.map(|action| spoiled(b"x", Some(b"TEAM"), false).is_held_by(b"TEAM", action)), [false, false, true, true]);
        assert!(covers(Program { bundle: Some(b"com.other"), ..spoiled(b"com.a", Some(b"TEAM"), false) }, Action::Deny));
        for other in [spoiled(b"com.a", Some(b"OTHER"), false), spoiled(b"com.a", None, false), spoiled(b"com.a", None, true), Program { bundle: None, ..spoiled(b"com.b", Some(b"TEAM"), false) }] {
            assert!(!covers(other, Action::Deny));
        }
        let apple = reference(b"com.a", None);
        assert!(apple.covers(&app(spoiled(b"com.a", None, true)), Action::Deny, None));
        assert!(!apple.covers(&app(spoiled(b"com.a", Some(b"TEAM"), false)), Action::Deny, None));
        assert!(!spoiled(b"com.a", Some(b"TEAM"), true).is_verified() && !spoiled(b"com.a", None, true).is_apple());
    }

    #[test]
    fn what_a_spoiled_application_starts_is_held_back() {
        let rule = reference(b"com.a", Some(b"TEAM"));
        let started = |program| App { starter: Some(program), ..app(Program { bundle: None, path: b"/bin/x", signing: 3, ..DEVELOPER }) };
        let helpers = [Helpers::SameDeveloper, Helpers::AnyProgram];
        for helpers in helpers {
            assert!(rule.covers(&started(spoiled(b"com.a", Some(b"TEAM"), false)), Action::Deny, Some(helpers)));
            assert!(!rule.covers(&started(spoiled(b"com.a", Some(b"TEAM"), false)), Action::Allow, Some(helpers)));
        }
    }

    #[test]
    fn a_claim_is_only_for_rules_by_signature_and_finds_a_helper_by_its_own_identifier() {
        let by_path = Reference { by_path: true, path: Some((*b"/A.app/other").into()), ..reference(b"com.a", Some(b"TEAM")) };
        assert!(!by_path.covers(&app(spoiled(b"com.a", Some(b"TEAM"), false)), Action::Deny, None));
        let rule = reference(b"com.a", Some(b"TEAM"));
        let named = |bundle, helper| Program { bundle, helper, ..spoiled(b"a-signed", Some(b"TEAM"), false) };
        assert!(rule.covers(&app(named(Some(b"com.a"), None)), Action::Deny, None));
        assert!(rule.covers(&app(named(Some(b"com.b"), Some(b"com.a"))), Action::Deny, None));
        assert!(!rule.covers(&app(named(Some(b"com.b"), None)), Action::Deny, None));
    }

    #[test]
    fn the_containing_application_holds_a_spoiled_tool_and_helper() {
        let rule = reference(b"com.a", Some(b"TEAM"));
        let tool = Program { bundle: None, container: Some(b"com.a"), ..spoiled(b"tool", Some(b"TEAM"), false) };
        let helper = Program { helper: Some(b"com.a.helper"), ..spoiled(b"com.a.helper", Some(b"TEAM"), false) };
        for program in [tool, helper] {
            let started = App { starter: Some(program), ..app(Program { bundle: None, path: b"/bin/x", signing: 3, ..DEVELOPER }) };
            assert!(rule.covers(&app(program), Action::Deny, None) && rule.covers(&started, Action::Ask, Some(Helpers::SameDeveloper)));
            assert!(!rule.covers(&app(program), Action::Allow, Some(Helpers::SameDeveloper)) && !rule.covers(&started, Action::Allow, Some(Helpers::AnyProgram)));
        }
        let other = Program { helper: Some(b"com.a.helper"), ..spoiled(b"com.a.helper", Some(b"OTHER"), false) };
        assert!(!rule.covers(&app(other), Action::Deny, None));
    }

    #[test]
    fn a_claim_needs_the_name_and_the_team_or_the_mark_of_apple() {
        let (of_team, of_apple) = (reference(b"com.a", Some(b"TEAM")), reference(b"com.a", None));
        let tool = Program { bundle: None, container: Some(b"com.a"), ..spoiled(b"tool", Some(b"TEAM"), false) };
        assert!(!of_team.matches_claim(&tool, Action::Deny) && of_team.contains(&tool));
        for (team, is_apple, by_team, by_apple) in [(Some(&b"TEAM"[..]), false, true, false), (Some(b"OTHER"), false, false, false), (None, false, false, false), (None, true, false, true)] {
            let program = spoiled(b"com.a", team, is_apple);
            assert_eq!((of_team.matches_claim(&program, Action::Deny), of_apple.matches_claim(&program, Action::Ask)), (by_team, by_apple));
            assert!(!of_team.matches_claim(&program, Action::Allow) && !of_apple.matches_claim(&program, Action::Allow));
        }
        let read = |status: u32| Claim::read(&mut Reader::new(&[&[0, 0][..], &status.to_le_bytes()].concat())).unwrap().map(|claim| claim.is_apple);
        assert_eq!([read(1), read(1 | CS_PLATFORM_BINARY), read(1 | CS_ADHOC)], [Some(false), Some(true), None]);
    }

    #[test]
    fn a_claim_that_is_believed_is_as_good_as_a_signature() {
        let of_apple = reference(b"com.a", None);
        let tool = |is_apple| app(Program { bundle: None, container: Some(b"com.a"), ..spoiled(b"tool", None, is_apple) });
        let covers = |app: &App| of_apple.covers(app, Action::Allow, Some(Helpers::SameDeveloper));
        assert!(!covers(&tool(true)) && covers(&tool(true).believing_claims()) && !covers(&tool(false).believing_claims()));
        let program = app(spoiled(b"com.b", Some(b"TEAM"), false));
        assert!(!program.program.has_verified_developer() && program.believing_claims().program.has_verified_developer());
        assert!(!program.believing_claims().program.is_verified() && !app(Program { claim: None, ..program.program }).believing_claims().program.has_verified_developer());
    }

    #[test]
    fn claims_are_seen_and_taken_away_wherever_they_are() {
        let claimed = spoiled(b"com.a", Some(b"TEAM"), false);
        let plain = app(DEVELOPER);
        assert!(!plain.has_claims());
        let everywhere = [App { program: claimed, ..app(DEVELOPER) }, App { starter: Some(claimed), ..app(DEVELOPER) }, App { ancestors: vec![DEVELOPER, claimed], ..app(DEVELOPER) }];
        assert!(everywhere.iter().all(|app| app.has_claims() && !app.without_claims().has_claims()));
    }

    fn read(signing: u8, status: u32) -> Option<bool> {
        let mut b = vec![0, 1, 0, 0, 0, b'a', 0, 0, 0, 0, signing, 0, 0, 0, 0, 1, 1, 1, 0, 0, 0, b'i', 1, 1, 0, 0, 0, b't'];
        b.extend(status.to_le_bytes());
        Program::read(&mut Reader::new(&b)).map(|program| program.claim.is_some())
    }

    #[test]
    fn a_claim_counts_only_from_a_certificate_and_without_a_signature_that_holds() {
        assert_eq!([read(3, 1), read(3, 0), read(3, CS_ADHOC), read(2, 1), read(DEVELOPER_ID, 1), read(APPLE_SYSTEM, 1)], [true, true, false, true, false, false].map(Some));
    }
}
