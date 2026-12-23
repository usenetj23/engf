
use super::{Action, App, AppGroup, Applicable, Candidate, Rule, Standing, Who};
use crate::wire::Reader;

pub struct RuleList {
    app_groups: Vec<AppGroup>,
    rules: Vec<Rule>,
}

impl RuleList {
    pub fn read(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes);
        let found = Self { app_groups: r.list(AppGroup::read)?, rules: r.list(Rule::read)? };
        r.is_empty().then_some(found)
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn naming(&self, app: &[u8]) -> Option<Vec<u32>> {
        let app = App::read(app)?;
        let names = self.names(&app);
        Some((0..).zip(&self.rules).filter(|(_, rule)| names(rule)).map(|(index, _)| index).collect())
    }

    pub fn counts(&self, apps: &[u8]) -> Option<Vec<u32>> {
        let mut r = Reader::new(apps);
        let counts = r.list(|r| {
            let app = App::read(r.bytes()?)?;
            let names = self.names(&app);
            u32::try_from(self.rules.iter().filter(|rule| names(rule)).count()).ok()
        })?;
        r.is_empty().then_some(counts)
    }

    pub fn reaching(&self, app: &[u8]) -> Option<Vec<u32>> {
        let app = App::read(app)?;
        let names = self.names(&app);
        Some(self.by_strength(|rule| {
            matches!(rule.who, Who::Any) || names(rule)
                || (rule.covers_helpers && matches!(&rule.who, Who::Program(reference) if reference.contains(&app.program)))
        }))
    }

    pub fn precedence(&self) -> (Vec<u32>, usize) {
        let mut order: Vec<u32> = (0..).zip(&self.rules).filter(|(_, rule)| rule.action == Action::Pass).map(|(index, _)| index).collect();
        order.extend(self.by_strength(|_| true));
        let is_broad = |index: &u32| {
            self.rules.get(*index as usize).is_some_and(|rule| rule.action != Action::Pass && rule.standing == Standing::Ordinary && rule.server.rank == 0)
        };
        let lists = order.iter().position(is_broad).unwrap_or(order.len());
        (order, lists)
    }

    fn by_strength(&self, is_wanted: impl Fn(&Rule) -> bool) -> Vec<u32> {
        let mut found: Vec<(u32, Candidate)> = (0..).zip(&self.rules)
            .filter(|(_, rule)| rule.action != Action::Pass && is_wanted(rule))
            .map(|(index, rule)| {
                let applicable = Applicable { index, rule, action: rule.action, only_binds: false };
                (index, Candidate { rule: Some(applicable), server: rule.server, is_inherited: false, position: 0 })
            })
            .collect();
        found.sort_by(|(_, a), (_, b)| b.strength(a));
        found.into_iter().map(|(index, _)| index).collect()
    }

    fn names<'a>(&self, app: &'a App) -> impl Fn(&Rule) -> bool + 'a {
        let program = &app.program;
        let groups: Vec<bool> = self.app_groups.iter().map(|group| group.members.iter().any(|member| member.matches(program))).collect();
        move |rule| {
            let is_in = |group: &u32| groups.get(*group as usize) == Some(&true);
            match &rule.who {
                Who::Any => false,
                Who::Program(reference) => reference.matches(program),
                Who::Group(group) => is_in(group),
                Who::Tagged(groups) => groups.iter().any(is_in),
                Who::AppleServices => app.is_apple_service,
                Who::Developer(team) => program.is_by(team),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_blocks_that_are_not_whole() {
        assert!(RuleList::read(&[0; 8]).is_some_and(|list| list.is_empty() && list.precedence() == (vec![], 0)));
        assert!((0..8).all(|end| RuleList::read(&[0; 8][..end]).is_none()));
        assert!(RuleList::read(&[0; 9]).is_none());
        let list = RuleList::read(&[0; 8]).unwrap();
        assert!(list.naming(&[1]).is_none() && list.reaching(&[]).is_none());
        assert_eq!((list.counts(&[0; 4]), list.counts(&[1, 0, 0, 0]), list.counts(&[0; 5])), (Some(vec![]), None, None));
    }
}
