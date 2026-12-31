
pub mod settings;
#[cfg(test)]
mod tests;

use super::before::note_written;
use crate::ffi::sqlite::keeper::{Keeper, Trouble};
use crate::ffi::sqlite::statements::*;
use crate::ffi::sqlite::{Bound, Failure, Sql};
use crate::json::Value;
use crate::saved::text::id;
use crate::names::Names;
use crate::saved::{early_feed_key, keep, read, Form, Model};
use std::collections::HashMap;

pub(super) const MISMATCH: i32 = 20;

#[derive(Clone, Copy, PartialEq)]
pub enum Table {
    RuleGroups,
    Rules,
    AppGroups,
    Profiles,
}

impl Table {
    pub fn numbered(number: u8) -> Option<Table> {
        [Table::RuleGroups, Table::Rules, Table::AppGroups, Table::Profiles].get(usize::from(number)).copied()
    }

    fn model(self) -> Model {
        match self {
            Table::RuleGroups => Model::RuleGroup,
            Table::Rules => Model::Rule,
            Table::AppGroups => Model::AppGroup,
            Table::Profiles => Model::Profile,
        }
    }

    fn row(self) -> Sql {
        match self {
            Table::RuleGroups => RULE_GROUP,
            Table::Rules => RULE,
            Table::AppGroups => APP_GROUP,
            Table::Profiles => PROFILE,
        }
    }

    fn put(self, keeper: &Keeper, id: &str, item: &Value) -> Result<(), Trouble> {
        let json = item.write_with_slashes();
        let json = Bound::Blob(json.as_bytes());
        let order = || item.get("sortOrder").and_then(Value::whole).map(Bound::Whole).ok_or_else(refused);
        match self {
            Table::AppGroups => keeper.with(SAVE_APP_GROUP, &[Bound::Text(id), json], |_| ()),
            Table::RuleGroups => keeper.with(SAVE_RULE_GROUP, &[Bound::Text(id), order()?, json], |_| ()),
            Table::Profiles => keeper.with(SAVE_PROFILE, &[Bound::Text(id), order()?, json], |_| ()),
            Table::Rules => {
                let group = item.text_at("groupID").ok_or_else(refused)?;
                keeper.with(SAVE_RULE, &[Bound::Text(id), Bound::Text(group), order()?, Bound::Whole(i64::from(is_enabled(item))), json], |_| ())
            }
        }
    }
}

fn is_enabled(item: &Value) -> bool {
    matches!(item.get("isEnabled"), Some(Value::Bool(true)))
}

pub fn save(keeper: &mut Keeper, table: Table, list: &[u8], now: f64) -> Result<(), Trouble> {
    let form = Form { since_1970: true, now };
    let items = items(table.model(), list, form)?;
    writing(keeper, |keeper| {
        items.iter().try_for_each(|(id, item)| table.put(keeper, id, &kept(table.model(), saved(keeper, table.row(), id)?.as_ref(), item, form)))
    })
}

pub fn delete(keeper: &mut Keeper, table: Table, ids: &[u8]) -> Result<(), Trouble> {
    let ids = Value::read_saved(ids).ok_or_else(refused)?;
    let ids = ids.items().ok_or_else(refused)?.iter().map(|value| value.text().and_then(id).ok_or_else(refused)).collect::<Result<Vec<_>, _>>()?;
    let statements: &[Sql] = match table {
        Table::RuleGroups => &[DELETE_RULES_OF_GROUP, DELETE_RULE_GROUP],
        Table::Rules => &[DELETE_RULE],
        Table::AppGroups => &[DELETE_APP_GROUP],
        Table::Profiles => &[DELETE_PROFILE],
    };
    writing(keeper, |keeper| statements.iter().try_for_each(|sql| keeper.repeat(*sql, ids.iter().map(|id| [Bound::Text(id)]))))
}

pub fn replace_rules(keeper: &mut Keeper, groups: &[u8], rules: &[u8], now: f64) -> Result<(), Trouble> {
    let form = Form { since_1970: true, now };
    let sets = [(Table::RuleGroups, RULE_GROUP_ROWS, DELETE_RULE_GROUP, groups), (Table::Rules, RULE_ROWS, DELETE_RULE, rules)];
    let sets = sets.into_iter().map(|(table, rows, sql, list)| Ok((table, rows, sql, items(table.model(), list, form)?))).collect::<Result<Vec<_>, Trouble>>()?;
    writing(keeper, |keeper| {
        sets.iter().try_for_each(|(table, rows, sql, items)| {
            let mut before = HashMap::new();
            keeper.with(*rows, &[], |row| {
                let saved = row.bytes(1).and_then(Value::read_saved).filter(|saved| read(table.model(), saved, form).is_some());
                before.extend(row.text(0).zip(saved));
            })?;
            keeper.repeat(*sql, before.keys().map(|id| [Bound::Text(id)]))?;
            items.iter().try_for_each(|(id, item)| table.put(keeper, id, &kept(table.model(), before.get(id), item, form)))
        })
    })
}

pub fn delete_all(keeper: &mut Keeper) -> Result<(), Trouble> {
    let all = [DELETE_RULES, DELETE_RULE_GROUPS, DELETE_APP_GROUPS, DELETE_PROFILES, DELETE_ALL_ENTRIES, DELETE_BLOCKLISTS];
    writing(keeper, |keeper| all.into_iter().try_for_each(|sql| keeper.with(sql, &[], |_| ())))
}

pub fn save_blocklist(keeper: &mut Keeper, list: &[u8], entries: Option<&Names>, drops_key: bool, now: f64) -> Result<(), Trouble> {
    let form = Form { since_1970: true, now };
    let (id, item) = item(Model::Blocklist, &Value::read_saved(list).ok_or_else(refused)?, form).ok_or_else(refused)?;
    let (order, is_enabled) = (item.get("sortOrder").and_then(Value::whole).ok_or_else(refused)?, is_enabled(&item));
    writing(keeper, |keeper| {
        let before = saved(keeper, BLOCKLIST, &id)?;
        let mut item = kept(Model::Blocklist, before.as_ref(), &item, form);
        if let Some(key) = before.as_ref().and_then(early_feed_key).filter(|_| !drops_key) {
            item = with_early_key(item, key);
        }
        let json = item.write_with_slashes();
        keeper.with(SAVE_BLOCKLIST, &[Bound::Text(&id), Bound::Whole(order), Bound::Whole(i64::from(is_enabled)), Bound::Blob(json.as_bytes())], |_| ())?;
        let Some(entries) = entries else { return Ok(()) };
        keeper.with(DELETE_ENTRIES, &[Bound::Text(&id)], |_| ())?;
        let texts = (0..entries.len()).filter_map(|index| std::str::from_utf8(entries.get(index)?.0).ok());
        keeper.repeat(SAVE_ENTRY, texts.map(|text| [Bound::Text(&id), Bound::Text(text)]))
    })
}

pub fn delete_blocklist(keeper: &mut Keeper, list: &str) -> Result<(), Trouble> {
    let id = id(list).ok_or_else(refused)?;
    writing(keeper, |keeper| keeper.with(DELETE_BLOCKLIST, &[Bound::Text(&id)], |_| ()))
}

fn writing(keeper: &mut Keeper, body: impl FnOnce(&Keeper) -> Result<(), Trouble>) -> Result<(), Trouble> {
    keeper.whole(|keeper| note_written(keeper).and_then(|()| body(keeper)))
}

fn kept(model: Model, before: Option<&Value>, item: &Value, form: Form) -> Value {
    before.map_or_else(|| item.clone(), |before| keep(model, before, item.clone(), form))
}

fn with_early_key(list: Value, key: &str) -> Value {
    let Value::Object(mut members) = list else { return list };
    if let Some((_, Value::Object(auth))) = members.iter_mut().find(|(name, _)| name == "feedAuth") {
        auth.push(("apiKey".to_owned(), key.into()));
    }
    Value::Object(members)
}

fn items(model: Model, list: &[u8], form: Form) -> Result<Vec<(String, Value)>, Trouble> {
    let list = Value::read_saved(list).ok_or_else(refused)?;
    list.items().ok_or_else(refused)?.iter().map(|value| item(model, value, form).ok_or_else(refused)).collect()
}

fn item(model: Model, value: &Value, form: Form) -> Option<(String, Value)> {
    let item = read(model, value, form)?;
    Some((item.text_at("id")?.to_owned(), item))
}

fn saved(keeper: &Keeper, sql: Sql, id: &str) -> Result<Option<Value>, Trouble> {
    let mut found = None;
    keeper.with(sql, &[Bound::Text(id)], |row| found = row.bytes(0).and_then(Value::read_saved))?;
    Ok(found)
}

pub(super) fn refused() -> Trouble {
    Trouble { failure: Failure(MISMATCH), message: "an item is not in the form that is saved".to_owned() }
}
