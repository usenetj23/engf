
use super::number::exact;
use super::{Case, Field, Members, Model, Shape};
use crate::json::Value;

pub fn ordered(model: Model, saved: &Value) -> Value {
    model.shape().ordered(saved)
}

impl Shape {
    fn ordered(&self, saved: &Value) -> Value {
        match (self, saved) {
            (Shape::Then(shape, _), _) => shape.ordered(saved),
            (Shape::List(item) | Shape::Items(item) | Shape::Readable(item), Value::List(items)) => Value::List(items.iter().map(|value| item.ordered(value)).collect()),
            (Shape::Set(item), Value::List(items)) => {
                let mut items: Vec<Value> = items.iter().map(|value| item.ordered(value)).collect();
                items.sort_by_cached_key(|item| (exact(item), item.write()));
                Value::List(items)
            }
            (Shape::Pairs(key, item), Value::List(items)) => {
                let mut pairs: Vec<Vec<Value>> = items.chunks(2).map(|pair| pair.iter().zip([key, item]).map(|(value, shape)| shape.ordered(value)).collect()).collect();
                pairs.sort_by_cached_key(|pair| pair.first().map(Value::write));
                Value::List(pairs.into_iter().flatten().collect())
            }
            (Shape::Named(item), Value::Object(members)) => Value::Object(members.iter().map(|(name, value)| (name.clone(), item.ordered(value))).collect()),
            (Shape::Object(fields) | Shape::One(fields), Value::Object(members)) => in_fields(fields, members),
            (Shape::Case(cases) | Shape::FirstCase(cases), Value::Object(members)) => {
                let inside = |(name, value): &(String, Value)| match (cases.iter().find(|case| case.name == name), value) {
                    (Some(case), Value::Object(members)) => (name.clone(), in_fields(case.fields, members)),
                    _ => (name.clone(), value.clone()),
                };
                Value::Object(members.iter().map(inside).collect())
            }
            (Shape::Kind(cases, _), Value::Object(members)) => {
                let case: Option<&Case> = saved.text_at("kind").and_then(|kind| cases.iter().find(|case| case.name == kind));
                in_fields(case.map_or(&[], |case| case.fields), members)
            }
            _ => saved.clone(),
        }
    }
}

fn in_fields(fields: &[Field], members: &Members) -> Value {
    let inside = |(name, value): &(String, Value)| {
        let field = fields.iter().find(|field| field.name == name);
        (name.clone(), field.map_or_else(|| value.clone(), |field| field.shape.ordered(value)))
    };
    Value::Object(members.iter().map(inside).collect())
}
