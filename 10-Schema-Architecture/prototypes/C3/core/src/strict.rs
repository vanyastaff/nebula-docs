//! JSON as the server reads it. A key that stands twice is refused: two readers would see two values.
use crate::{Finding, esc};
use serde::de::{DeserializeSeed, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value, json};
use std::cell::RefCell;
use std::fmt;

struct Seed<'a> {
    path: String,
    twice: &'a RefCell<Vec<String>>,
}
pub fn read_json(text: &str) -> Result<Value, Vec<Finding>> {
    let twice = RefCell::new(vec![]);
    let mut d = serde_json::Deserializer::from_str(text);
    let finding = |path: String, code: &str, params| Finding {
        path,
        code: code.into(),
        params,
        only_if: None,
    };
    let read = Seed {
        path: String::new(),
        twice: &twice,
    }
    .deserialize(&mut d)
    .and_then(|v| d.end().map(|()| v));
    let v = read.map_err(|e| {
        vec![finding(
            String::new(),
            "not_json",
            json!({"line": e.line(), "column": e.column()}),
        )]
    })?;
    match twice.into_inner() {
        t if t.is_empty() => Ok(v),
        t => Err(t
            .into_iter()
            .map(|p| finding(p, "key_twice", json!(null)))
            .collect()),
    }
}
impl<'de> DeserializeSeed<'de> for Seed<'_> {
    type Value = Value;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        d.deserialize_any(self)
    }
}
impl<'de> Visitor<'de> for Seed<'_> {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON")
    }
    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(json!(v))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(json!(v))
    }
    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(json!(v))
    }
    fn visit_f64<E: Error>(self, v: f64) -> Result<Value, E> {
        Ok(json!(v))
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(json!(v))
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        let mut out = vec![];
        while let Some(v) = a.next_element_seed(Seed {
            path: format!("{}/{}", self.path, out.len()),
            twice: self.twice,
        })? {
            out.push(v)
        }
        Ok(Value::Array(out))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        let mut out = Map::new();
        while let Some(k) = a.next_key::<String>()? {
            let path = format!("{}/{}", self.path, esc(&k));
            if out.contains_key(&k) {
                self.twice.borrow_mut().push(path.clone())
            }
            out.insert(
                k,
                a.next_value_seed(Seed {
                    path,
                    twice: self.twice,
                })?,
            );
        }
        Ok(Value::Object(out))
    }
}
