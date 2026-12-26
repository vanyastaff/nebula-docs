//! JSON Schema 2020-12, for a language model or a stranger. It says what it could not say.
use crate::{node::Node, table::*, walk::{lit_json, possible, project, stored_lit}};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

struct Out<'a> { pins: &'a BTreeMap<String, Value>, lost: Vec<(String, String)>, defs: Map<String, Value>, on: Vec<(usize, String)> }
/// `pins`: answers that are given already. A pinned place is not asked, and a pinned place that decides removes the other arms.
pub fn json_schema(s: &Shape, pins: &BTreeMap<String, Value>) -> (Value, Vec<(String, String)>) {
    let mut o = Out { pins, lost: vec![], defs: Map::new(), on: vec![] };
    let mut v = o.shape(s, "", &[]);
    v["$schema"] = json!("https://json-schema.org/draft/2020-12/schema");
    if !o.defs.is_empty() { v["$defs"] = o.defs.into() }
    (v, o.lost)
}
impl Out<'_> {
    fn lose(&mut self, at: &str, what: impl Into<String>) { self.lost.push((at.into(), what.into())) }
    fn shape(&mut self, s: &Shape, at: &str, scope: &[(Str, Node)]) -> Value {
        match s {
            Shape::Text => json!({"type": "string"}), Shape::Bool => json!({"type": "boolean"}), Shape::Json => json!({}), Shape::Float => json!({"type": "number"}),
            Shape::Int { lo, hi } => { let mut o = json!({"type": "integer"}); if *lo > i128::from(i64::MIN) { o["minimum"] = json!(*lo as i64) } if *hi < i128::from(i64::MAX) { o["maximum"] = json!(*hi as i64) } o }
            Shape::Secret => { self.lose(at, "a secret is never asked here"); json!(false) }
            Shape::Use(of) => { self.lose(at, format!("a saved `{of}` is chosen by a person")); json!(false) }
            Shape::List { of, .. } => json!({"type": "array", "items": self.shape(of, &format!("{at}/*"), &[])}),
            Shape::Map { of, .. } => json!({"type": "object", "additionalProperties": self.shape(of, &format!("{at}/*"), &[])}),
            Shape::File => { self.lose(at, "a file inside the document is chosen by a person"); json!({"type": "string", "format": "uri"}) }
            Shape::Loaded => { self.lose(at, "its fields are known only when they are loaded; put them in as a form of their own"); json!({"type": "object"}) }
            Shape::Record(r) => self.named(s, at, |o| {
                let mut v = o.items(&r.items, at, scope);
                for f in r.facts.iter() { o.fact(f, Kind::Record, at, &mut v) }
                if !r.open { v["unevaluatedProperties"] = json!(false) }
                v }),
            Shape::Choice { wire: Wire::Name, arms, .. } => json!({"enum": arms.iter().map(|a| &*a.key).collect::<Vec<_>>()}),
            Shape::Choice { wire, arms, .. } => self.named(s, at, |o| json!({"oneOf": arms.iter().map(|a| {
                let mut body = o.items(&a.items, &format!("{at}/{}", a.key), &[]); for f in a.facts.iter() { o.fact(f, Kind::Record, at, &mut body) } body["unevaluatedProperties"] = json!(false);
                match (wire, a.items.is_empty()) { (Wire::Beside, _) => { body["properties"]["mode"] = json!({"const": &*a.key}); let mut need = body["required"].as_array().cloned().unwrap_or_default(); need.push(json!("mode")); body["required"] = need.into(); body } (Wire::Outer, _) => json!({"type": "object", "properties": {&*a.key: body}, "required": [&*a.key], "additionalProperties": false}), (_, true) => json!({"type": "object", "properties": {"mode": {"const": &*a.key}}, "required": ["mode"], "additionalProperties": false}),
                    _ => json!({"type": "object", "properties": {"mode": {"const": &*a.key}, "value": body}, "required": ["mode", "value"], "additionalProperties": false}) }
            }).collect::<Vec<_>>()})),
            Shape::Cases { .. } => json!({}),
            Shape::Named { id, over, .. } => { self.lose(at, format!("the check of `{id}`")); let mut v = self.shape(over, at, scope); v["x-nebula-kind"] = json!(&**id); v }
            Shape::Unknown { kind, .. } => { self.lose(at, format!("the kind `{kind}`")); json!({}) }
        }
    }
    fn named(&mut self, s: &Shape, _at: &str, f: impl FnOnce(&mut Self) -> Value) -> Value {
        let name = &*match self.on.iter().find(|n| n.0 == ptr(s)) { Some(n) => n.1.clone(), None => { let t = s.title(); let n = self.on.iter().filter(|n| n.1.split('-').next() == Some(t)).count(); if n == 0 { t.to_owned() } else { format!("{t}-{}", n + 1) } } };
        if self.on.iter().any(|n| n.0 == ptr(s)) { self.defs.entry(name).or_insert(Value::Null); return json!({"$ref": format!("#/$defs/{name}")}) }
        self.on.push((ptr(s), name.into())); let v = f(self); self.on.pop();
        if self.defs.get(name).is_some_and(Value::is_null) { self.defs.insert(name.into(), v); return json!({"$ref": format!("#/$defs/{name}")}) }
        v
    }
    fn fact(&mut self, f: &Fact, k: Kind, at: &str, v: &mut Value) {
        let said = match &f.word { Heard::Known(Word { class: Class::Limit(l), .. }) => (l.schema)(&f.arg, k), Heard::Known(w) if w.id == "help" => Some(json!({"description": lit_json(&f.arg)})), Heard::Known(w) if w.id == "example" => Some(json!({"examples": [lit_json(&f.arg)]})), Heard::Known(_) => return, Heard::Unknown { limit: false, .. } => return, _ => None };
        match said { Some(Value::Object(m)) => for (key, x) in m { v[&key] = x }, _ => self.lose(at, format!("the limit `{}`", f.id())) }
    }
    fn items(&mut self, items: &[Item], at: &str, scope: &[(Str, Node)]) -> Value {
        let (mut props, mut need, mut rules, mut scope) = (Map::new(), vec![], vec![], scope.to_vec());
        for i in items { match i {
            Item::Ask(a) => {
                let here = format!("{at}/{}", a.key);
                if let Some(v) = self.pins.get(&here) { scope.push((a.rust.clone(), pinned(v, a.kind))); continue }
                scope.push((a.rust.clone(), Node::Wait));
                if matches!(&*a.shape, Shape::Secret | Shape::Use(_)) { let _ = self.shape(&a.shape, &here, &[]); continue }
                let mut v = self.shape(&a.shape, &here, &project(&a.reads, &a.by, &scope));
                let (seat, kind) = if a.absent == Absent::Keep && v["oneOf"].is_array() { ("/oneOf/1/properties/value", crate::consts::run::seat(a).kind) } else { ("", a.kind) };
                if let Some(v) = v.pointer_mut(seat) { if !a.empty && a.absent == Absent::Refused && a.kind == Kind::Text { v["minLength"] = json!(1) } for f in a.facts.iter() { let (had, now) = (v["minLength"].as_i64(), f.id() == "length"); self.fact(f, kind, &here, v); if now && had > v["minLength"].as_i64() { v["minLength"] = json!(had) } } }
                match &a.absent { Absent::Refused => need.push(a.key.to_string()), Absent::Fill(l) => v["default"] = stored_lit(l, &a.shape), _ => {} }
                props.insert(a.key.to_string(), v);
            }
            Item::Cases { rust, by, shape } => {
                let Shape::Cases { reads, arms, .. } = &**shape else { continue };
                let (can, _) = possible(arms, &project(reads, by, &scope));
                // the condition reads names of `by`; here they are fields of this object, or they are out of reach
                let near = |p: &Str| { let from = by.iter().find(|b| b.0 == *p).map_or(p, |b| &b.1); items.iter().find_map(|i| match i { Item::Ask(a) if a.rust == *from => Some(a), _ => None }) };
                let mut tail = Value::Null;
                for (n, a) in can.iter().enumerate().rev() {
                    let mut body = self.items(&a.items, at, &scope); for f in a.facts.iter() { self.fact(f, Kind::Record, at, &mut body) }
                    if n + 1 == can.len() { tail = body; continue }
                    tail = match a.when.as_ref().and_then(|c| if_(c, &near)) { Some(c) => json!({"if": c, "then": body, "else": tail}),
                        None => { self.lose(&format!("{at}/{rust}"), "which arm holds is decided outside of this object, or by a test JSON Schema has not"); json!({"anyOf": [body, tail]}) } };
                }
                if can.len() == 1 { merge(&mut props, &mut need, &mut rules, tail) } else { rules.push(tail) }
            }
        } }
        let mut v = json!({"type": "object", "properties": props});
        if !need.is_empty() { v["required"] = json!(need) }
        if !rules.is_empty() { v["allOf"] = rules.into() }
        v
    }
}
fn merge(props: &mut Map<String, Value>, need: &mut Vec<String>, rules: &mut Vec<Value>, v: Value) {
    if let Some(p) = v["properties"].as_object() { props.extend(p.clone()) }
    need.extend(v["required"].as_array().into_iter().flatten().filter_map(Value::as_str).map(Into::into));
    rules.extend(v["allOf"].as_array().into_iter().flatten().cloned());
}
fn pinned(v: &Value, k: Kind) -> Node {
    match (v, k) { (Value::String(s), Kind::Choice) => Node::Choice { arm: s.as_str().into(), fields: Default::default() }, (Value::String(s), _) => Node::Text(s.clone()), (Value::Bool(b), _) => Node::Bool(*b), (Value::Number(n), _) => n.as_i64().map_or(Node::Wait, |i| Node::Int(i.into())),
        (v, Kind::Choice) => v["mode"].as_str().map_or(Node::Wait, |s| Node::Choice { arm: s.into(), fields: Default::default() }), _ => Node::Wait }
}
fn if_<'a>(c: &Cond, near: &impl Fn(&Str) -> Option<&'a Ask>) -> Option<Value> {
    Some(match c {
        Cond::All(l) => json!({"allOf": l.iter().map(|c| if_(c, near)).collect::<Option<Vec<_>>>()?}), Cond::Any(l) => json!({"anyOf": l.iter().map(|c| if_(c, near)).collect::<Option<Vec<_>>>()?}), Cond::Not(l) => json!({"not": if_(&l[0], near)?}),
        Cond::Is(b) => json!(b), Cond::Strange(_) => return None,
        Cond::Test { read, op, arg } => {
            let a = near(read)?;
            let tagged = matches!(&*a.shape, Shape::Choice { wire: Wire::Tagged, .. });
            let one = |l: &Lit| if tagged { json!({"properties": {"mode": {"const": lit_json(l)}}, "required": ["mode"]}) } else { json!({"const": lit_json(l)}) };
            let test = match op { // no `_`: a new operator stops the build here
                Op::Eq => one(arg), Op::In => { let Lit::List(l) = arg else { return None }; json!({"anyOf": l.iter().map(one).collect::<Vec<_>>()}) } Op::Lt => json!({"exclusiveMaximum": lit_json(arg)}), Op::Le => json!({"maximum": lit_json(arg)}), Op::Gt => json!({"exclusiveMinimum": lit_json(arg)}), Op::Ge => json!({"minimum": lit_json(arg)}),
                Op::Given => json!({"not": {"type": "null"}}), Op::Matches => json!({"pattern": lit_json(arg)}), Op::Empty | Op::Contains => return None };
            // absent means the default, so the test must not demand the key when the default passes
            let by_default = match (&a.absent, op) { (Absent::Fill(d), Op::Eq) => d == arg, (Absent::Fill(d), Op::In) => matches!(arg, Lit::List(l) if l.contains(d)), (Absent::Fill(_), _) => return None, _ => false };
            if by_default { json!({"properties": {&*a.key: test}}) } else { json!({"properties": {&*a.key: test}, "required": [&*a.key]}) }
        }
    })
}
