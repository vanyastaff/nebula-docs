//! What leaves the server: the document of the editor, JSON Schema, the edit form of a stored one.
use crate::check::Report;
use crate::form::*;
use crate::kinds::{Kinds, Say};
use crate::table::{Edition, Look};
use crate::tree::*;
use serde_json::{Map, Value, json};

/// `look` is a second document: another language or another label does not touch the form.
pub fn editor(form: &Form, look: &Look, doc: Option<&Stored>, report: Option<&Report>) -> Value {
    let mut o = json!({"form": {"id": form.id(), "lang": 1, "needs": form.needs(), "root": form.to_json()}, "look": look});
    if let Some(d) = doc {
        o["doc"] = json!({"form": d.form, "data": d.data, "sources": d.sources, "kept": d.kept});
    }
    if let Some(r) = report {
        let one = |f: &crate::Finding| json!({"path": f.path, "code": f.code, "params": f.params, "only_if": f.only_if});
        let all = |f: &[crate::Finding]| f.iter().map(one).collect::<Vec<_>>();
        o["report"] = json!({"wrong": all(&r.wrong), "maybe": all(&r.maybe), "waiting": r.waiting, "aside": r.aside});
    }
    o
}
/// What the editor writes into a new document: `start`, never a meaning.
pub fn fresh(e: &Edition) -> Stored {
    let mut t = Tree::object();
    for (at, face) in e
        .look
        .iter()
        .filter(|(at, f)| !f.start.is_null() && !at.contains('*'))
    {
        t.put(at, face.start.clone().into());
    }
    Stored {
        form: e.form.id(),
        data: t.json(),
        sources: vec![],
        kept: vec![],
    }
}

pub struct Export {
    pub schema: Value,
    /// Everything that the schema does not say, with its place.
    pub lost: Vec<(String, String)>,
}
/// For a language model (T15): `pinned` places are ours; secrets and components are never asked.
pub fn json_schema(form: &Form, look: &Look, kinds: &Kinds, pinned: &[&str]) -> Export {
    let mut x = Exporter {
        form,
        look,
        kinds,
        pinned,
        stack: vec![],
        lost: vec![],
    };
    let mut schema = x.node(0, "", "#");
    schema["$schema"] = json!("https://json-schema.org/draft/2020-12/schema");
    Export {
        schema,
        lost: x.lost,
    }
}
struct Exporter<'a> {
    form: &'a Form,
    look: &'a Look,
    kinds: &'a Kinds,
    pinned: &'a [&'a str],
    stack: Vec<(At, String)>,
    lost: Vec<(String, String)>,
}
impl Exporter<'_> {
    fn node(&mut self, at: At, path: &str, here: &str) -> Value {
        if let Some((_, to)) = self.stack.iter().find(|(n, _)| *n == at) {
            return json!({"$ref": to});
        }
        self.stack.push((at, here.into()));
        let n = self.form.node(at);
        let mut o = match &n.shape {
            Shape::Text => json!({"type": "string"}),
            Shape::Int => json!({"type": "integer"}),
            Shape::Number => json!({"type": "number"}),
            Shape::Bool => json!({"type": "boolean"}),
            Shape::Open => json!({}),
            Shape::Cells => {
                self.lost
                    .push((path.into(), "its shape comes at run time".into()));
                json!({"type": "object"})
            }
            Shape::Choice(c) => json!({"enum": c}),
            Shape::Secret | Shape::Use(_) => {
                self.lost.push((
                    path.into(),
                    format!("a {} is not asked here", plain_name(&n.shape)),
                ));
                json!(false)
            }
            Shape::List(i) => {
                json!({"type": "array", "items": self.node(*i, &format!("{path}/*"), &format!("{here}/items"))})
            }
            Shape::Map(i) => {
                let to = format!("{here}/additionalProperties");
                json!({"type": "object", "additionalProperties": self.node(*i, &format!("{path}/*"), &to)})
            }
            Shape::Record(asks) => {
                let (mut props, mut required) = (Map::new(), vec![]);
                for a in asks {
                    let p = format!("{path}/{}", a.key);
                    if self.pinned.contains(&p.as_str()) {
                        self.lost.push((p, "pinned".into()));
                        continue;
                    }
                    let blank = matches!(self.form.node(a.shape).shape, Shape::Text)
                        && !self.form.node(a.shape).empty;
                    let mut s =
                        self.node(a.shape, &p, &format!("{here}/properties/{}", esc(&a.key)));
                    if s == json!(false) {
                        continue;
                    }
                    if let Absent::Means(v) = &a.absent {
                        s["default"] = v.clone()
                    }
                    if a.absent == Absent::Must && blank && s.get("minLength").is_none() {
                        s["minLength"] = json!(1)
                    }
                    if let Absent::MustWhen(c) = &a.absent {
                        self.lost
                            .push((p.clone(), format!("owed only when {}", json!(c))))
                    }
                    if let Some(f) = self.look.get(&p) {
                        let text = [f.label.as_str(), f.help.as_str()].join(". ");
                        s["description"] = json!(text.trim_matches([' ', '.']))
                    }
                    match &a.when {
                        Some(c) => self.lost.push((p, format!("only when {}", json!(c)))),
                        None if a.absent == Absent::Must => required.push(a.key.clone()),
                        None => {}
                    }
                    props.insert(a.key.clone(), s);
                }
                json!({"type": "object", "properties": props, "required": required, "additionalProperties": n.rest})
            }
            Shape::OneOf(arms) => {
                let mut one = vec![];
                for (i, a) in arms.iter().enumerate() {
                    let mut s = json!({"type": "object", "properties": {"mode": {"const": a.tag}}, "required": ["mode"], "additionalProperties": false});
                    if let Some(of) = a.of {
                        let to = format!("{here}/oneOf/{i}/properties/value");
                        s["properties"]["value"] = self.node(of, &format!("{path}/{}", a.tag), &to);
                        s["required"] = json!(["mode", "value"])
                    }
                    one.push(s)
                }
                json!({"oneOf": one})
            }
        };
        for c in &n.checks {
            let say = self.kinds.of(c).map(|k| k.json_schema(&c.args));
            let (more, why) = match say {
                Some(Say::Exact(v)) => (v, None),
                Some(Say::Looser(v, why)) => (v, Some(why)),
                None => (json!({}), Some("this build does not know the check")),
            };
            if let (Some(o), Value::Object(more)) = (o.as_object_mut(), more) {
                o.extend(more)
            }
            if let Some(why) = why {
                self.lost
                    .push((path.into(), format!("{} {}: {why}", c.id, c.args)))
            }
        }
        self.stack.pop();
        o
    }
}

// ---------- the sealed file ----------
/// `forms/<id>.json`: every released edition, oldest first. A tool writes it at release.
pub fn sealed_file(id: &str, past: &[Edition], now: &Edition) -> Value {
    let mut all: Vec<&Edition> = past.iter().collect();
    if past.last().is_none_or(|e| e.form.id() != now.form.id()) {
        all.push(now)
    }
    let one = |e: &&Edition| json!({"id": e.form.id(), "form": e.form.to_json(), "moves": e.moves, "words": e.words});
    json!({"form": id, "editions": all.iter().map(one).collect::<Vec<_>>()})
}
pub fn read_sealed(text: &str) -> Result<Vec<Edition>, String> {
    let v: Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let list = v["editions"].as_array().ok_or("no `editions`")?;
    let one = |e: &Value| {
        let form = Form::from_json(&e["form"])?;
        if json!(form.id()) != e["id"] {
            return Err(format!("edition {} was changed by hand", e["id"]));
        }
        let moves = serde_json::from_value(e["moves"].clone()).map_err(|e| e.to_string())?;
        Ok(Edition {
            form,
            look: Look::new(),
            moves,
            faults: vec![],
            words: serde_json::from_value(e.get("words").cloned().unwrap_or(json!([])))
                .map_err(|e| e.to_string())?,
        })
    };
    list.iter().map(one).collect()
}

/// One line of a sealed edition, for the derive: address, kind, absence, range, options.
pub type SealedLine = (String, &'static str, &'static str, Value, Vec<String>);
pub fn sealed_lines(form: &Form) -> Vec<SealedLine> {
    let mut asks = std::collections::BTreeMap::new();
    let all = form.addresses();
    for (path, at) in &all {
        if let Shape::Record(a) = &form.node(*at).shape {
            for a in a {
                let absent = match a.absent {
                    Absent::Must => "Must",
                    Absent::Nothing | Absent::MustWhen(_) | Absent::Unasked => "Nothing",
                    Absent::Means(_) => "Means",
                };
                asks.insert(format!("{path}/{}", a.key), (absent, form.is_group(a)));
            }
        }
    }
    let mut out = vec![];
    for (path, at) in &all {
        let n = form.node(*at);
        let (absent, group) = asks.get(path).copied().unwrap_or(("Must", false));
        let kind = if group { "group" } else { plain_name(&n.shape) };
        let range = n
            .checks
            .iter()
            .find(|c| c.id == "range")
            .map(|c| c.args.clone());
        let options = if let Shape::Choice(c) = &n.shape {
            c.clone()
        } else {
            vec![]
        };
        if !path.is_empty() {
            out.push((
                path.clone(),
                kind,
                absent,
                range.unwrap_or_default(),
                options,
            ))
        }
        if let Shape::OneOf(arms) = &n.shape {
            for a in arms.iter().filter(|a| a.of.is_none()) {
                out.push((
                    format!("{path}/{}", a.tag),
                    "unit",
                    "Must",
                    Value::Null,
                    vec![],
                ))
            }
        }
    }
    out
}

/// `task schema:seal`: adds today's edition of `T` to its file, if it is a new one.
pub fn seal<T: crate::Rooted>(file: &std::path::Path, kinds: &Kinds) -> Result<bool, String> {
    let now = T::edition();
    let faults = now.admit(kinds);
    if !faults.is_empty() {
        return Err(format!("{faults:?}"));
    }
    let now = Edition {
        words: kinds.witnesses(&now.form),
        ..now.clone()
    };
    let mut past = match std::fs::read_to_string(file) {
        Ok(text) => read_sealed(&text)?,
        Err(_) => vec![],
    };
    let new = past.last().is_none_or(|e| e.form.id() != now.form.id());
    // A file from before the words were sealed gets them, as long as the form is the same.
    let silent = !new
        && past
            .last()
            .is_some_and(|e| e.words.is_empty() && !now.words.is_empty());
    if silent && let Some(e) = past.last_mut() {
        e.words = now.words.clone()
    }
    if new || silent {
        let text = sealed_file(T::ID, &past, &now);
        let text = serde_json::to_string_pretty(&text).map_err(|e| e.to_string())?;
        std::fs::write(file, text + "\n").map_err(|e| e.to_string())?;
    }
    Ok(new)
}
