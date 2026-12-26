//! The releases as the database keeps them: the editor document of every form that a stored draft names, by the name of its content.
//! The lock in the build compares; this table lets a build that never knew a form read what was written under it, in both directions.
use crate::{
    doc::{Known, describe, parse},
    history::{Change, release, upgrade_from},
    node::{Draft, Source},
    table::{Ref, Shape},
    walk::below,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::{collections::BTreeMap, sync::Arc};

/// A value that the form of today has no place for. (`Kept`, from entrant C.)
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Kept {
    pub form: String,
    pub at: String,
    pub value: Value,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<Source>,
    /// The code got it under that form. What did not count there does not begin to count elsewhere.
    pub counted: bool,
    /// It is only not asked any more: the value still stands here in the draft.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aside: Option<String>,
    /// For a value of a row: the row as it stands here now. An index names a row only as long as the row is the same.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub row: Option<(String, Value)>,
}
/// What the database holds: the draft and what it could not carry along.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Stored {
    pub draft: Draft,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kept: Vec<Kept>,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Entry {
    turn: usize,
    doc: Value,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Past(BTreeMap<String, Entry>);
#[derive(Debug)]
pub struct Opened {
    pub stored: Stored,
    pub changes: Vec<Change>,
    /// Addresses of kept values that have a place again.
    pub back: Vec<String>,
}

impl Past {
    /// Written at each save. The name of the form comes back; it goes into the draft.
    pub fn put(&mut self, s: &Shape) -> String {
        let (id, turn) = (release(1, s).id.to_string(), self.0.len());
        self.0.entry(id.clone()).or_insert_with(|| Entry { turn, doc: describe(s) });
        id
    }
    fn form(&self, id: &str, k: &Known) -> Result<Shape, String> {
        let e = self.0.get(id).ok_or_else(|| format!("the form {id} is not in the table"))?;
        let s = parse(&e.doc, k)?;
        if *release(1, &s).id != *id { return Err(format!("{id} is not the name of this content")) }
        Ok(s)
    }
    /// From the form that the draft names to `today`: forward by the marks of today, back by the marks of the newer forms read the other way round.
    pub fn open(&self, today: &Shape, k: &Known, stored: Stored) -> Result<Opened, String> {
        let from = stored.draft.form.clone().ok_or("the draft names no form")?;
        let mut all = Opened { stored, changes: vec![], back: vec![] };
        for (from, to, marked) in self.way(today, &from)? {
            // a kept value has a way of its own, by the marks of the forms and not by those of this step
            let plain = if to == release(1, today).id.to_string() { parse(&describe(today), k)? } else { self.form(&to, k)? };
            let next = self.hop(&from, &to, (&marked, &plain), k, all.stored)?;
            all = Opened { stored: next.stored, changes: [all.changes, next.changes].concat(), back: [all.back, next.back].concat() }
        }
        Ok(all)
    }
    /// (form, next form, the next form with the marks for this step): one step forward, or back release by release.
    fn way(&self, today: &Shape, from: &str) -> Result<Vec<(String, String, Value)>, String> {
        let now = release(1, today).id.to_string();
        if from == now { return Ok(vec![]) }
        let start = self.0.get(from).ok_or_else(|| format!("the form {from} is not in the table"))?.turn;
        let Some(end) = self.0.get(&now).map(|e| e.turn).filter(|end| *end < start) else {
            // the author of today has marked every older release
            return Ok(vec![(from.into(), now, describe(today))]);
        };
        let mut way: Vec<_> = self.0.iter().filter(|(_, e)| (end..=start).contains(&e.turn)).collect();
        way.sort_by_key(|(_, e)| std::cmp::Reverse(e.turn));
        Ok(way.windows(2).map(|w| (w[0].0.clone(), w[1].0.clone(), turned(&w[0].1.doc, &w[1].1.doc))).collect())
    }
    fn hop(&self, from: &str, to: &str, (marked, plain): (&Value, &Shape), k: &Known, stored: Stored) -> Result<Opened, String> {
        let old = stored.draft;
        let (draft, changes) = upgrade_from(&[release(1, &self.form(from, k)?)], &own(parse(marked, k)?), old.clone())?;
        let mut out = Opened { stored: Stored { draft, kept: vec![] }, changes, back: vec![] };
        let idle = crate::walk::check_shape(own(self.form(from, k)?), old.clone()).aside;
        let counted = |at: &str| !idle.iter().any(|i| i == at || below(at, i));
        // a value that somebody has changed while it stood aside is no longer the one that counted
        let same = |n: &Kept| n.aside.as_ref().is_none_or(|at| { let t = take("", at, &old); t.value == n.value && t.sources.len() == n.sources.len() });
        let mut kept: Vec<Kept> = stored.kept.into_iter().filter(same).collect();
        let gone: Vec<_> = out.changes.iter().filter_map(dropped).collect();
        for at in gone.iter().filter(|at| !gone.iter().any(|up| below(at, up))) {
            if !kept.iter().any(|n| n.aside.as_ref() == Some(at)) { kept.push(Kept { counted: counted(at), ..take(from, at, &old) }) }
        }
        for c in &out.changes {
            if let Change::Moved { from, to } = c { kept.iter_mut().filter(|n| n.aside.as_ref() == Some(from)).for_each(|n| n.aside = Some(to.clone())) }
            let Change::Aside { at } = c else { continue };
            let was = out.changes.iter().find_map(|c| if let Change::Moved { from, to } = c && to == at { Some(from) } else { None }).unwrap_or(at);
            if counted(was) { out.stored.kept.push(Kept { counted: true, aside: Some(at.clone()), ..take(from, was, &old) }) }
        }
        for mut n in kept {
            let here = match &n.row { Some((at, v)) => old.data.pointer(at) == Some(v), None => true };
            if here && let Some(at) = row_of(&old.data, &n.at) { n.row = Some((at.clone(), out.stored.draft.data.pointer(&at).cloned().unwrap_or_default())) }
            let home = here && (n.counted || n.form == to);
            if !(home && self.put_back(to, plain, k, &n, &mut out)?) && !out.stored.kept.contains(&n) { out.stored.kept.push(n) }
        }
        Ok(out)
    }
    /// Moves the value alone, and lays down what arrives if nothing stands there.
    fn put_back(&self, to: &str, plain: &Shape, k: &Known, it: &Kept, out: &mut Opened) -> Result<bool, String> {
        let mut data = json!({});
        lay(&mut data, &it.at, it.value.clone());
        let mut with = Draft { sources: it.sources.clone(), ..Draft::new(data) };
        let mut without = Draft::new(json!({}));
        for (from, _, marks) in if it.form == to { vec![] } else { self.way(plain, &it.form)? } {
            // without its neighbours nobody can say whether a value applies; where it goes does not depend on that
            let (was, is) = (release(1, &parse(&all_arms(&self.0[&from].doc), k)?), own(parse(&all_arms(&marks), k)?));
            let go = |d| upgrade_from(std::slice::from_ref(&was), &is, Draft { form: Some(was.id.to_string()), ..d });
            let said;
            (with, said) = go(with)?;
            without = go(without)?.0;
            if said.iter().any(|c| dropped(c).is_some()) { return Ok(false) }
        }
        let mut came = vec![];
        leaves(&with.data, "", &mut came);
        came.retain(|(at, v)| without.data.pointer(at) != Some(v));
        let to = &mut out.stored.draft;
        let taken = |at: &str| to.data.pointer(at).is_some_and(|v| !v.is_null()) || to.sources.iter().any(|s| s.path() == at || below(at, s.path()));
        if came.is_empty() || came.iter().any(|(at, _)| taken(at)) { return Ok(false) }
        for (at, v) in came { lay(&mut to.data, &at, v); out.back.push(at) }
        to.sources.extend(with.sources);
        Ok(true)
    }
}
fn dropped(c: &Change) -> Option<&String> {
    match c { Change::Left { at } | Change::Gone { at } | Change::WasAside { at } => Some(at), _ => None }
}
fn own(s: Shape) -> Ref { Ref::Own(Arc::new(s)) }
fn take(form: &str, at: &str, d: &Draft) -> Kept {
    let sources = d.sources.iter().filter(|s| s.path() == at || below(s.path(), at)).cloned().collect();
    Kept { form: form.into(), at: at.into(), value: d.data.pointer(at).cloned().unwrap_or_default(), sources, counted: false, aside: None, row: None }
}
/// The innermost row above an address.
fn row_of(data: &Value, at: &str) -> Option<String> {
    let ends: Vec<usize> = at.match_indices('/').map(|(i, _)| i).chain([at.len()]).collect();
    ends.windows(2).rev().map(|w| (&at[..w[0]], &at[..w[1]])).find(|(up, _)| data.pointer(up).is_some_and(Value::is_array)).map(|(_, row)| row.to_owned())
}
fn leaves(v: &Value, at: &str, out: &mut Vec<(String, Value)>) {
    match v {
        Value::Object(m) if !m.is_empty() => m.iter().for_each(|(k, v)| leaves(v, &format!("{at}/{}", crate::walk::esc(k)), out)),
        Value::Array(l) if l.iter().any(Value::is_object) => l.iter().enumerate().filter(|(_, v)| !v.is_null()).for_each(|(n, v)| leaves(v, &format!("{at}/{n}"), out)),
        v => out.push((at.into(), v.clone())),
    }
}
/// Objects on the way are made; a list or a text on the way stops it.
fn lay(data: &mut Value, at: &str, v: Value) {
    let mut to = data;
    for k in at.split('/').skip(1) {
        let k = k.replace("~1", "/").replace("~0", "~");
        if to.is_null() { *to = k.parse::<usize>().ok().filter(|n| *n < 20_000).map_or(json!({}), |n| vec![Value::Null; n + 1].into()) }
        to = match to {
            Value::Object(m) => m.entry(k).or_insert(Value::Null),
            Value::Array(l) => match k.parse::<usize>().ok().and_then(|n| l.get_mut(n)) { Some(x) => x, None => return },
            _ => return,
        }
    }
    *to = v
}

/// The same places without the computed arms.
fn all_arms(v: &Value) -> Value {
    match v {
        Value::Object(m) => m.iter().filter(|(k, _)| *k != "reads").map(|(k, v)| {
            let Some(l) = v.as_array().filter(|_| k == "items") else { return (k.clone(), all_arms(v)) };
            let mut out: Vec<Value> = vec![];
            for i in l.iter().flat_map(|i| if i["cases"].is_string() { arr(&i["arms"]).iter().flat_map(|a| arr(&a["items"])).collect() } else { vec![i] }) {
                if !out.iter().any(|o| o["ask"] == i["ask"]) { out.push(all_arms(i)) }
            }
            (k.clone(), out.into())
        }).collect::<Map<_, _>>().into(),
        Value::Array(l) => l.iter().map(all_arms).collect(),
        v => v.clone(),
    }
}
// ---------- the marks, read the other way round ----------
type Asks<'v> = Vec<(String, &'v Value)>;
/// The older document, and on each place that the newer one has renamed the mark `was(newer name)`.
fn turned(new: &Value, old: &Value) -> Value {
    let mut out = old.clone();
    strip(&mut out);
    let root = island(&new["root"], &out["root"]);
    out["root"] = root;
    if let (Some(a), Some(b)) = (new["defs"].as_object(), out["defs"].clone().as_object()) {
        for (n, o) in b { if let Some(new) = a.get(n) { out["defs"][n] = island(new, o) } }
    }
    out
}
/// What the older form says about its own past does not count on the way back.
fn strip(v: &mut Value) {
    match v {
        Value::Object(m) => {
            if ["ask", "arm", "is"].iter().any(|k| m.contains_key(*k)) { for k in ["was", "was_when", "gone", "beyond"] { m.remove(k); } }
            m.values_mut().for_each(strip)
        }
        Value::Array(l) => l.iter_mut().for_each(strip),
        _ => {}
    }
}
fn arr(v: &Value) -> &[Value] { v.as_array().map_or(&[], Vec::as_slice) }
fn text(v: &Value) -> &str { v.as_str().unwrap_or("") }
/// Every place that is reached without going through a row.
fn asks<'v>(s: &'v Value, at: &str, out: &mut Asks<'v>) {
    fn items<'v>(l: &'v Value, at: &str, out: &mut Asks<'v>) {
        for i in arr(l) {
            if i["ask"].is_string() { let at = format!("{at}/{}", text(&i["ask"])); out.push((at.clone(), i)); asks(&i["type"], &at, out) }
            for a in arr(&i["arms"]).iter().filter(|_| i["cases"].is_string()) { items(&a["items"], at, out) }
        }
    }
    items(&s["items"], at, out);
    for a in arr(&s["arms"]).iter().filter(|_| s["is"] == "choice") { let at = format!("{at}/{}", text(&a["arm"])); out.push((at.clone(), a)); items(&a["items"], &at, out) }
}
fn island(new: &Value, old: &Value) -> Value {
    if new["of"].is_object() && old["of"].is_object() { let mut o = old.clone(); o["of"] = island(&new["of"], &old["of"]); return o }
    let (mut news, mut olds) = (vec![], vec![]);
    asks(new, "", &mut news);
    asks(old, "", &mut olds);
    let had = |p: &str| olds.iter().any(|(q, _)| q == p);
    // where each newer place stood before; a parent comes before its children
    let mut stood: BTreeMap<String, String> = BTreeMap::new();
    let mut marks: BTreeMap<String, (String, Value)> = BTreeMap::new();
    for (p, a) in &news {
        let (up, key) = p.rsplit_once('/').unwrap_or(("", p));
        let up = stood.get(up).cloned().unwrap_or(up.to_owned());
        let mut from = Some(format!("{up}/{key}")).filter(|q| had(q));
        for w in arr(&a["was"]) {
            if from.is_some() { break }
            let name = w.as_str().filter(|_| a["arm"].is_string()).or(w["at"].as_str());
            let Some(q) = name.map(|n| if n.starts_with('/') { n.to_owned() } else { format!("{up}/{n}") }).filter(|q| had(q)) else { continue };
            marks.insert(q.clone(), (p.clone(), w["map"].clone()));
            from = Some(q)
        }
        if let Some(q) = from { stood.insert(p.clone(), q); }
    }
    let mut out = old.clone();
    write(&mut out, "", &marks, &news, &stood);
    out
}
fn write(s: &mut Value, at: &str, marks: &BTreeMap<String, (String, Value)>, news: &Asks, stood: &BTreeMap<String, String>) {
    let mark = |i: &mut Value, at: &str, arm: bool| if let Some((new, map)) = marks.get(at) {
        if arm { i["was"] = json!([new.rsplit('/').next()]); return }
        let mut w = Map::from_iter([("at".to_owned(), json!(new))]);
        if map.is_array() { w.insert("map".into(), arr(map).iter().map(|p| json!([p[1], p[0]])).collect()); }
        i["was"] = json!([w])
    };
    let items = |l: &mut Value, at: &str| for_items(l, at, &mut |i, at| {
        mark(i, at, false);
        let new = news.iter().find(|(p, _)| stood.get(p).is_some_and(|q| q == at)).map(|(_, a)| &a["type"]);
        if let (Some(n), true) = (new, i["type"]["of"].is_object()) { i["type"] = island(n, &i["type"]) } else { write(&mut i["type"], at, marks, news, stood) }
    });
    if s["is"] == "record" { items(&mut s["items"], at) }
    if s["is"] == "choice" && let Some(l) = s["arms"].as_array_mut() {
        for a in l { let at = format!("{at}/{}", text(&a["arm"])); mark(a, &at, true); if a["items"].is_array() { items(&mut a["items"], &at) } }
    }
}
fn for_items(l: &mut Value, at: &str, f: &mut dyn FnMut(&mut Value, &str)) {
    for i in l.as_array_mut().into_iter().flatten() {
        if i["ask"].is_string() { let at = format!("{at}/{}", text(&i["ask"])); f(i, &at) }
        else if let Some(arms) = i["arms"].as_array_mut() { for a in arms { if a["items"].is_array() { for_items(&mut a["items"], at, f) } } }
    }
}
