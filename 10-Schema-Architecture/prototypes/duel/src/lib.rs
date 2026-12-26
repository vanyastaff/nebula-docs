//! One abstract form with an identity per field; the same releases and documents go to A and to C.
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
pub struct Rng(pub u64);
impl Rng { pub fn n(&mut self, n: usize) -> usize { self.0 ^= self.0 << 13; self.0 ^= self.0 >> 7; self.0 ^= self.0 << 17; ((self.0.wrapping_mul(0x2545F4914F6CDD1D) >> 16) as usize) % n.max(1) } }
#[derive(Clone, Copy, Debug, PartialEq)] pub enum K { Text, Int }
#[derive(Clone, Debug, PartialEq)] pub enum Ab { Req, Null, Def(Value) }
#[derive(Clone, Debug)] pub struct F { pub uid: u32, pub key: String, pub k: K, pub max: i64, pub ab: Ab, pub arm: Option<&'static str>, pub grp: bool, pub was: Vec<String>, pub beyond: bool, pub ask: bool }
impl F { pub fn path(&self) -> String { if self.grp { format!("/g/{}", self.key) } else { format!("/{}", self.key) } } }
#[derive(Clone, Debug)] pub struct M { pub f: Vec<F>, pub gone: Vec<String>, /** since the release before */ pub drops: Vec<String>, pub takes: Vec<(String, String)>, pub how: Vec<&'static str> }
pub type Doc = (Value, Vec<(String, Value)>); // data, expressions with the result they will have
pub struct World { pub r: Rng, pub uid: u32 }
impl World {
    fn def(&mut self, k: K) -> Value { if k == K::Text { json!(format!("d{}", self.r.n(100))) } else { json!(self.r.n(5)) } }
    pub fn field(&mut self) -> F { self.uid += 1; let k = if self.r.n(2) == 0 { K::Text } else { K::Int }; let ab = match self.r.n(3) { 0 => Ab::Req, 1 => Ab::Null, _ => Ab::Def(self.def(k)) }; let grp = self.r.n(4) == 0; F { uid: self.uid, key: format!("f{}", self.uid), k, max: 100, ab, arm: if grp { None } else { [None, Some("x"), Some("y")][self.r.n(3)] }, grp, was: vec![], beyond: false, ask: false } }
    pub fn first(&mut self) -> M { let n = 2 + self.r.n(4); M { f: (0..n).map(|_| self.field()).collect(), gone: vec![], drops: vec![], takes: vec![], how: vec![] } }
    pub fn next(&mut self, m: &M, only: Option<usize>) -> M {
        let mut m = M { drops: vec![], takes: vec![], how: vec![], ..m.clone() };
        for _ in 0..1 + self.r.n(2) {
            if m.f.is_empty() { let f = self.field(); m.f.push(f); }
            let i = self.r.n(m.f.len()); let old = m.f[i].path();
            match only.unwrap_or(self.r.n(9)) {
                0 => { let mut f = self.field(); if f.ab == Ab::Req { f.ab = Ab::Null } m.f.push(f); m.how.push("added") }
                1 => { self.uid += 1; let f = &mut m.f[i]; f.key = format!("n{}", self.uid); f.was.insert(0, old.clone()); let new = f.path(); moved(&mut m, old, new); m.how.push("renamed") }
                2 => { let f = &mut m.f[i]; if f.grp { continue } f.arm = if f.arm == Some("x") { Some("y") } else { Some("x") }; f.beyond = true; m.how.push("arm") }
                3 => { m.f.remove(i); let first = m.takes.iter().find(|t| t.1 == old).map_or(old.clone(), |t| t.0.clone()); m.takes.retain(|t| t.1 != old); m.drops.push(first); m.gone.push(old); m.how.push("removed") }
                4 => { let k = m.f[i].k; let d = self.def(k); let f = &mut m.f[i]; if !matches!(f.ab, Ab::Def(_)) { continue } f.ab = Ab::Def(d); m.how.push("default") }
                5 => { let f = &mut m.f[i]; f.k = if f.k == K::Text { K::Int } else { K::Text }; if let Ab::Def(_) = f.ab { f.ab = Ab::Null } f.uid ^= 1 << 20; m.how.push("kind") }
                6 => { let f = &mut m.f[i]; if f.grp || f.arm.is_some() { continue } f.grp = true; f.was.insert(0, old.clone()); let new = f.path(); moved(&mut m, old, new); m.how.push("group") }
                7 => { let f = &mut m.f[i]; if f.k == K::Text { continue } f.max = if f.max == 100 { 50 } else { 100 }; f.beyond = true; m.how.push("limit") }
                _ => { let f = &mut m.f[i]; match f.ab { Ab::Null => { f.ab = Ab::Req; f.ask = true } Ab::Req => f.ab = Ab::Null, _ => continue } m.how.push("owed") }
            }
        }
        m
    }
    pub fn doc(&mut self, m: &M) -> Doc {
        let op = ["x", "y"][self.r.n(2)]; let (mut d, mut s) = (json!({"op": op}), vec![]);
        if m.f.iter().any(|f| f.grp) { d["g"] = json!({}) }
        for f in &m.f { let on = f.arm.is_none_or(|a| a == op); if !(on && f.ab == Ab::Req || self.r.n(10) < if on { 7 } else { 1 }) { continue }
            let v = if f.k == K::Text { json!(format!("v{}", self.r.n(1000))) } else { json!(self.r.n(101)) };
            let at = f.path(); let slot = if f.grp { &mut d["g"][&f.key] } else { &mut d[&f.key] };
            if self.r.n(5) == 0 { *slot = Value::Null; s.push((at, v)) } else { *slot = v } }
        (d, s)
    }
}
fn moved(m: &mut M, old: String, new: String) { if let Some(t) = m.takes.iter_mut().find(|t| t.1 == old) { t.1 = new } else { m.takes.push((old, new)) } }
pub type Mean = BTreeMap<u32, Value>;
pub fn mean(m: &M, clean: &Value) -> Mean { m.f.iter().filter(|f| f.arm.is_none_or(|a| clean["op"] == a)).map(|f| (f.uid, clean.pointer(&f.path()).cloned().unwrap_or(Value::Null))).collect() }
/// What a build says when it opens a document.
pub struct Hop { pub clean: Option<Value>, pub told: BTreeSet<String>, pub why: String }
pub trait Side { fn new(ms: &[M]) -> Result<Self, String> where Self: Sized; fn start(&mut self, i: usize, d: &Doc) -> Hop; fn open(&mut self, i: usize) -> Hop; fn edit(&mut self, at: &str, v: Value); }

// ---------- A ----------
pub struct A { pub shapes: Vec<form::Ref>, pub past: form::Past, pub st: form::Stored }
pub fn a_doc(m: &M) -> Value {
    let ask = |f: &F| { let ty = if f.k == K::Text { json!({"is": "text"}) } else { json!({"is": "int", "bounds": ["-9223372036854775808", "9223372036854775807"]}) };
        let mut o = json!({"ask": f.key, "type": ty, "absent": match &f.ab { Ab::Req => json!("refused"), Ab::Null => json!("null"), Ab::Def(v) => json!({"is": v}) }});
        if f.k == K::Text && f.ab == Ab::Req { o["empty"] = json!(false) } if f.k == K::Int { o["limits"] = json!({"range": [0, f.max]}) }
        let mut w: Vec<Value> = f.was.iter().filter(|p| **p != f.path()).map(|p| json!({"at": p})).collect(); if f.beyond { w.push(json!("beyond")) } if f.ask { w.push(json!("ask")) } if !w.is_empty() { o["was"] = json!(w) } o };
    let of = |arm: Option<&str>| m.f.iter().filter(|f| !f.grp && f.arm == arm).map(ask).collect::<Vec<_>>();
    let mut items = vec![json!({"ask": "op", "absent": "refused", "type": {"is": "choice", "name": "Op", "wire": "name", "arms": [{"arm": "x"}, {"arm": "y"}]}})]; items.extend(of(None));
    let g: Vec<_> = m.f.iter().filter(|f| f.grp).map(ask).collect(); if !g.is_empty() { items.push(json!({"ask": "g", "absent": "refused", "type": {"is": "record", "name": "G", "items": g}})) }
    items.push(json!({"cases": "args", "name": "Args", "reads": {"op": "choice"}, "arms": [{"arm": "x", "when": {"eq": ["op", {"arm": "x"}]}, "items": of(Some("x"))}, {"arm": "y", "items": of(Some("y"))}]}));
    let mut r = json!({"is": "record", "name": "R", "items": items}); if !m.gone.is_empty() { r["gone"] = m.gone.iter().map(|p| json!(p[1..])).collect() } if m.gone.iter().any(|p| p.starts_with("/g/")) && !m.f.iter().any(|f| f.grp) { r["gone"].as_array_mut().unwrap().push(json!("g")) }
    json!({"form_version": 3, "root": r})
}
fn node(n: &form::Node) -> Value { use form::Node::*; match n { Null | Wait => Value::Null, Int(i) => json!(*i as i64), Text(s) => json!(s), Ranked { of, .. } => node(of), Choice { arm, .. } => json!(&**arm), Record(f) => f.all().map(|(k, v)| (k.clone(), node(v))).collect::<serde_json::Map<_, _>>().into(), o => json!(format!("{o:?}")) } }
impl A {
    pub fn make(ms: &[M], strict: bool) -> Result<A, String> {
        let k = form::Known::default(); let mut past = form::Past::default(); let mut shapes: Vec<form::Ref> = vec![];
        for (n, m) in ms.iter().enumerate() { let s = form::parse(&a_doc(m), &k)?; let l = form::lint(&s); if !l.is_empty() { return Err(format!("lint {l:?}")) }
            for (i, o) in shapes.iter().enumerate().filter(|_| strict) { form::covers_now(&format!("R@{}", i + 1), &form::release(i as u32 + 1, o), &s).map_err(|e| format!("rustc of release {}: {}", n + 1, e))? }
            past.put(&s); shapes.push(form::Ref::Own(std::sync::Arc::new(s))) }
        let past = serde_json::from_str(&serde_json::to_string(&past).unwrap()).unwrap(); // as a database
        Ok(A { shapes, past, st: form::Stored { draft: form::Draft::new(json!({})), kept: vec![] } })
    }
    fn look(&self, i: usize, told: BTreeSet<String>) -> (Hop, form::Draft) {
        let r = form::check_shape(self.shapes[i].clone(), self.st.draft.clone()); let sealed = r.draft.clone(); let mut told = told; told.extend(r.aside.clone());
        let why = format!("{:?}", r.notes.iter().filter(|n| n.error).map(|n| format!("{} {}", n.at, n.code)).collect::<Vec<_>>());
        let Some(v) = r.valid else { return (Hop { clean: None, told, why }, sealed) };
        let res: BTreeMap<String, Value> = sealed.sources.iter().filter_map(|s| if let form::Source::Expression { path, text, .. } = s { Some((path.clone(), serde_json::from_str(text).unwrap())) } else { None }).collect();
        let r = v.fill(&res); let why = format!("run {:?}", r.notes.iter().filter(|n| n.error).map(|n| format!("{} {}", n.at, n.code)).collect::<Vec<_>>());
        let clean = r.valid.and_then(|v| { let mut c = node(v.node()); let form::Node::Record(f) = v.node() else { return None }; for (_, n) in f.all() { if let form::Node::Choice { fields, .. } = n { for (k, v) in fields.all() { c[k] = node(v) } } } v.ready().ok().map(|_| c) });
        (Hop { clean, told, why }, sealed)
    }
}
impl Side for A {
    fn new(ms: &[M]) -> Result<A, String> { A::make(ms, true) }
    fn start(&mut self, i: usize, d: &Doc) -> Hop { let mut x = form::Draft::new(d.0.clone()); for (p, v) in &d.1 { x = x.expression(p, &v.to_string()) } x.form = Some(self.past.put(&self.shapes[i])); self.st = form::Stored { draft: x, kept: vec![] }; let (h, d) = self.look(i, BTreeSet::new()); self.st.draft = d; h }
    fn open(&mut self, i: usize) -> Hop {
        let o = match self.past.open(&self.shapes[i], &form::Known::default(), self.st.clone()) { Ok(o) => o, Err(e) => return Hop { clean: None, told: BTreeSet::new(), why: format!("ERR {e}") } };
        let mut told: BTreeSet<String> = o.back.iter().cloned().chain(o.stored.kept.iter().map(|k| k.at.clone())).collect();
        for c in &o.changes { told.extend(format!("{c:?}").split('"').filter(|s| s.starts_with('/')).map(str::to_owned)) }
        self.st = o.stored; let (mut h, d) = self.look(i, told); if h.clean.is_some() { self.st.draft = d } h.why += &format!(" changes {:?} kept {:?}", o.changes, self.st.kept); h
    }
    fn edit(&mut self, at: &str, v: Value) { self.st.draft.sources.retain(|s| s.path() != at); put(&mut self.st.draft.data, at, v) }
}
pub fn put(d: &mut Value, at: &str, v: Value) { let (up, k) = at.rsplit_once('/').unwrap(); if up == "/g" && !d["g"].is_object() { d["g"] = json!({}) } let o = d.pointer_mut(up).unwrap(); o[k] = v }

// ---------- C ----------
use nebula_form as c;
pub struct C { pub forms: Vec<c::Form>, pub shelf: c::Shelf, pub st: Option<c::Stored>, pub kinds: c::Kinds }
pub fn c_doc(m: &M) -> Value {
    let slot = |f: &F| { let mut o = json!({"key": f.key, "shape": if f.k == K::Text { json!({"is": "text"}) } else { json!({"is": "int", "checks": [{"id": "range", "args": {"min": 0, "max": f.max}}]}) }});
        match &f.ab { Ab::Req => {} Ab::Null => o["absent"] = json!("nothing"), Ab::Def(v) => o["absent"] = json!({"means": v}) } if let Some(a) = f.arm { o["when"] = json!({"is": [{"path": "/op"}, [a]]}) } o };
    let mut l = vec![json!({"key": "op", "shape": {"choice": ["x", "y"]}})]; l.extend(m.f.iter().filter(|f| !f.grp).map(slot));
    let g: Vec<_> = m.f.iter().filter(|f| f.grp).map(slot).collect(); if !g.is_empty() { l.push(json!({"key": "g", "shape": {"record": g}})) }
    json!({"record": l})
}
impl C {
    fn look(&self, i: usize, doc: &c::Stored, mut told: BTreeSet<String>) -> (Hop, bool) {
        let t = doc.tree().unwrap(); let v = match c::check(&self.forms[i], &self.kinds, t) { Ok(v) => v, Err(r) => return (Hop { clean: None, told, why: format!("{:?}", r.lines()) }, false) };
        told.extend(v.report.aside.clone());
        let j = serde_json::to_value(doc).unwrap(); let res: BTreeMap<String, Value> = j["sources"].as_array().into_iter().flatten().map(|s| (s["path"].as_str().unwrap().to_owned(), serde_json::from_str(s["text"].as_str().unwrap()).unwrap())).collect();
        let ready = c::settle_moved(&self.shelf, &self.forms[i], &self.kinds, &v, &res);
        match ready { Ok(r) => (Hop { clean: Some(r.tree().json()), told, why: String::new() }, true), Err(r) => (Hop { clean: None, told, why: format!("run {:?}", r.lines()) }, true) }
    }
}
impl Side for C {
    fn new(ms: &[M]) -> Result<C, String> {
        let kinds = c::Kinds::core(); let mut eds = vec![];
        for m in ms { let form = c::Form::from_json(&c_doc(m))?.freeze(&kinds).map_err(|e| format!("{e:?}"))?;
            let moves: c::Moves = serde_json::from_value(json!({"takes": m.takes.iter().filter(|t| t.0 != t.1).map(|(a, b)| json!({"from": a, "to": b})).collect::<Vec<_>>(), "drops": m.drops})).map_err(|e| e.to_string())?;
            eds.push(c::Edition { form, look: Default::default(), moves, faults: vec![], words: vec![] }) }
        let mut shelf = c::Shelf::default(); shelf.chain(&eds); Ok(C { forms: eds.into_iter().map(|e| e.form).collect(), shelf, st: None, kinds })
    }
    fn start(&mut self, i: usize, d: &Doc) -> Hop {
        let s: Vec<Value> = d.1.iter().map(|(p, v)| json!({"kind": "expression", "path": p, "text": v.to_string()})).collect();
        let st: c::Stored = serde_json::from_value(json!({"form": self.forms[i].id(), "data": d.0, "sources": s, "kept": []})).unwrap(); let h = self.look(i, &st, BTreeSet::new()).0; self.st = Some(st); h
    }
    fn open(&mut self, i: usize) -> Hop {
        let st = self.st.clone().unwrap(); if st.form == self.forms[i].id() { return self.look(i, &st, BTreeSet::new()).0 }
        match c::upgrade(&self.shelf, &self.kinds, &st, &self.forms[i].id(), &mut c::Vault::new()) { Err(e) => Hop { clean: None, told: BTreeSet::new(), why: format!("ERR {e}") },
            Ok(m) => { let mut told: BTreeSet<String> = m.stored.kept.iter().map(|k| k.path.clone()).collect(); told.extend(m.gaps.iter().map(|g| g.at.clone())); let (mut h, _) = self.look(i, &m.stored, told); h.why += &format!(" gaps {:?} kept {:?}", m.gaps.iter().map(|g| format!("{} {}", g.at, g.code)).collect::<Vec<_>>(), m.stored.kept); self.st = Some(m.stored); h } }
    }
    fn edit(&mut self, at: &str, v: Value) { let mut j = serde_json::to_value(self.st.take().unwrap()).unwrap(); if let Some(s) = j.get_mut("sources").and_then(Value::as_array_mut) { s.retain(|s| s["path"] != at) } put(&mut j["data"], at, v); self.st = Some(serde_json::from_value(j).unwrap()) }
}
