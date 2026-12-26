//! The editor's document, and the way back. A form without a Rust type is stored as this document.
//! `limits` and `when` must be understood, `view` may be ignored: that is the whole contract with an older or a foreign client.
use crate::{consts::secret, kinds::{Dec, KINDS}, load::Source_, table::*, walk::lit_json, words::CORE};
use serde_json::{Map, Value, json};
use std::{collections::BTreeMap, sync::{Arc, OnceLock}};

/// What this process understands beside the core: the words, kinds and sources of its plugins. The core's own come first and cannot be replaced.
#[derive(Default, Clone, Copy)]
pub struct Known { pub words: &'static [&'static Word], pub kinds: &'static [&'static Shape] }

impl Known {
    /// Ids that two plugins bring with two meanings. A server asks this when it starts; `parse` refuses a form that uses one.
    pub fn clashes(&self) -> Vec<String> {
        let kind = |s: &Shape| if let Shape::Named { id, .. } = s { id.to_string() } else { String::new() };
        let mut out = std::collections::BTreeSet::new();
        for (i, w) in self.words.iter().enumerate() { if self.words[..i].iter().any(|o| o.id == w.id && !std::ptr::eq(*o, *w)) { out.insert(w.id.to_owned()); } }
        for (i, s) in self.kinds.iter().enumerate() { if self.kinds[..i].iter().any(|o| kind(o) == kind(s) && !std::ptr::eq(*o, *s)) { out.insert(kind(s)); } }
        out.into_iter().collect()
    }
}
struct Out { on: Vec<usize>, names: BTreeMap<String, (usize, String)>, defs: BTreeMap<String, Value> }
pub fn describe(s: &Shape) -> Value {
    let mut c = Out { on: vec![], names: BTreeMap::new(), defs: BTreeMap::new() };
    let mut o = json!({"form_version": 3, "root": c.shape(s)});
    if !c.defs.is_empty() { o["defs"] = json!(c.defs) }
    o
}
/// A type is its table; two types with one name get two names here. Without a table in common (a form that was read back) they are one if they say the same.
fn unique(names: &mut BTreeMap<String, (usize, String)>, s: &Shape, body: &str) -> String {
    let (id, base) = (ptr(s), s.title().to_owned());
    let n = (1..).map(|n| if n == 1 { base.clone() } else { format!("{base}-{n}") }).find(|n| names.get(n).is_none_or(|x| x.0 == id || (!body.is_empty() && x.1 == body))).unwrap_or(base);
    let e = names.entry(n.clone()).or_insert((id, String::new())); if e.1.is_empty() { e.1 = body.into() }
    n
}
impl Out {
    fn shape(&mut self, s: &Shape) -> Value {
        if !matches!(s, Shape::Record(_) | Shape::Choice { .. }) { return self.body(s) }
        // a type that is open above us is named, and its body goes to `defs`
        if self.on.contains(&ptr(s)) {
            let n = unique(&mut self.names, s, "");
            if !self.defs.contains_key(&n) { self.defs.insert(n.clone(), Value::Null); let on = std::mem::replace(&mut self.on, vec![ptr(s)]); let d = self.body(s); self.on = on; self.defs.insert(n.clone(), d); }
            return json!({"is": "ref", "of": n})
        }
        self.on.push(ptr(s)); let v = self.body(s); self.on.pop();
        if !self.on.is_empty() && let Some((n, _)) = self.defs.iter().find(|d| *d.1 == v) { return json!({"is": "ref", "of": n}) }
        v
    }
    fn body(&mut self, s: &Shape) -> Value {
        match s {
            Shape::Text => json!({"is": "text"}), Shape::Bool => json!({"is": "bool"}), Shape::Json => json!({"is": "json"}), Shape::Secret => json!({"is": "secret"}), Shape::Float => json!({"is": "float"}), Shape::File => json!({"is": "file"}), Shape::Loaded => json!({"is": "loaded"}),
            Shape::Int { lo, hi } => json!({"is": "int", "bounds": [lo.to_string(), hi.to_string()]}),
            Shape::Use(of) => json!({"is": "use", "of": &**of}),
            Shape::List { of, .. } => json!({"is": "list", "of": self.shape(of)}), Shape::Map { of, .. } => json!({"is": "map", "of": self.shape(of)}),
            Shape::Record(r) => {
                let mut o = json!({"is": "record", "name": null, "items": self.items(&r.items)});
                reads(&r.reads, &mut o); if r.open { o["open"] = json!(true) } if r.beyond { o["beyond"] = json!(true) } facts(&r.facts, &mut o); list("gone", &r.gone, &mut o); o["name"] = json!(unique(&mut self.names, s, &o.to_string())); o
            }
            Shape::Choice { wire, arms, gone, .. } => { let mut o = json!({"is": "choice", "name": null, "wire": match wire { Wire::Name => "name", Wire::Tagged => "mode/value", Wire::Outer => "outer", Wire::Beside => "beside" }, "arms": self.arms(arms)}); list("gone", gone, &mut o); o["name"] = json!(unique(&mut self.names, s, &o.to_string())); o }
            Shape::Cases { name, reads: r, arms, gone } => { let mut o = json!({"name": &**name, "arms": self.arms(arms)}); reads(r, &mut o); list("gone", gone, &mut o); o }
            Shape::Named { id, over, .. } => json!({"is": "named", "id": &**id, "over": self.shape(over)}),
            Shape::Unknown { doc, .. } => (**doc).clone(),
        }
    }
    fn arms(&mut self, l: &[Arm]) -> Value {
        l.iter().map(|a| { let mut o = json!({"arm": &*a.key}); if !a.label.is_empty() { o["label"] = json!(&*a.label) } if let Some(c) = &a.when { o["when"] = cond(c) } if !a.items.is_empty() { o["items"] = self.items(&a.items) }
            facts(&a.facts, &mut o); list("was", &a.was, &mut o); if !a.was_when.is_empty() { o["was_when"] = a.was_when.iter().map(cond).collect() } o }).collect()
    }
    fn items(&mut self, l: &[Item]) -> Value {
        l.iter().map(|i| match i {
            Item::Ask(a) => {
                let mut o = json!({"ask": &*a.key, "type": self.shape(&a.shape)});
                if a.rust != a.key { o["name"] = json!(&*a.rust) }
                o["absent"] = match &a.absent { Absent::Refused => json!("refused"), Absent::Null => json!("null"), Absent::Empty => json!("empty"), Absent::Keep => json!("keep"), Absent::Fill(l @ Lit::Arm(_)) => lit_doc(l), Absent::Fill(l) => json!({"is": lit_doc(l)}) };
                match a.outside { Outside::Any => {} Outside::Data => o["outside"] = json!("data"), Outside::Nothing => o["outside"] = json!("nothing") }
                if a.empty || (a.absent == Absent::Refused && (a.kind == Kind::Text || secret(a.kind))) { o["empty"] = json!(a.empty) }
                list("also", &a.also, &mut o); by("by", &a.by, &mut o); facts(&a.facts, &mut o);
                if !a.each.is_empty() { let mut e = json!({}); facts(&a.each, &mut e); o["each"] = e }
                if let Some(f) = &a.from { let mut s = json!({"id": &*f.id}); by("by", &f.by, &mut s); o["from"] = s }
                if !a.was.is_empty() { o["was"] = a.was.iter().map(|w| match w { Was::At(s) => json!({"at": &**s}), Was::Map(s, m) => json!({"at": &**s, "map": m.iter().map(|(a, b)| json!([lit_doc(a), lit_doc(b)])).collect::<Vec<_>>()}), Was::Absent(l) => json!({"absent": lit_doc(l)}), Was::AbsentAsk => json!("ask"), Was::Nearest => json!("nearest"), Was::BeyondAsk => json!("beyond") }).collect() }
                o
            }
            Item::Cases { rust, by: b, shape: s } => { let mut o = self.body(s); o["cases"] = json!(&**rust); by("by", b, &mut o); o }
        }).collect()
    }
}
fn list(k: &str, l: &[Str], o: &mut Value) { if !l.is_empty() { o[k] = l.iter().map(|s| json!(&**s)).collect() } }
fn reads(r: &Reads, o: &mut Value) { if !r.is_empty() { o["reads"] = r.iter().map(|(n, k)| (n.to_string(), json!(format!("{k:?}").to_lowercase()))).collect::<Map<_, _>>().into() } }
fn by(k: &str, b: &[(Str, Str)], o: &mut Value) { if !b.is_empty() { o[k] = b.iter().map(|(a, b)| (a.to_string(), json!(&**b))).collect::<Map<_, _>>().into() } }
/// A word may stand twice (`ordered(a, b), ordered(c, d)`): the second one is `ordered#2`, which an older client does not know, so it refuses and never forgets.
fn facts(l: &[Fact], o: &mut Value) { for f in l { let part = if f.is_limit() { "limits" } else { "view" }; let id = (1..).map(|n| if n == 1 { f.id().to_owned() } else { format!("{}#{n}", f.id()) }).find(|k| !f.is_limit() || o[part].get(k).is_none()).unwrap_or_default(); o[part][id] = lit_doc(&f.arg) } }
fn lit_doc(l: &Lit) -> Value { match l { Lit::Arm(k) => json!({"arm": &**k}), Lit::List(l) => l.iter().map(lit_doc).collect(), l => lit_json(l) } }
fn cond(c: &Cond) -> Value {
    match c {
        Cond::Is(b) => json!({"is": b}), Cond::Strange(s) => serde_json::from_str(s).unwrap_or(Value::Null),
        Cond::All(l) => json!({"all": l.iter().map(cond).collect::<Vec<_>>()}), Cond::Any(l) => json!({"any": l.iter().map(cond).collect::<Vec<_>>()}), Cond::Not(l) => json!({"not": cond(&l[0])}),
        Cond::Test { read, op, arg } => json!({format!("{op:?}").to_lowercase(): [&**read, lit_doc(arg)]}),
    }
}

// ---------- reading ----------
type R<T> = Result<T, String>;
struct In<'k> { /** one text, one table: then the walk knows that several arms ask the same thing */ same: std::cell::RefCell<BTreeMap<String, Arc<Shape>>>, /** ids with two meanings, and those that the form uses */ clash: Vec<String>, met: std::cell::RefCell<Vec<String>>, k: &'k Known, docs: &'k Value, defs: BTreeMap<String, Arc<OnceLock<Shape>>> }
/// An unknown kind, operator, limit or setting does not stop the reading; it stops the check later, at its place. `lint` names them all.
pub fn parse(doc: &Value, k: &Known) -> R<Shape> {
    if doc["form_version"] != 3 { return Err("form_version".into()) }
    let c = In { same: Default::default(), clash: k.clashes(), met: Default::default(), k, docs: &doc["defs"], defs: doc["defs"].as_object().into_iter().flatten().map(|(n, _)| (n.clone(), Arc::default())).collect() };
    let root = c.read(&doc["root"])?;
    for (n, slot) in &c.defs { let _ = slot.set(c.read(&doc["defs"][n])?); }
    if let Some(id) = c.met.borrow().first() { return Err(format!("two plugins bring `{id}`, and nobody can say which one is meant")) }
    Ok(root)
}
fn st(v: &Value, key: &str) -> R<Str> { v[key].as_str().map(Str::from).ok_or_else(|| format!("`{key}` is missing")) }
pub(crate) fn lit(v: &Value) -> Lit {
    match v { Value::Null => Lit::Null, Value::Bool(b) => Lit::Bool(*b), Value::String(s) => Lit::Text(s.as_str().into()), Value::Array(l) => Lit::List(l.iter().map(lit).collect::<Vec<_>>().into()),
        Value::Number(n) => n.as_i64().map(i128::from).or(n.as_u64().map(i128::from)).map_or_else(|| Dec::parse(&n.to_string()).map_or(Lit::Null, Lit::Dec), Lit::Int),
        Value::Object(m) => if let Some(k) = m.get("arm").and_then(Value::as_str) { Lit::Arm(k.into()) } else if let Some(d) = m.get("dec").and_then(Value::as_str).and_then(Dec::parse) { d.whole().map_or(Lit::Dec(d), Lit::Int) } else if let Some(l) = m.get("arms").and_then(Value::as_array) { Lit::List(l.iter().map(|k| Lit::Arm(k.as_str().unwrap_or("").into())).collect::<Vec<_>>().into()) } else { Lit::Null } }
}
fn arr(v: &Value) -> &[Value] { v.as_array().map_or(&[], Vec::as_slice) }
fn strs(v: &Value) -> Seq<Str> { arr(v).iter().filter_map(Value::as_str).map(Str::from).collect::<Vec<_>>().into() }
/// Keys that nobody here reads. A setting that is not understood is a limit that is not understood.
fn strange(v: &Value, read: &[&str]) -> Vec<Fact> { v.as_object().into_iter().flatten().filter(|(k, _)| !read.contains(&k.as_str())).map(|(k, v)| Fact { word: Heard::Unknown { id: k.as_str().into(), limit: true }, arg: lit(v) }).collect() }
impl In<'_> {
    fn met(&self, id: &str) { if self.clash.iter().any(|c| c == id) { self.met.borrow_mut().push(id.into()) } }
    fn real<'v>(&'v self, v: &'v Value) -> &'v Value { if v["is"] == "ref" { &self.docs[v["of"].as_str().unwrap_or("")] } else { v } }
    fn reference(&self, v: &Value) -> R<Ref> { if v["is"] == "ref" { let n = st(v, "of")?; return self.defs.get(&*n).map(|d| Ref::Late(d.clone())).ok_or_else(|| format!("`{n}` is not in `defs`")) } let key = v.to_string(); if let Some(s) = self.same.borrow().get(&key) { return Ok(Ref::Own(s.clone())) } let s = Arc::new(self.read(v)?); if !key.contains("\"is\":\"ref\"") { self.same.borrow_mut().insert(key, s.clone()); } Ok(Ref::Own(s)) }
    /// The kind, before a type that holds itself is there.
    fn kind(&self, v: &Value) -> Kind { let v = self.real(v); if v["is"] == "named" { self.kind(&v["over"]) } else { kind(&v["is"]) } }
    fn row(&self, v: &Value) -> Row1 { let r = self.real(v); Row1 { name: r["name"].as_str().or(r["is"].as_str()).unwrap_or("").into(), kind: self.kind(v) } }
    fn read(&self, v: &Value) -> R<Shape> {
        let is = v["is"].as_str().unwrap_or("");
        let mine: &[&str] = match is { "int" => &["bounds"], "use" | "list" | "map" | "ref" => &["of"], "record" => &["name", "reads", "items", "open", "beyond", "gone", "limits", "view"], "choice" => &["name", "wire", "arms", "gone"], "named" => &["id", "over"], _ => &[] };
        // a known kind with a setting that nobody here reads is a kind that nobody here knows
        if v.as_object().is_none_or(|m| m.keys().any(|k| k != "is" && !mine.contains(&k.as_str()))) { return Ok(Shape::Unknown { kind: is.into(), doc: Arc::new(v.clone()) }) }
        Ok(match is {
            "text" => Shape::Text, "bool" => Shape::Bool, "json" => Shape::Json, "secret" => Shape::Secret, "float" => Shape::Float, "file" => Shape::File, "loaded" => Shape::Loaded,
            "int" => { let b = |i: usize| v["bounds"][i].as_str().and_then(|s| s.parse().ok()); Shape::Int { lo: b(0).unwrap_or(i64::MIN.into()), hi: b(1).unwrap_or(i64::MAX.into()) } }
            "use" => Shape::Use(st(v, "of")?),
            "list" => Shape::List { row: self.row(&v["of"]), of: self.reference(&v["of"])? }, "map" => Shape::Map { row: self.row(&v["of"]), of: self.reference(&v["of"])? },
            "record" => Shape::Record(Record { name: st(v, "name")?, reads: read_reads(v), items: self.items(&v["items"])?, facts: self.facts(v).into(), gone: strs(&v["gone"]), open: v["open"] == true, beyond: v["beyond"] == true }),
            "choice" => Shape::Choice { name: st(v, "name")?, wire: match v["wire"].as_str() { Some("name") => Wire::Name, Some("outer") => Wire::Outer, Some("beside") => Wire::Beside, Some("mode/value") => Wire::Tagged, _ => return Err("`wire`".into()) }, arms: self.arms(&v["arms"])?, gone: strs(&v["gone"]) },
            "named" => {
                let id = st(v, "id")?;
                self.met(&id);
                let core = KINDS.iter().find(|n| *n.0 == *id).map(|n| (n.1, Str::S(n.2)));
                let (admit, unit) = core.or_else(|| self.k.kinds.iter().find_map(|s| match s { Shape::Named { id: i, admit: Some(a), unit, .. } if *i == id => Some((*a, unit.clone())), _ => None })).map_or((None, Str::S("")), |(a, u)| (Some(a), u));
                Shape::Named { admit, id, unit, over: self.reference(&v["over"])? }
            }
            other => Shape::Unknown { kind: other.into(), doc: Arc::new(v.clone()) },
        })
    }
    fn facts(&self, v: &Value) -> Vec<Fact> {
        let mut out = vec![];
        for (part, limit) in [("view", false), ("limits", true)] { for (id, a) in v[part].as_object().into_iter().flatten() {
            let id = &id.split_once('#').filter(|(_, n)| limit && n.parse::<u8>().is_ok()).map_or(id.as_str(), |x| x.0).to_owned();
            self.met(id);
            out.push(Fact { word: CORE.iter().chain(self.k.words).find(|w| w.id == id && w.is_limit() == limit).map_or_else(|| Heard::Unknown { id: id.as_str().into(), limit }, |w| Heard::Known(w)), arg: lit(a) })
        } }
        out
    }
    fn arms(&self, v: &Value) -> R<Seq<Arm>> {
        Ok(arr(v).iter().map(|a| { let mut facts = self.facts(a); facts.extend(strange(a, &["arm", "label", "when", "items", "limits", "view", "was", "was_when"]));
            Ok(Arm { rust: st(a, "arm")?, key: st(a, "arm")?, label: a["label"].as_str().unwrap_or("").into(), when: a.get("when").map(read_cond), was: strs(&a["was"]), was_when: arr(&a["was_when"]).iter().map(read_cond).collect::<Vec<_>>().into(), facts: facts.into(), items: self.items(&a["items"])? }) }).collect::<R<Vec<_>>>()?.into())
    }
    fn items(&self, v: &Value) -> R<Seq<Item>> {
        Ok(arr(v).iter().map(|i| Ok(if i.get("cases").is_some() {
            let mut arms = self.arms(&i["arms"])?.to_vec();
            let odd = strange(i, &["cases", "name", "arms", "reads", "by", "gone"]);
            if !odd.is_empty() { for a in &mut arms { a.facts = a.facts.iter().cloned().chain(odd.iter().cloned()).collect::<Vec<_>>().into() } }
            Item::Cases { rust: st(i, "cases")?, by: read_by(i), shape: Ref::Own(Arc::new(Shape::Cases { name: st(i, "name")?, reads: read_reads(i), arms: arms.into(), gone: strs(&i["gone"]) })) }
        } else {
            let (key, t) = (st(i, "ask")?, &i["type"]);
            let inner = self.real(t);
            let reads_of = |t: &Value| match t["is"].as_str() { Some("record") => read_reads(t), Some("list" | "map") => read_reads(self.real(&t["of"])), _ => Seq::S(&[]) };
            let reads = if inner["wire"] == "beside" { arr(&inner["arms"]).iter().find_map(|a| a["items"].get(0)).map_or(Seq::S(&[]), |v| reads_of(self.real(&v["type"]))) } else { reads_of(inner) };
            let mut facts = self.facts(i);
            facts.extend(strange(i, &["ask", "name", "type", "absent", "outside", "empty", "also", "by", "limits", "view", "each", "from", "was"]));
            let absent = match &i["absent"] { Value::Null => Absent::Refused, Value::String(s) if s == "refused" => Absent::Refused, Value::String(s) if s == "null" => Absent::Null, Value::String(s) if s == "empty" => Absent::Empty, Value::String(s) if s == "keep" => Absent::Keep, a if a["arm"].is_string() => Absent::Fill(lit(a)), a if a.as_object().is_some_and(|m| m.len() == 1 && m.contains_key("is")) => Absent::Fill(lit(&a["is"])),
                other => { facts.push(Fact { word: Heard::Unknown { id: Str::S("absent"), limit: true }, arg: lit(other) }); Absent::Refused } };
            let outside = match &i["outside"] { Value::Null => Outside::Any, v if v == "data" => Outside::Data, v if v == "nothing" => Outside::Nothing, v => { facts.push(Fact { word: Heard::Unknown { id: Str::S("outside"), limit: true }, arg: lit(v) }); Outside::Nothing } };
            Item::Ask(Ask { rust: i["name"].as_str().map_or(key.clone(), Str::from), key, kind: self.kind(t), reads, absent, by: read_by(i), also: strs(&i["also"]), outside, empty: i["empty"] == true, facts: facts.into(), each: self.facts(&i["each"]).into(), shape: self.reference(t)?,
                was: arr(&i["was"]).iter().map(|w| match w { Value::String(s) if s == "ask" => Was::AbsentAsk, Value::String(s) if s == "nearest" => Was::Nearest, Value::String(s) if s == "beyond" => Was::BeyondAsk, w if w.get("map").is_some() => Was::Map(w["at"].as_str().unwrap_or("").into(), arr(&w["map"]).iter().map(|p| (lit(&p[0]), lit(&p[1]))).collect::<Vec<_>>().into()), w if w.get("absent").is_some() => Was::Absent(lit(&w["absent"])), w => Was::At(w["at"].as_str().unwrap_or("").into()) }).collect::<Vec<_>>().into(),
                from: i.get("from").map(|f| From_ { id: f["id"].as_str().unwrap_or("").into(), query: Ref::Const(Source_::NONE), by: read_by(f) }) })
        })).collect::<R<Vec<_>>>()?.into())
    }
}
fn read_reads(v: &Value) -> Reads { v["reads"].as_object().map(|m| m.iter().map(|(n, k)| (n.as_str().into(), kind(k))).collect::<Vec<_>>()).unwrap_or_default().into() }
fn kind(v: &Value) -> Kind { match v.as_str().unwrap_or("") { "text" => Kind::Text, "int" => Kind::Int, "float" => Kind::Float, "bool" => Kind::Bool, "json" => Kind::Json, "secret" => Kind::Secret, "use" => Kind::Use, "list" => Kind::List, "map" => Kind::Map, "record" => Kind::Record, "choice" => Kind::Choice, "file" => Kind::File, "loaded" => Kind::Loaded, _ => Kind::Unknown } }
fn read_by(v: &Value) -> Seq<(Str, Str)> { v["by"].as_object().map(|m| m.iter().map(|(a, b)| (a.as_str().into(), b.as_str().unwrap_or("").into())).collect::<Vec<_>>()).unwrap_or_default().into() }
/// An operator of a newer server is kept as it came; its answer is `Strange`.
fn read_cond(v: &Value) -> Cond {
    let odd = || Cond::Strange(v.to_string().as_str().into());
    let Some((op, a)) = v.as_object().filter(|m| m.len() == 1).and_then(|m| m.iter().next()) else { return odd() };
    let many = |v: &Value| arr(v).iter().map(read_cond).collect::<Vec<_>>().into();
    let op = match op.as_str() { "all" => return Cond::All(many(a)), "any" => return Cond::Any(many(a)), "not" => return Cond::Not(vec![read_cond(a)].into()), "is" if a.is_boolean() => return Cond::Is(a == true),
        "eq" => Op::Eq, "in" => Op::In, "lt" => Op::Lt, "le" => Op::Le, "gt" => Op::Gt, "ge" => Op::Ge, "given" => Op::Given, "empty" => Op::Empty, "contains" => Op::Contains, "matches" => Op::Matches, _ => return odd() };
    let Some(read) = a[0].as_str() else { return odd() };
    Cond::Test { read: read.into(), op, arg: lit(&a[1]) }
}
