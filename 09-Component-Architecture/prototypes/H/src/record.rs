//! What is stored: one record shape for nodes, triggers, saved connections and tools. `nebula-workflow`.
//! The rule: the address of a connection is made of Rust names only. A row and a nested call are records of their own, with their own sources.
use crate::json::Json;
use std::collections::{BTreeMap, BTreeSet};

/// The connection a person chose, and the component it was then. `of` lets an upgrade split one login into two without asking the database.
#[derive(Clone, Debug, PartialEq)]
pub struct Chosen { pub id: String, pub of: String }
/// One name of a `Pick`. After an import the name stays and only its connection is asked for.
#[derive(Clone, Debug, PartialEq)]
pub enum Member<P = Chosen> { Is(P), Open(String) }
#[derive(Clone, Debug, PartialEq)]
pub enum Source<P = Chosen> {
    // values, as in #1256; these may count into a plain list
    Expression { at: String, text: String },
    Reference { at: String, node: String, output: String },
    Model { at: String, about: String },                       // the model that calls this tool fills it
    // connections
    Use { at: String, pin: P },
    Open { at: String, hint: String },                         // to be chosen: after an import or a copy by a machine
    Scope { at: String, node: String, of: String },            // the live thing of the scope node around this one
    Pick { at: String, by: String, among: Vec<(String, Member<P>)> },  // a computed NAME out of a closed list that a person wrote
    // records inside
    Rows { at: String, rows: Vec<Row<P>> },
    Each { at: String, over: String, name: String, row: Box<Record<P>> }, // rows computed at run time from one template
    Call { at: String, call: Box<Call<P>> },
}
#[derive(Clone, Debug, PartialEq)]
pub struct Record<P = Chosen> { data: Json, sources: Vec<Source<P>> }
impl Default for Record { fn default() -> Self { Self { data: Json::obj([]), sources: vec![] } } }
#[derive(Clone, Debug, PartialEq)]
pub struct Row<P = Chosen> { pub name: String, pub record: Record<P> }
#[derive(Clone, Debug, PartialEq)]
pub struct Call<P = Chosen> { pub key: String, pub v: u32, pub record: Record<P> }

impl<P> Source<P> {
    pub fn at(&self) -> &str { match self { Self::Expression { at, .. } | Self::Reference { at, .. } | Self::Model { at, .. } | Self::Use { at, .. } | Self::Open { at, .. } | Self::Scope { at, .. } | Self::Pick { at, .. } | Self::Rows { at, .. } | Self::Each { at, .. } | Self::Call { at, .. } => at } }
    pub(crate) fn at_mut(&mut self) -> &mut String { match self { Self::Expression { at, .. } | Self::Reference { at, .. } | Self::Model { at, .. } | Self::Use { at, .. } | Self::Open { at, .. } | Self::Scope { at, .. } | Self::Pick { at, .. } | Self::Rows { at, .. } | Self::Each { at, .. } | Self::Call { at, .. } => at } }
    pub fn is_value(&self) -> bool { matches!(self, Self::Expression { .. } | Self::Reference { .. } | Self::Model { .. }) }
}
impl<P> Record<P> {
    /// The only way to make one. Every source has a place of its own that is `null`; only a value's address may count rows.
    pub fn new(data: Json, mut sources: Vec<Source<P>>) -> Result<Self, String> {
        sources.sort_by(|a, b| a.at().cmp(b.at()));
        let mut seen = BTreeSet::new();
        for s in &sources {
            if !s.at().starts_with('/') { return Err(format!("`{}` is no address", s.at())) }
            if !seen.insert(s.at()) { return Err(format!("{} has two sources", s.at())) }
            match data.at(s.at(), s.is_value()) { None => return Err(format!("no place {} for its source", s.at())), Some(Json::Null) => {} Some(_) => return Err(format!("{} has both a value and a source", s.at())) }
            if let Source::Rows { rows, at } = s { let mut names = BTreeSet::new();
                for r in rows { if r.name.is_empty() || !names.insert(&r.name) { return Err(format!("{at} has two rows named `{}`", r.name)) } } }
        }
        Ok(Self { data, sources })
    }
    pub fn data(&self) -> &Json { &self.data }
    pub fn sources(&self) -> &[Source<P>] { &self.sources }
    pub fn source(&self, at: &str) -> Option<&Source<P>> { self.sources.iter().find(|s| s.at() == at) }
    pub fn into_parts(self) -> (Json, Vec<Source<P>>) { (self.data, self.sources) }
    pub fn row(&self, list: &str, name: &str) -> Option<&Record<P>> { match self.source(list)? { Source::Rows { rows, .. } => rows.iter().find(|r| r.name == name).map(|r| &r.record), _ => None } }
}

// ───────── edits ─────────
pub enum Hop<'a> { Row(&'a str, &'a str), Call(&'a str) }
#[derive(Clone, Copy, PartialEq)]
pub enum By { Person, Machine }
/// Everything an editor or a model can say. No variant carries a connection: `connect` is a method of its own, with the right of a person.
pub enum Edit { Put(String, Json), Compute(String, String), Ask(String, String), AddRow(String, String, Json), EachRow { list: String, over: String, name: String, row: Json }, PickBy { at: String, by: String, names: Vec<String> }, AddCall(String, String, u32, Json), CopyRow(String, String, String), MoveRow(String, String, usize), RenameRow(String, String, String), RemoveRow(String, String) }
impl Record {
    fn inside<'a>(&'a mut self, way: &[Hop<'_>]) -> Result<&'a mut Record, String> {
        let Some((hop, rest)) = way.split_first() else { return Ok(self) };
        let next = match hop {
            Hop::Row(list, name) => self.sources.iter_mut().find_map(|s| match s { Source::Rows { at, rows } if at == list => rows.iter_mut().find(|r| r.name == *name).map(|r| &mut r.record), Source::Each { at, row, .. } if at == list && *name == "*" => Some(&mut **row), _ => None }),
            Hop::Call(at) => self.sources.iter_mut().find_map(|s| match s { Source::Call { at: a, call } if a == at => Some(&mut call.record), _ => None }),
        };
        next.ok_or("no such row or call")?.inside(rest)
    }
    fn change(&mut self, f: impl FnOnce(&mut Json, &mut Vec<Source>) -> Result<(), String>) -> Result<(), String> {
        let (mut data, mut sources) = self.clone().into_parts(); f(&mut data, &mut sources)?; *self = Self::new(data, sources)?; Ok(())
    }
    fn place(data: &mut Json, sources: &mut Vec<Source>, at: &str, v: Json) -> Result<(), String> {
        sources.retain(|s| s.at() != at && !s.at().starts_with(&format!("{at}/")));
        let (up, last) = at.rsplit_once('/').ok_or("no address")?;
        match data.at_mut(up) { Some(Json::Obj(o)) => { o.insert(last.into(), v); Ok(()) } Some(Json::List(l)) => { *last.parse::<usize>().ok().and_then(|i| l.get_mut(i)).ok_or("no such place")? = v; Ok(()) } _ => Err(format!("no place {at}")) }
    }
    pub fn edit(&mut self, way: &[Hop<'_>], edit: Edit, by: By) -> Result<(), String> {
        fn rows<'a>(s: &'a mut [Source], list: &str) -> Result<&'a mut Vec<Row>, String> { s.iter_mut().find_map(|s| match s { Source::Rows { at, rows } if at == list => Some(rows), _ => None }).ok_or_else(|| format!("{list} has no rows")) }
        fn pos(r: &[Row], n: &str) -> Result<usize, String> { r.iter().position(|r| r.name == n).ok_or_else(|| format!("no row `{n}`")) }
        self.inside(way)?.change(|data, sources| { match edit {
            Edit::Put(at, v) => Self::place(data, sources, &at, v)?,
            Edit::Compute(at, text) => { Self::place(data, sources, &at, Json::Null)?; sources.push(Source::Expression { at, text }) }
            Edit::Ask(at, about) => { Self::place(data, sources, &at, Json::Null)?; sources.push(Source::Model { at, about }) }
            Edit::AddRow(list, name, v) => { let new = Row { name, record: Record::new(v, vec![])? };
                match rows(sources, &list) { Ok(r) => r.push(new), Err(_) => { Self::place(data, sources, &list, Json::Null)?; sources.push(Source::Rows { at: list, rows: vec![new] }) } } }
            Edit::EachRow { list, over, name, row } => { Self::place(data, sources, &list, Json::Null)?; sources.push(Source::Each { at: list, over, name, row: Box::new(Record::new(row, vec![])?) }) }
            Edit::PickBy { at, by, names } => { Self::place(data, sources, &at, Json::Null)?; sources.push(Source::Pick { at, by, among: names.into_iter().map(|n| (n, Member::Open("new".into()))).collect() }) }
            Edit::AddCall(at, key, v, d) => { Self::place(data, sources, &at, Json::Null)?; sources.push(Source::Call { at, call: Box::new(Call { key, v, record: Record::new(d, vec![])? }) }) }
            Edit::CopyRow(list, from, to) => { let r = rows(sources, &list)?; let i = pos(r, &from)?; let mut record = r[i].record.clone(); if by == By::Machine { record.open("copied") } r.insert(i + 1, Row { name: to, record }) }
            Edit::MoveRow(list, name, to) => { let r = rows(sources, &list)?; let i = pos(r, &name)?; let row = r.remove(i); r.insert(to.min(r.len()), row) }
            Edit::RenameRow(list, name, to) => { let r = rows(sources, &list)?; let i = pos(r, &name)?; r[i].name = to }
            Edit::RemoveRow(list, name) => { let r = rows(sources, &list)?; let i = pos(r, &name)?; r.remove(i); }
        } Ok(()) })
    }
    /// A person chooses. The server checks before that this person may use `id`.
    pub fn connect(&mut self, way: &[Hop<'_>], at: &str, pin: Chosen) -> Result<(), String> {
        self.inside(way)?.change(|_, sources| {
            if let Some((at, name)) = at.split_once('=') { // one name of a pick
                let m = sources.iter_mut().find_map(|s| match s { Source::Pick { at: a, among, .. } if a == at => among.iter_mut().find(|m| m.0 == name), _ => None }).ok_or("no such name")?; m.1 = Member::Is(pin); return Ok(()) } sources.retain(|s| s.at() != at || s.is_value()); sources.push(Source::Use { at: at.into(), pin }); Ok(()) })
    }
    /// Every chosen connection becomes a question again: export, or a copy by a machine. Equal numbers mean one connection; the id does not leave.
    pub fn open(&mut self, why: &str) { let mut seen: Vec<String> = vec![]; self.pins(&mut |m| if let Member::Is(pin) = m { let n = seen.iter().position(|i| *i == pin.id).unwrap_or_else(|| { seen.push(pin.id.clone()); seen.len() - 1 }); *m = Member::Open(format!("{why}: {} #{}", pin.of, n + 1)) }) }
    /// The import: one answer for each question, wherever it stands. Returns what is still open.
    pub fn answer(&mut self, answers: &BTreeMap<String, Chosen>) -> Vec<String> { let mut left = BTreeSet::new(); self.pins(&mut |m| if let Member::Open(hint) = m { match answers.get(hint) { Some(pin) => *m = Member::Is(pin.clone()), None => { left.insert(hint.clone()); } } }); left.into_iter().collect() }
    fn pins(&mut self, f: &mut dyn FnMut(&mut Member)) {
        for s in &mut self.sources { match s {
            Source::Use { at, pin } => { let mut m = Member::Is(pin.clone()); f(&mut m); *s = Self::pinned(std::mem::take(at), m) }
            Source::Open { at, hint } => { let mut m = Member::Open(hint.clone()); f(&mut m); *s = Self::pinned(std::mem::take(at), m) }
            Source::Pick { among, .. } => among.iter_mut().for_each(|m| f(&mut m.1)),
            Source::Rows { rows, .. } => rows.iter_mut().for_each(|r| r.record.pins(f)), Source::Each { row, .. } => row.pins(f), Source::Call { call, .. } => call.record.pins(f), _ => {} } }
    }
    fn pinned(at: String, m: Member) -> Source { match m { Member::Is(pin) => Source::Use { at, pin }, Member::Open(hint) => Source::Open { at, hint } } }
}
impl<P> Record<P> {
    /// Every connection with the row and the place that has it: where-used, the diff before an activation, export.
    pub fn uses<'a>(&'a self, here: &str, out: &mut Vec<(String, &'a P)>) {
        for s in &self.sources { match s {
            Source::Use { at, pin } => out.push((format!("{here}{at}"), pin)), Source::Pick { at, among, .. } => for (n, p) in among { if let Member::Is(p) = p { out.push((format!("{here}{at}={n}"), p)) } },
            Source::Rows { at, rows } => for r in rows { r.record.uses(&format!("{here}{at}[{}]", r.name), out) }, Source::Each { at, row, .. } => row.uses(&format!("{here}{at}[*]"), out), Source::Call { at, call } => call.record.uses(&format!("{here}{at}"), out), _ => {} } }
    }
}

// ───────── JSON ─────────
fn keys(j: &Json, want: &[&str]) -> Result<(), String> { match j { Json::Obj(o) => match o.keys().find(|k| !want.contains(&k.as_str())) { None => Ok(()), Some(k) => Err(format!("unknown key `{k}`")) }, _ => Err("an object expected".into()) } }
fn text(j: &Json, k: &str) -> Result<String, String> { j.get(k).str().map(str::to_string).ok_or_else(|| format!("`{k}` is missing")) }
impl Chosen { fn read(j: &Json) -> Result<Self, String> { Ok(Self { id: text(j, "id")?, of: text(j, "of")? }) } }
impl Record {
    pub fn read(j: &Json) -> Result<Self, String> { keys(j, &["data", "sources", "name", "use", "v"])?; Self::new(j.get("data").clone(), j.get("sources").list().iter().map(Source::read).collect::<Result<_, _>>()?) }
    pub fn write(&self) -> BTreeMap<String, Json> { BTreeMap::from([("data".into(), self.data.clone()), ("sources".into(), Json::List(self.sources.iter().map(Source::write).collect()))]) }
}
impl Call {
    /// A row of main 0.47: `config` / `parameters.data` beside `credential_bindings` / `slot_bindings`. `of` looks the kind of a connection up, once.
    pub fn from_main(key: &str, data: Json, slots: &Json, of: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let (Json::Obj(mut data), Json::Obj(slots)) = (data, slots) else { return Err("two objects expected".into()) }; let mut sources = vec![];
        for (slot, id) in slots { let id = id.str().or(id.get("id").str()).ok_or("a slot without an id")?; if data.insert(slot.clone(), Json::Null).is_some() { return Err(format!("`{slot}` is a value and a slot")) }
            sources.push(Source::Use { at: format!("/{slot}"), pin: Chosen { id: id.into(), of: of(id).ok_or_else(|| format!("no connection {id}"))? } }) }
        Ok(Self { key: key.into(), v: 1, record: Record::new(Json::Obj(data), sources)? })
    }
    pub fn read(j: &Json) -> Result<Self, String> { keys(j, &["use", "v", "data", "sources"])?; Ok(Self { key: text(j, "use")?, v: if let Json::Num(n) = j.get("v") { u32::try_from(*n).map_err(|e| e.to_string())? } else { return Err("`v` is missing".into()) }, record: Record::read(j)? }) }
    pub fn parse(t: &str) -> Result<Self, String> { Self::read(&Json::parse(t)?) }
    pub fn write(&self) -> Json { let mut o = self.record.write(); o.insert("use".into(), self.key.as_str().into()); o.insert("v".into(), Json::Num(self.v.into())); Json::Obj(o) }
}
impl Source {
    fn read(j: &Json) -> Result<Self, String> {
        let at = text(j, "path")?;
        Ok(match text(j, "kind")?.as_str() {
            "expression" => { keys(j, &["kind", "path", "text"])?; Self::Expression { at, text: text(j, "text")? } }
            "reference" => { keys(j, &["kind", "path", "node", "output"])?; Self::Reference { at, node: text(j, "node")?, output: text(j, "output")? } }
            "model" => { keys(j, &["kind", "path", "about"])?; Self::Model { at, about: text(j, "about")? } }
            "use" => { keys(j, &["kind", "path", "id", "of"])?; Self::Use { at, pin: Chosen::read(j)? } }
            "open" => { keys(j, &["kind", "path", "hint"])?; Self::Open { at, hint: text(j, "hint")? } }
            "scope" => { keys(j, &["kind", "path", "node", "of"])?; Self::Scope { at, node: text(j, "node")?, of: text(j, "of")? } }
            "pick" => { keys(j, &["kind", "path", "by", "among"])?; let Json::Obj(a) = j.get("among") else { return Err("`among` is missing".into()) };
                Self::Pick { at, by: text(j, "by")?, among: a.iter().map(|(k, v)| Ok((k.clone(), if let Some(h) = v.get("open").str() { Member::Open(h.into()) } else { Member::Is(Chosen::read(v)?) }))).collect::<Result<_, String>>()? } }
            "rows" => { keys(j, &["kind", "path", "rows"])?; Self::Rows { at, rows: j.get("rows").list().iter().map(|r| { keys(r, &["name", "data", "sources"])?; Ok(Row { name: text(r, "name")?, record: Record::read(r)? }) }).collect::<Result<_, String>>()? } }
            "each" => { keys(j, &["kind", "path", "over", "name", "row"])?; Self::Each { at, over: text(j, "over")?, name: text(j, "name")?, row: Box::new(Record::read(j.get("row"))?) } }
            "call" => { keys(j, &["kind", "path", "call"])?; Self::Call { at, call: Box::new(Call::read(j.get("call"))?) } }
            k => return Err(format!("no source kind `{k}`")),
        })
    }
    fn write(&self) -> Json {
        let o = |kind: &str, at: &str, more: Vec<(&str, Json)>| { let mut m = BTreeMap::from([("kind".to_string(), Json::from(kind)), ("path".to_string(), Json::from(at))]); m.extend(more.into_iter().map(|(k, v)| (k.to_string(), v))); Json::Obj(m) };
        let pin = |p: &Chosen| vec![("id", Json::from(p.id.as_str())), ("of", Json::from(p.of.as_str()))];
        match self {
            Self::Expression { at, text } => o("expression", at, vec![("text", text.as_str().into())]), Self::Reference { at, node, output } => o("reference", at, vec![("node", node.as_str().into()), ("output", output.as_str().into())]),
            Self::Model { at, about } => o("model", at, vec![("about", about.as_str().into())]), Self::Use { at, pin: p } => o("use", at, pin(p)), Self::Open { at, hint } => o("open", at, vec![("hint", hint.as_str().into())]),
            Self::Scope { at, node, of } => o("scope", at, vec![("node", node.as_str().into()), ("of", of.as_str().into())]),
            Self::Pick { at, by, among } => o("pick", at, vec![("by", by.as_str().into()), ("among", Json::Obj(among.iter().map(|(n, p)| (n.clone(), match p { Member::Is(p) => Json::Obj(pin(p).into_iter().map(|(k, v)| (k.to_string(), v)).collect()), Member::Open(h) => Json::obj([("open", h.as_str().into())]) })).collect()))]),
            Self::Rows { at, rows } => o("rows", at, vec![("rows", Json::List(rows.iter().map(|r| { let mut m = r.record.write(); m.insert("name".into(), r.name.as_str().into()); Json::Obj(m) }).collect()))]),
            Self::Each { at, over, name, row } => o("each", at, vec![("over", over.as_str().into()), ("name", name.as_str().into()), ("row", Json::Obj(row.write()))]),
            Self::Call { at, call } => o("call", at, vec![("call", call.write())]),
        }
    }
}
