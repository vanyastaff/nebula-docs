//! Checked values, and the types the core brings.
use crate::{kinds::{Dec, File}, table::*};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::{collections::{BTreeMap, BTreeSet}, fmt, marker::PhantomData, sync::{Arc, atomic::{AtomicBool, Ordering::Relaxed}}};

/// Text that nothing prints. Read by `reveal` only; overwritten when dropped.
#[derive(Clone, PartialEq)]
pub struct Secret(String);
impl Secret { pub fn new(s: String) -> Secret { Secret(s) } pub fn reveal(&self) -> &str { &self.0 } }
impl fmt::Debug for Secret { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("[secret]") } }
impl Drop for Secret { fn drop(&mut self) { // the real crate uses `zeroize`
    let mut b = std::mem::take(&mut self.0).into_bytes(); b.fill(0); std::hint::black_box(&b); } }

/// What the walk made of a value. No `Serialize`: a checked value goes to the code, not back to a file.
#[derive(Debug, Clone)]
pub enum Node {
    Null, Keep, /** a source fills it later */ Wait,
    Bool(bool), Int(i128), Float(f64), Text(String), Json { value: Value, waits: bool }, Secret(Secret), Use { id: String },
    List(Vec<Node>), Map(BTreeMap<String, Node>), Record(Fields), Choice { arm: Str, fields: Fields }, /** an update empties the field */ Clear, /** an update writes it */ Set(Box<Node>),
    /** a value of a kind that has an order */ Ranked { rank: Dec, of: Box<Node> }, File(File), Loaded { of: Map<String, Value>, waits: bool, seen: String },
}
#[derive(Debug, Clone, Default)]
pub struct Fields { pub(crate) of: BTreeMap<String, Node>, /** the names in `of` that are computed groups and no fields */ pub(crate) computed: BTreeSet<String>, pub(crate) rest: Map<String, Value>, /** what a rule may read, and whether it read more */ pub(crate) named: Option<(BTreeSet<String>, Arc<AtomicBool>)> }
/// The table and the hand-written `take` of a kind disagree. An error of the program, told and not a panic.
#[derive(Debug, Clone, PartialEq)]
pub struct Defect(pub String);

impl Node {
    pub fn waits(&self) -> bool {
        match self {
            Node::Wait | Node::Json { waits: true, .. } | Node::Loaded { waits: true, .. } => true,
            Node::List(l) => l.iter().any(Node::waits), Node::Map(m) => m.values().any(Node::waits),
            Node::Record(f) | Node::Choice { fields: f, .. } => f.of.values().any(Node::waits), Node::Set(n) => n.waits(),
            _ => false,
        }
    }
    fn wrong<T>(self, want: &str) -> Result<T, Defect> { Err(Defect(format!("{want} was expected"))) }
    /// Without its rank.
    pub fn bare(&self) -> &Node { match self { Node::Ranked { of, .. } => of, Node::Set(n) => n.bare(), n => n } }
    pub fn text(self) -> Result<String, Defect> { match self { Node::Text(s) => Ok(s), Node::Ranked { of, .. } => of.text(), n => n.wrong("text") } }
    pub fn record(self) -> Result<Fields, Defect> { match self { Node::Record(f) => Ok(f), n => n.wrong("a record") } }
    pub fn choice(self) -> Result<(Str, Fields), Defect> { match self { Node::Choice { arm, fields } => Ok((arm, fields)), n => n.wrong("a choice") } }
}
impl Fields {
    /// The field stored under `key`, also through a computed arm. `Wait` while its arm is open, `None` if it does not apply.
    pub fn get(&self, key: &str) -> Option<&Node> {
        if let Some((names, more)) = &self.named && !names.contains(key) { more.store(true, Relaxed); return None }
        if let Some(n) = self.of.get(key).filter(|_| !self.computed.contains(key)) { return Some(n) }
        let mut open = None;
        for c in &self.computed { match self.of.get(c) { Some(Node::Choice { fields, .. }) => if let Some(n) = fields.get(key) { return Some(n) }, Some(Node::Wait) => open = Some(&Node::Wait), _ => {} } }
        open
    }
    pub fn all(&self) -> impl Iterator<Item = (&String, &Node)> { self.of.iter() }
    /// The same fields for a rule that has named `names`: it finds nothing else, and asking for more is remembered.
    pub(crate) fn only_named(&self, names: BTreeSet<String>) -> (Fields, Arc<AtomicBool>) {
        let more = Arc::new(AtomicBool::new(false));
        let of = names.iter().filter_map(|k| Some((k.clone(), self.get(k)?.clone()))).collect();
        (Fields { of, named: Some((names, more.clone())), ..Fields::default() }, more)
    }
    pub fn take<T: Form>(&mut self, key: &str) -> Result<T, Defect> {
        T::take(self.of.remove(key).ok_or_else(|| Defect(format!("`{key}` is missing")))?).map_err(|e| Defect(format!("{key}: {}", e.0)))
    }
    /// A field with `#[when(..)]`.
    pub fn only<T: Form>(&mut self, case: &str, key: &str) -> Result<Option<T>, Defect> {
        let (arm, mut f) = self.of.remove(case).ok_or_else(|| Defect(format!("`{case}` is missing")))?.choice()?;
        if *arm == *"yes" { f.take(key).map(Some) } else { Ok(None) }
    }
    /// A field with `#[flat]`.
    pub fn flat<T: FormRecord>(&mut self, name: &str) -> Result<T, Defect> { T::take_fields(&mut self.of.remove(name).ok_or_else(|| Defect(format!("`{name}` is missing")))?.choice()?.1) }
    pub fn rest(&mut self) -> Map<String, Value> { std::mem::take(&mut self.rest) }
}

macro_rules! leaf { ($($t:ty: $kind:ident, $shape:expr, $absent:expr, $n:pat => $e:expr;)*) => { $(impl Form for $t {
    const KIND: Kind = Kind::$kind; const ABSENT: Absent = $absent; const SHAPE: &'static Shape = &$shape;
    fn take(n: Node) -> Result<Self, Defect> { match n { $n => $e, n => n.wrong(stringify!($t)) } }
})* } }
macro_rules! ints { ($($t:ty)*) => { leaf! { $($t: Int, Shape::Int { lo: <$t>::MIN as i128, hi: <$t>::MAX as i128 }, Absent::Refused, Node::Int(i) => <$t>::try_from(i).map_err(|_| Defect("a number is out of range".into()));)* } } }
ints! { u8 u16 u32 u64 i32 i64 }
leaf! {
    String: Text, Shape::Text, Absent::Refused, Node::Text(s) => Ok(s);
    bool: Bool, Shape::Bool, Absent::Fill(Lit::Bool(false)), Node::Bool(b) => Ok(b);
    f64: Float, Shape::Float, Absent::Refused, Node::Float(f) => Ok(f);
    Value: Json, Shape::Json, Absent::Refused, Node::Json { value, waits: false } => Ok(value);
    Secret: Secret, Shape::Secret, Absent::Refused, Node::Secret(s) => Ok(s);
}
impl<T: Form> Form for Vec<T> {
    const KIND: Kind = Kind::List; const READS: &'static [(Str, Kind)] = T::READS; const ABSENT: Absent = Absent::Empty;
    const SHAPE: &'static Shape = &Shape::List { of: Ref::Fn(T::shape), row: Row1 { name: Str::S(T::NAME), kind: T::KIND } };
    fn take(n: Node) -> Result<Self, Defect> { match n { Node::List(l) => l.into_iter().map(T::take).collect(), n => n.wrong("a list") } }
}
impl<T: Form> Form for BTreeMap<String, T> {
    const KIND: Kind = Kind::Map; const READS: &'static [(Str, Kind)] = T::READS; const ABSENT: Absent = Absent::Empty;
    const SHAPE: &'static Shape = &Shape::Map { of: Ref::Fn(T::shape), row: Row1 { name: Str::S(T::NAME), kind: T::KIND } };
    fn take(n: Node) -> Result<Self, Defect> { match n { Node::Map(m) => m.into_iter().map(|(k, v)| Ok((k, T::take(v)?))).collect(), n => n.wrong("a dictionary") } }
}
impl<T: Form> Form for Option<T> {
    const KIND: Kind = T::KIND; const NAME: &'static str = T::NAME; const READS: &'static [(Str, Kind)] = T::READS; const ABSENT: Absent = Absent::Null;
    const SHAPE: &'static Shape = T::SHAPE; const REF: Ref = T::REF;
    fn shape() -> &'static Shape { T::shape() }
    fn take(n: Node) -> Result<Self, Defect> { match n { Node::Null => Ok(None), n => T::take(n).map(Some) } }
}
impl<T: Form> Form for Box<T> {
    const KIND: Kind = T::KIND; const NAME: &'static str = T::NAME; const READS: &'static [(Str, Kind)] = T::READS; const ABSENT: Absent = T::ABSENT;
    const SHAPE: &'static Shape = T::SHAPE; const REF: Ref = Ref::Fn(T::shape);
    fn shape() -> &'static Shape { T::shape() }
    fn take(n: Node) -> Result<Self, Defect> { T::take(n).map(Box::new) }
}
macro_rules! give { ($($t:ty)*) => { $(impl Give for $t { fn give(&self) -> Value { serde_json::json!(self) } })* } }
give! { String bool u8 u16 u32 u64 i32 i64 f64 Value }
impl<T: Give> Give for Vec<T> { fn give(&self) -> Value { self.iter().map(Give::give).collect() } }
impl<T: Give> Give for Option<T> { fn give(&self) -> Value { self.as_ref().map_or(Value::Null, Give::give) } }
impl<T: Give> Give for BTreeMap<String, T> { fn give(&self) -> Value { Value::Object(self.iter().map(|(k, v)| (k.clone(), v.give())).collect()) } }
/// Keep what is there, clear it, or set it.
#[derive(Debug, Clone, PartialEq)]
pub enum Patch<T> { Keep, Clear, Set(T) }
/// An update is a choice like any other: `{"mode": "clear"}`, `{"mode": "set", "value": ..}`; left out, the field is kept. `null` is no answer.
impl<T: Form> Patch<T> {
    const VALUE: &'static [Item] = &[Item::Ask(Ask { rust: Str::S("value"), key: Str::S("value"), kind: T::KIND, shape: T::REF, absent: Absent::Refused, reads: Seq::S(T::READS), by: Seq::S(&[]), also: Seq::S(&[]), was: Seq::S(&[]), outside: Outside::Any, empty: false, facts: Seq::S(&[]), each: Seq::S(&[]), from: None })];
    const ARMS: &'static [Arm] = &[
        Arm { rust: Str::S("Clear"), key: Str::S("clear"), label: Str::S("Clear"), when: None, was: Seq::S(&[]), was_when: Seq::S(&[]), facts: Seq::S(&[]), items: Seq::S(&[]) },
        Arm { rust: Str::S("Set"), key: Str::S("set"), label: Str::S("Set"), when: None, was: Seq::S(&[]), was_when: Seq::S(&[]), facts: Seq::S(&[]), items: Seq::S(Self::VALUE) }];
}
impl<T: Form> Form for Patch<T> {
    const KIND: Kind = Kind::Choice; const NAME: &'static str = "patch"; const READS: &'static [(Str, Kind)] = T::READS; const ABSENT: Absent = Absent::Keep;
    const SHAPE: &'static Shape = &Shape::Choice { name: Str::S("patch"), wire: Wire::Beside, arms: Seq::S(Self::ARMS), gone: Seq::S(&[]) };
    fn take(n: Node) -> Result<Self, Defect> { match n { Node::Keep => Ok(Patch::Keep), Node::Clear => Ok(Patch::Clear), Node::Set(n) => T::take(*n).map(Patch::Set), n => n.wrong("an update") } }
}
/// The stored document after an update: kept, cleared or replaced field by field, sources included. It is a draft and no value, because rules
/// and conditions of the whole have to be judged again. (From entrant B: an update returns a draft.)
pub fn over(stored: &Draft, edit: &Draft) -> Draft {
    let mut new = stored.clone();
    let (Some(to), Some(from)) = (new.data.as_object_mut(), edit.data.as_object()) else { return new };
    for (k, v) in from {
        let at = format!("/{}", crate::walk::esc(k));
        match v.get("mode").and_then(Value::as_str) {
            Some("clear") => { to.remove(k); }
            Some("set") => { to.insert(k.clone(), v.get("value").cloned().unwrap_or(Value::Null)); }
            _ => { to.insert(k.clone(), v.clone()); } // no answer of an update: the check of the whole refuses it there
        }
        new.sources.retain(|s| s.path() != at && !crate::walk::below(s.path(), &at));
        let inner = format!("{at}/value");
        for s in edit.sources.iter().filter(|s| s.path() == inner || crate::walk::below(s.path(), &inner)) { let mut s = s.clone(); *s.path_mut() = format!("{at}{}", &s.path()[inner.len()..]); new.sources.push(s) }
    }
    new
}
/// No questions: a trigger without settings, an action without input. `null` and `{}` are the same nothing.
impl Form for () {
    const KIND: Kind = Kind::Record; const NAME: &'static str = "nothing";
    const SHAPE: &'static Shape = { static TABLE: Shape = Shape::Record(Record { name: Str::S("nothing"), reads: Seq::S(&[]), items: Seq::S(&[]), facts: Seq::S(&[]), gone: Seq::S(&[]), open: false, beyond: false }); &TABLE };
    fn take(n: Node) -> Result<Self, Defect> { n.record().map(|_| ()) }
}
impl Give for () { fn give(&self) -> Value { Value::Null } }
/// A type of saved component: a connection, a login.
pub trait Component: 'static { const KEY: &'static str; }
/// A saved component that somebody chose. Only a source of kind `use` makes one, never data.
pub struct Use<C> { pub id: String, of: PhantomData<fn() -> C> }
impl<C: Component> fmt::Debug for Use<C> { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "Use({} {:?})", C::KEY, self.id) } }
impl<C: Component> Form for Use<C> {
    const KIND: Kind = Kind::Use; const SHAPE: &'static Shape = &Shape::Use(Str::S(C::KEY));
    fn take(n: Node) -> Result<Self, Defect> { match n { Node::Use { id } => Ok(Use { id, of: PhantomData }), n => n.wrong("a component") } }
}

/// A stored document: plain data, and by address where the rest comes from.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Draft {
    /// The number is for people.
    #[serde(default = "one", skip_serializing_if = "is_one")] pub release: u32,
    /// The name of the form's content: which form this answers. A number can come back with another meaning, this cannot. (From entrant C.)
    #[serde(default, skip_serializing_if = "Option::is_none")] pub form: Option<String>,
    #[serde(default, deserialize_with = "strict")] pub data: Value,
    #[serde(default, skip_serializing_if = "Vec::is_empty")] pub sources: Vec<Source>,
    /// By address: the loaded fields as they were when the person filled them in.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")] pub seen: BTreeMap<String, Value>,
}
/// JSON where a key given twice is refused. `serde_json::Value` keeps the last one in silence.
pub fn read_json(text: &str) -> Result<Value, String> { let mut d = serde_json::Deserializer::from_str(text); let v = strict(&mut d).map_err(|e| e.to_string())?; d.end().map_err(|e| e.to_string())?; Ok(v) }
fn strict<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Value, D::Error> { Once::deserialize(d).map(|o| o.0) }
struct Once(Value);
impl<'de> Deserialize<'de> for Once { fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Once, D::Error> { d.deserialize_any(OnceVisitor).map(Once) } }
struct OnceVisitor;
impl<'de> serde::de::Visitor<'de> for OnceVisitor {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("JSON") }
    fn visit_unit<E>(self) -> Result<Value, E> { Ok(Value::Null) }
    fn visit_bool<E>(self, b: bool) -> Result<Value, E> { Ok(b.into()) }
    fn visit_i64<E>(self, n: i64) -> Result<Value, E> { Ok(n.into()) }
    fn visit_u64<E>(self, n: u64) -> Result<Value, E> { Ok(n.into()) }
    fn visit_f64<E>(self, n: f64) -> Result<Value, E> { Ok(n.into()) }
    fn visit_str<E>(self, s: &str) -> Result<Value, E> { Ok(s.into()) }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> { let mut l = vec![]; while let Some(Once(v)) = a.next_element()? { l.push(v) } Ok(l.into()) }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        let mut m = Map::new();
        while let Some(k) = a.next_key::<String>()? { let Once(v) = a.next_value()?; if m.contains_key(&k) { return Err(serde::de::Error::custom(format!("the key `{k}` is given twice"))) } m.insert(k, v); }
        Ok(m.into())
    }
}
fn one() -> u32 { 1 }
fn is_one(n: &u32) -> bool { *n == 1 }
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Source {
    /// `then`: the result still has the older spelling; what it means now. (From entrant C, "expression with `then`".)
    Expression { path: String, text: String, #[serde(default, skip_serializing_if = "Vec::is_empty")] then: Vec<(Value, Value)> },
    Template { path: String, text: String },
    Reference { path: String, node: String, output: String },
    Use { path: String, id: String, of: String },
}
impl Source {
    /// A program computes; a reference only hands data over.
    pub fn is_program(&self) -> bool { matches!(self, Source::Expression { .. } | Source::Template { .. }) }
    pub fn path(&self) -> &str { match self { Source::Expression { path, .. } | Source::Template { path, .. } | Source::Reference { path, .. } | Source::Use { path, .. } => path } }
    pub(crate) fn path_mut(&mut self) -> &mut String { match self { Source::Expression { path, .. } | Source::Template { path, .. } | Source::Reference { path, .. } | Source::Use { path, .. } => path } }
}
impl Draft {
    pub fn new(data: Value) -> Draft { Draft::at(1, data) }
    pub fn at(release: u32, data: Value) -> Draft { Draft { release, form: None, data, sources: vec![], seen: BTreeMap::new() } }
    pub fn expression(mut self, path: &str, text: &str) -> Draft { self.sources.push(Source::Expression { path: path.into(), text: text.into(), then: vec![] }); self }
    /// Data of another node.
    pub fn reference(mut self, path: &str, node: &str, output: &str) -> Draft { self.sources.push(Source::Reference { path: path.into(), node: node.into(), output: output.into() }); self }
    pub fn using(mut self, path: &str, id: &str, of: &str) -> Draft { self.sources.push(Source::Use { path: path.into(), id: id.into(), of: of.into() }); self }
}
