//! The table: const data for Rust types, shared data for forms made at run time. One model, no Rust layout in it.
use crate::{kinds::Dec, node::{Defect, Node}};
use serde_json::Value;
use std::{fmt, ops::Deref, sync::{Arc, OnceLock}};

#[derive(Clone)]
pub enum Str { S(&'static str), O(Arc<str>) }
#[derive(Clone)]
pub enum Seq<T: 'static> { S(&'static [T]), O(Arc<[T]>) }
/// By value a child is a `Const`, which rustc can read to the bottom; behind a `Vec`, a map or a `Box` it is a `Fn`,
/// so a type may hold itself. Rust's own layout rule (no type holds itself by value) makes the `Const` part finite.
#[derive(Clone)]
pub enum Ref { Const(&'static Shape), Fn(fn() -> &'static Shape), Own(Arc<Shape>), /** a form read from a document that holds itself */ Late(Arc<OnceLock<Shape>>) }

impl Deref for Str { type Target = str; fn deref(&self) -> &str { match self { Str::S(s) => s, Str::O(s) => s } } }
impl<T> Deref for Seq<T> { type Target = [T]; fn deref(&self) -> &[T] { match self { Seq::S(s) => s, Seq::O(s) => s } } }
impl Deref for Ref { type Target = Shape; fn deref(&self) -> &Shape { match self { Ref::Const(s) => s, Ref::Fn(f) => f(), Ref::Own(s) => s, Ref::Late(s) => s.get_or_init(|| Shape::Unknown { kind: Str::S("ref"), doc: Arc::new(Value::Null) }) } } }
impl fmt::Debug for Str { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { (**self).fmt(f) } }
impl fmt::Display for Str { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self) } }
impl<T: fmt::Debug> fmt::Debug for Seq<T> { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { (**self).fmt(f) } }
impl PartialEq for Str { fn eq(&self, o: &Str) -> bool { **self == **o } }
impl<T: PartialEq> PartialEq for Seq<T> { fn eq(&self, o: &Self) -> bool { **self == **o } }
impl From<&str> for Str { fn from(s: &str) -> Str { Str::O(s.into()) } }
impl<T> From<Vec<T>> for Seq<T> { fn from(v: Vec<T>) -> Self { Seq::O(v.into()) } }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind { Text, Int, Float, Bool, Json, Secret, Use, List, Map, Record, Choice, Cases, Unknown, File, Loaded, /* rows of the lock only: */ Arm, Again, Case }

/// A place where a type stands. Adding a shape breaks every `match` below that has no `_`.
#[derive(Clone)]
pub enum Shape {
    Text, Bool, Json, Secret, Float,
    Int { lo: i128, hi: i128 },
    /// A saved component of this type.
    Use(Str),
    List { of: Ref, row: Row1 },
    Map { of: Ref, row: Row1 },
    Record(Record),
    /// The person picks the arm.
    Choice { name: Str, wire: Wire, arms: Seq<Arm>, gone: Seq<Str> },
    /// The neighbours pick the arm. Stands only in an `Item::Cases`.
    Cases { name: Str, reads: Reads, arms: Seq<Arm>, gone: Seq<Str> },
    /// A stranger's kind over a known shape. Without `admit` this process cannot check it.
    /// `unit`: what its values are ordered by (`"day"`, `"number"`); empty = they have no order. Two fields compare only within one unit.
    Named { id: Str, over: Ref, unit: Str, admit: Option<Admit> },
    /// A file: a link, or a small one inside the document. See `File`.
    File,
    /// A record whose fields a source names at run time. The document keeps the shape that was seen when it was filled in.
    Loaded,
    /// Read from a document of a newer server; kept as it came.
    Unknown { kind: Str, doc: Arc<Value> },
}
/// What a parent may know of the rows without looking into them.
#[derive(Debug, Clone, PartialEq)]
pub struct Row1 { pub name: Str, pub kind: Kind }
#[derive(Clone)]
pub struct Record { pub name: Str, pub reads: Reads, pub items: Seq<Item>, pub facts: Seq<Fact>, pub gone: Seq<Str>, pub open: bool, /** the author has seen that a rule between the fields is newer than some documents */ pub beyond: bool }
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Wire { /** `"get"`: no arm has fields */ Name, /** `{"mode": "json", "value": {..}}` */ Tagged, /** `{"json": {..}}` */ Outer, /** `{"mode": "set", "value": ..}`: the fields stand beside the mode. Only `Patch` is written so. */ Beside }
/// What may come to a place from outside of the document. A parent's ban holds for all below it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Outside { /** a program (an expression, a template) or data of another node */ Any, /** `literal`: data, and no program */ Data, /** `fixed`: only what stands in the document */ Nothing }
pub type Reads = Seq<(Str, Kind)>;
/// Refuses, or says where the value stands in the order of its unit.
pub type Admit = fn(&Node) -> Result<Option<Dec>, Refusal>;
#[derive(Debug, Clone, PartialEq)]
pub struct Refusal { pub code: Str, pub args: Lit }

#[derive(Debug, Clone)]
pub enum Item { Ask(Ask), Cases { rust: Str, by: Seq<(Str, Str)>, shape: Ref } }
#[derive(Debug, Clone)]
pub struct Ask {
    pub rust: Str, pub key: Str, pub kind: Kind, pub shape: Ref, pub absent: Absent,
    pub reads: Reads, pub by: Seq<(Str, Str)>, pub also: Seq<Str>, pub was: Seq<Was>,
    pub outside: Outside, /** `""` is an answer of a required text or secret */ pub empty: bool, pub facts: Seq<Fact>, pub each: Seq<Fact>, pub from: Option<From_>,
}
/// Who can list the values (or the fields) of a place. What it needs is a record of its own, filled from the neighbours by name: `by(sheet = spreadsheet)`.
#[derive(Debug, Clone)]
pub struct From_ { pub id: Str, pub query: Ref, pub by: Seq<(Str, Str)> }
#[derive(Debug, Clone, PartialEq)]
pub enum Absent { Refused, Null, Empty, Keep, Fill(Lit) }
#[derive(Debug, Clone, PartialEq)]
pub enum Lit { Null, Bool(bool), Int(i128), Dec(Dec), Text(Str), List(Seq<Lit>), /** an arm by its key */ Arm(Str) }
#[derive(Debug, Clone)]
pub struct Arm { pub rust: Str, pub key: Str, pub label: Str, pub when: Option<Cond>, pub was: Seq<Str>, /** rules of older releases that the author has seen to differ */ pub was_when: Seq<Cond>, pub facts: Seq<Fact>, pub items: Seq<Item> }

#[derive(Debug, Clone, PartialEq)]
pub enum Cond { Test { read: Str, op: Op, arg: Lit }, All(Seq<Cond>), Any(Seq<Cond>), Not(Seq<Cond>), /** always, never */ Is(bool), /** from a newer server: nobody here can judge it */ Strange(Str) }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op { Eq, In, Lt, Le, Gt, Ge, Given, Empty, Contains, Matches }

/// What stood for this field in an earlier release. Which release: the lock knows.
#[derive(Debug, Clone, PartialEq)]
pub enum Was { At(Str), Map(Str, Seq<(Lit, Lit)>), Absent(Lit), AbsentAsk, Nearest, BeyondAsk }

/// One fact about a place: a word with a value.
#[derive(Clone)]
pub struct Fact { pub word: Heard, pub arg: Lit }
#[derive(Clone)]
pub enum Heard { Known(&'static Word), Unknown { id: Str, limit: bool } }
/// A word says which kinds it fits and what it is for. The fields are closed: the id of a stranger's word names its owner and the version
/// of its meaning (`acme.iban@1`), so nobody can take an id of the core, and a new meaning is a new id.
pub struct Word { pub(crate) id: &'static str, pub(crate) fits: &'static [Kind], pub(crate) class: Class }
pub(crate) enum Class { /** refuses values */ Limit(Laws), /** only the editor looks at it; a client that does not know it goes on without */ View }
/// What a limit has to answer. Leaving one out is E0063.
pub struct Laws {
    /// `None` = cannot tell. That is a refusal, unless something waits.
    pub test: fn(&Lit, &Node) -> Option<bool>,
    /// `implies(a, b)`: whatever passes `a` passes `b`.
    pub implies: fn(&Lit, &Lit) -> bool,
    pub schema: fn(&Lit, Kind) -> Option<Value>,
    /// Whether these arguments mean anything.
    pub args: fn(&Lit) -> bool,
}
impl Word {
    pub const fn limit(id: &'static str, fits: &'static [Kind], laws: Laws) -> Word { crate::consts::owned_id(id); Word { id, fits, class: Class::Limit(laws) } }
    pub const fn view(id: &'static str) -> Word { crate::consts::owned_id(id); Word { id, fits: &[], class: Class::View } }
    pub fn id(&self) -> &'static str { self.id }
    pub(crate) const fn is_limit(&self) -> bool { matches!(self.class, Class::Limit(_)) }
}
impl Fact {
    pub fn id(&self) -> &str { match &self.word { Heard::Known(w) => w.id, Heard::Unknown { id, .. } => id } }
    pub fn is_limit(&self) -> bool { match &self.word { Heard::Known(w) => w.is_limit(), Heard::Unknown { limit, .. } => *limit } }
}
impl fmt::Debug for Fact { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{}={:?}", self.id(), self.arg) } }
impl fmt::Debug for Ref { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{}", self.title()) } }
impl Shape {
    pub fn title(&self) -> &str {
        match self {
            Shape::Text => "text", Shape::Bool => "bool", Shape::Json => "json", Shape::Secret => "secret", Shape::Float => "float", Shape::Int { .. } => "int",
            Shape::Use(_) => "use", Shape::List { .. } => "list", Shape::Map { .. } => "map", Shape::Record(r) => &r.name,
            Shape::Choice { name, .. } | Shape::Cases { name, .. } => name, Shape::Named { id, .. } => id, Shape::Unknown { kind, .. } => kind, Shape::File => "file", Shape::Loaded => "loaded",
        }
    }
}

/// A Rust type that can stand in a form.
#[diagnostic::on_unimplemented(message = "`{Self}` cannot stand in a form", note = "put `#[form]` on the type, or use `Json`, `Secret`, `Use<..>`")]
pub trait Form: Sized + 'static {
    const KIND: Kind;
    const NAME: &'static str = "";
    const READS: &'static [(Str, Kind)] = &[];
    const ABSENT: Absent = Absent::Refused;
    /// For a record or a choice: a reference to one `static`. A type is known by this address, and a constant has another one in each crate.
    const SHAPE: &'static Shape;
    /// How a parent points here. Only a type that is held behind a pointer needs another answer.
    const REF: Ref = Ref::Const(Self::SHAPE);
    fn shape() -> &'static Shape { Self::SHAPE }
    /// The checked value in the hands of the code. Never reads JSON.
    fn take(n: Node) -> Result<Self, Defect>;
}
pub trait FormRecord: Form { const ITEMS: &'static [Item]; const FACTS: &'static [Fact]; fn take_fields(f: &mut crate::Fields) -> Result<Self, Defect>; }
/// An output: the typed value as plain data. `Secret` has none, on purpose.
pub trait Give { fn give(&self) -> Value; }

/// The way from a parent's name to a place: `mail/format` is the answer `format` inside the neighbour `mail`.
pub(crate) fn bound<'a>(by: &'a [(Str, Str)], p: &'a Str) -> &'a Str { by.iter().find(|b| b.0 == *p).map_or(p, |b| &b.1) }
pub(crate) fn ptr(s: &Shape) -> usize { std::ptr::from_ref(s) as usize }
