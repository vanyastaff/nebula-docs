//! What a user fills in (`Form`) and what is stored (`Data`). A stand-in for `HasSchema + Serialize + DeserializeOwned`.
use crate::json::Json;
use std::collections::{BTreeMap, BTreeSet};

/// May hold a connection (`Use<T>`), at any depth: fields, enum variants, `Named<T>` rows.
pub trait Form: Sized + Clone + 'static {
    fn shape() -> Shape;
    fn to_json(&self) -> Json;
    fn from_json(j: &Json) -> Result<Self, Fault>;
}
/// Plain data. `Use<T>` is not, so a connection cannot get into a stop, a request, an answer or a numbered list.
#[diagnostic::on_unimplemented(
    message = "`{Self}` can hold a connection, so it cannot be stored here",
    note = "stops, operations, answers and `Vec` rows hold plain data; rows with a connection go into `Named<T>`, where each row has a name")]
pub trait Data: Form {}
pub const fn plain<T: Data>() {}

#[derive(Clone, Debug, PartialEq)]
pub enum Shape { Null, Bool, Num, Text, Free, List(Box<Shape>), Named(Box<Shape>), Node, Fields(Vec<(&'static str, Shape)>), Cases(Vec<(String, Shape)>), Maybe(Box<Shape>), Need(What) }
/// What a need asks for: one component, or anything that speaks or signs a wire.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum What { Component(&'static str), Speaks(&'static str), Signs(&'static str) }

/// Rows with names. The address of a need in a row is `/tools/find_issue/..`: it does not move when rows move.
#[derive(Clone, Debug, PartialEq)]
pub struct Named<T>(pub Vec<(String, T)>);
impl<T> Named<T> { pub fn get(&self, name: &str) -> Option<&T> { self.0.iter().find(|(n, _)| n == name).map(|(_, t)| t) } pub fn names(&self) -> Vec<String> { self.0.iter().map(|(n, _)| n.clone()).collect() } }

pub fn snake(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars() { if c.is_uppercase() && !out.is_empty() { out.push('_') } out.extend(c.to_lowercase()) }
    out
}
pub fn field<T: Form>(j: &Json, name: &str) -> Result<T, Fault> {
    T::from_json(j.get(name).unwrap_or(&Json::Null)).map_err(|f| Fault { unknown: false, text: format!("/{name}{}{}", if f.text.starts_with('/') { "" } else { ": " }, f.text) })
}
pub fn wrong<T>(want: &str, j: &Json) -> Result<T, Fault> { Err(Fault::new(format!("{want} is needed, found {j}"))) }

#[macro_export]
macro_rules! form { ($($t:tt)*) => { $crate::shaped! { form $($t)* } } }
#[macro_export]
macro_rules! data { ($($t:tt)*) => { $crate::shaped! { data $($t)* } } }
/// What `#[derive(Form)]` / `#[derive(Data)]` emit.
#[macro_export]
macro_rules! shaped {
    ($k:ident) => {};
    (data $(#[$m:meta])* pub struct $T:ident { $($f:ident : $t:ty),* $(,)? } $($rest:tt)*) => {
        $crate::shaped! { form $(#[$m])* pub struct $T { $($f: $t),* } }
        impl $crate::data::Data for $T {}
        const _: () = { $($crate::data::plain::<$t>();)* };
        $crate::shaped! { data $($rest)* }
    };
    (data $(#[$m:meta])* pub enum $T:ident { $($v:ident $({ $($f:ident : $t:ty),* $(,)? })?),* $(,)? } $($rest:tt)*) => {
        $crate::shaped! { form $(#[$m])* pub enum $T { $($v $({ $($f: $t),* })?),* } }
        impl $crate::data::Data for $T {}
        const _: () = { $($($($crate::data::plain::<$t>();)*)?)* };
        $crate::shaped! { data $($rest)* }
    };
    (form $(#[$m:meta])* pub struct $T:ident { $($f:ident : $t:ty),* $(,)? } $($rest:tt)*) => {
        $(#[$m])* #[derive(Clone, Debug, PartialEq)] pub struct $T { $(pub $f: $t),* }
        impl $crate::data::Form for $T {
            fn shape() -> $crate::data::Shape { $crate::data::Shape::Fields(vec![$((stringify!($f), <$t as $crate::data::Form>::shape())),*]) }
            fn to_json(&self) -> $crate::json::Json { $crate::json::Json::Map(vec![$((stringify!($f).to_owned(), $crate::data::Form::to_json(&self.$f))),*]) }
            #[allow(unused_variables)]
            fn from_json(j: &$crate::json::Json) -> Result<Self, $crate::data::Fault> { Ok(Self { $($f: $crate::data::field(j, stringify!($f))?),* }) }
        }
        $crate::shaped! { form $($rest)* }
    };
    (form $(#[$m:meta])* pub enum $T:ident { $($v:ident $({ $($f:ident : $t:ty),* $(,)? })?),* $(,)? } $($rest:tt)*) => {
        $(#[$m])* #[derive(Clone, Debug, PartialEq)] pub enum $T { $($v $({ $($f: $t),* })?),* }
        impl $crate::data::Form for $T {
            fn shape() -> $crate::data::Shape { $crate::data::Shape::Cases(vec![$(($crate::data::snake(stringify!($v)),
                $crate::data::Shape::Fields(vec![$($((stringify!($f), <$t as $crate::data::Form>::shape())),*)?]))),*]) }
            fn to_json(&self) -> $crate::json::Json { match self { $(Self::$v { $($($f),*)? } =>
                $crate::json::Json::Map(vec![($crate::data::snake(stringify!($v)), $crate::json::Json::Map(vec![$($((stringify!($f).to_owned(), $crate::data::Form::to_json($f))),*)?]))])),* } }
            #[allow(unused_variables)]
            fn from_json(j: &$crate::json::Json) -> Result<Self, $crate::data::Fault> {
                $(if let Some(j) = j.get(&$crate::data::snake(stringify!($v))) { return Ok(Self::$v { $($($f: $crate::data::field(j, stringify!($f))?),*)? }) })*
                $crate::data::wrong(concat!("one of", $(" ", stringify!($v)),*), j)
            }
        }
        $crate::shaped! { form $($rest)* }
    };
}
data! {
    /// `unknown`: nobody can tell whether the call happened.
    pub struct Fault { unknown: bool, text: String }
}
impl Fault { pub fn new(text: impl Into<String>) -> Self { Self { unknown: false, text: text.into() } } }

macro_rules! plain { ($($t:ty, $shape:expr, |$s:ident| $to:expr, $p:pat => $from:expr, $want:literal;)*) => { $(
    impl Form for $t {
        fn shape() -> Shape { $shape }
        fn to_json(&self) -> Json { let $s = self; $to }
        #[allow(unreachable_patterns)]
        fn from_json(j: &Json) -> Result<Self, Fault> { match j { $p => Ok($from), _ => wrong($want, j) } }
    }
    impl Data for $t {}
)* } }
plain! {
    String, Shape::Text, |s| Json::Str(s.clone()), Json::Str(s) => s.clone(), "a text";
    bool, Shape::Bool, |s| Json::Bool(*s), Json::Bool(b) => *b, "yes or no";
    u32, Shape::Num, |s| Json::Num((*s).into()), Json::Num(n) => *n as u32, "a number";
    u64, Shape::Num, |s| Json::Num(*s as i64), Json::Num(n) => *n as u64, "a number";
    (), Shape::Null, |_s| Json::Null, Json::Null => (), "nothing";
    Json, Shape::Free, |s| s.clone(), j => j.clone(), "anything";
}
impl<T: Form> Form for Option<T> {
    fn shape() -> Shape { Shape::Maybe(Box::new(T::shape())) }
    fn to_json(&self) -> Json { self.as_ref().map_or(Json::Null, T::to_json) }
    fn from_json(j: &Json) -> Result<Self, Fault> { if *j == Json::Null { Ok(None) } else { T::from_json(j).map(Some) } }
}
impl<T: Data> Data for Option<T> {}
impl<T: Data> Form for Vec<T> {
    fn shape() -> Shape { Shape::List(Box::new(T::shape())) }
    fn to_json(&self) -> Json { Json::List(self.iter().map(T::to_json).collect()) }
    fn from_json(j: &Json) -> Result<Self, Fault> { if let Json::List(l) = j { l.iter().map(T::from_json).collect() } else { wrong("a list", j) } }
}
impl<T: Data> Data for Vec<T> {}
impl<T: Form> Form for Named<T> {
    fn shape() -> Shape { Shape::Named(Box::new(T::shape())) }
    fn to_json(&self) -> Json { Json::Map(self.0.iter().map(|(n, t)| (n.clone(), t.to_json())).collect()) }
    fn from_json(j: &Json) -> Result<Self, Fault> { if let Json::Map(m) = j { m.iter().map(|(n, _)| Ok((n.clone(), field(j, n)?))).collect::<Result<_, _>>().map(Named) } else { wrong("named rows", j) } }
}
impl<T: Data> Data for Named<T> {}
impl<T: Data> Form for Result<T, Fault> {
    fn shape() -> Shape { Shape::Cases(vec![("ok".into(), T::shape()), ("refused".into(), Fault::shape())]) }
    fn to_json(&self) -> Json { match self { Ok(t) => Json::map([("ok", t.to_json())]), Err(f) => Json::map([("refused", f.to_json())]) } }
    fn from_json(j: &Json) -> Result<Self, Fault> {
        if let Some(j) = j.get("ok") { return T::from_json(j).map(Ok) }
        j.get("refused").map_or_else(|| wrong("an answer", j), |j| Fault::from_json(j).map(Err))
    }
}
impl<T: Data> Data for Result<T, Fault> {}

// ───────── probes: a made-up value for every shape ─────────
/// The made-up number of a hole; unusual enough to be found again inside a text.
pub fn number(label: &str) -> i64 { 7_000_000_000 + label.bytes().fold(17i64, |h, b| (h * 31 + i64::from(b)) % 999_999_937) }
/// Which label is altered in this probe, and every label met.
#[derive(Default)]
pub struct Probe { pub changed: Option<String>, pub labels: BTreeSet<String> }
impl Probe {
    fn met(&mut self, label: String) -> bool { let changed = self.changed.as_ref() == Some(&label); self.labels.insert(label); changed }
    /// The first sample is the usual case; then one other choice at a time, never the product.
    pub fn samples(&mut self, shape: &Shape, label: &str) -> Vec<Json> {
        match shape {
            Shape::Null | Shape::Need(_) | Shape::Node => vec![Json::Null],
            Shape::Named(_) => vec![Json::Map(vec![])],                 // rows with a connection are never computed at run time
            Shape::Bool => vec![Json::Bool(true), Json::Bool(false)],
            Shape::Num => { let n = number(label); vec![Json::Num(if self.met(label.into()) { 3 } else { n })] }
            Shape::Text | Shape::Free => vec![Json::Str(format!("⟨{label}⟩{}", if self.met(label.into()) { "'" } else { "" }))],
            Shape::List(of) => {
                let more = self.met(format!("how many in {label}"));
                let one = self.samples(of, &format!("{label}/*"));
                let usual = Json::List(vec![one[0].clone(); if more { 3 } else { 2 }]);
                let mixed = one[1..].iter().map(|other| Json::List(vec![other.clone(), one[0].clone()]));
                [usual].into_iter().chain(mixed.collect::<Vec<_>>()).chain([Json::List(vec![])]).collect()
            }
            Shape::Fields(fields) => {
                let each: Vec<Vec<Json>> = fields.iter().map(|(n, s)| self.samples(s, &format!("{label}/{n}"))).collect();
                let usual: Vec<(String, Json)> = fields.iter().zip(&each).map(|((n, _), s)| ((*n).to_owned(), s[0].clone())).collect();
                let mut out = vec![Json::Map(usual.clone())];
                for (i, others) in each.iter().enumerate() { for other in &others[1..] { let mut m = usual.clone(); m[i].1 = other.clone(); out.push(Json::Map(m)) } }
                out
            }
            Shape::Cases(cases) => cases.iter().flat_map(|(n, s)| self.samples(s, &format!("{label}/{n}")).into_iter().map(|p| Json::Map(vec![(n.clone(), p)])).collect::<Vec<_>>()).collect(),
            Shape::Maybe(of) => self.samples(of, label).into_iter().chain([Json::Null]).collect(),
        }
    }
}
/// The form of a value without its values: loops end because the same stop with the same abstract state is walked once.
pub fn abstracted(j: &Json) -> String {
    match j {
        Json::Null => "-".into(), Json::Bool(b) => b.to_string(), Json::Num(_) => "n".into(), Json::Str(_) => "t".into(), Json::Link(l) => l.id().into(),
        Json::List(l) => format!("[{}]", l.iter().map(abstracted).collect::<BTreeSet<_>>().into_iter().collect::<Vec<_>>().join(",")),
        Json::Map(m) => {                                           // the rows of a short loop, `acting/3`, count as one
            let mut all: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
            for (k, v) in m { all.entry(k.split('/').next().unwrap_or(k)).or_default().insert(abstracted(v)); }
            format!("{{{}}}", all.into_iter().map(|(k, v)| format!("{k}:{}", v.into_iter().collect::<Vec<_>>().join("|"))).collect::<Vec<_>>().join(","))
        }
    }
}
