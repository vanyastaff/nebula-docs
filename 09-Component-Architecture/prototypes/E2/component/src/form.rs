//! What a person fills in. `Shape` is the schema the catalog and the editor see; nothing in it can be a connection.
use crate::{Fault, Json, bad};
use std::collections::BTreeMap;
#[derive(Clone, Debug, PartialEq)]
pub enum Shape { Any, Nothing, Text, Number, Bool, Maybe(Box<Shape>), List(Box<Shape>), /** Any keys, one kind of value. */ Dict(Box<Shape>), Record(Vec<(&'static str, Shape)>), Union(Vec<(&'static str, Shape)>), /** The name of one member of the `Many` slot of this target. */ Pick(&'static str) }
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not something a person can fill in",
    label = "not a form field",
    note = "a connection is never a parameter: declare `On<T>` in the component's `Needs`; a row or a variant that must choose one holds its name, `Pick<T>`"
)]
pub trait Form: Sized + Clone + Send + Sync + 'static { fn shape() -> Shape; fn read(j: &Json) -> Result<Self, Fault>; fn write(&self) -> Json;
    #[doc(hidden)] fn loaders(at: &str, out: &mut Vec<crate::Loader>) { let _ = (at, out); } }
impl Form for () { fn shape() -> Shape { Shape::Nothing } fn read(_: &Json) -> Result<Self, Fault> { Ok(()) } fn write(&self) -> Json { Json::Null } }
impl Form for Json { fn shape() -> Shape { Shape::Any } fn read(j: &Json) -> Result<Self, Fault> { Ok(j.clone()) } fn write(&self) -> Json { self.clone() } }
impl Form for String { fn shape() -> Shape { Shape::Text } fn read(j: &Json) -> Result<Self, Fault> { match j { Json::Str(s) => Ok(s.clone()), o => bad(format!("text expected, got {o}")) } } fn write(&self) -> Json { Json::Str(self.clone()) } }
impl Form for i64 { fn shape() -> Shape { Shape::Number } fn read(j: &Json) -> Result<Self, Fault> { match j { Json::Num(n) => Ok(*n), o => bad(format!("a number expected, got {o}")) } } fn write(&self) -> Json { Json::Num(*self) } }
impl Form for bool { fn shape() -> Shape { Shape::Bool } fn read(j: &Json) -> Result<Self, Fault> { match j { Json::Bool(b) => Ok(*b), o => bad(format!("yes or no expected, got {o}")) } } fn write(&self) -> Json { Json::Bool(*self) } }
impl<T: Form> Form for Option<T> { fn shape() -> Shape { Shape::Maybe(Box::new(T::shape())) } fn read(j: &Json) -> Result<Self, Fault> { if *j == Json::Null { Ok(None) } else { T::read(j).map(Some) } } fn write(&self) -> Json { self.as_ref().map_or(Json::Null, T::write) } }
impl<T: Form> Form for Vec<T> { fn shape() -> Shape { Shape::List(Box::new(T::shape())) }
    fn read(j: &Json) -> Result<Self, Fault> { let Json::List(l) = j else { return bad(format!("a list expected, got {j}")) }; l.iter().enumerate().map(|(i, x)| T::read(x).map_err(|e| under(&i.to_string(), e))).collect() }
    fn write(&self) -> Json { Json::List(self.iter().map(T::write).collect()) } }
impl<T: Form> Form for BTreeMap<String, T> { fn shape() -> Shape { Shape::Dict(Box::new(T::shape())) }
    fn read(j: &Json) -> Result<Self, Fault> { let Json::Map(m) = j else { return bad("a record expected") }; m.iter().map(|(k, v)| Ok((k.clone(), T::read(v)?))).collect() }
    fn write(&self) -> Json { Json::Map(self.iter().map(|(k, v)| (k.clone(), v.write())).collect()) } }
#[doc(hidden)] pub fn under(key: &str, e: Fault) -> Fault { match e { Fault::Bad(m) => Fault::Bad(format!("/{key}{}{m}", if m.starts_with('/') { "" } else { ": " })), o => o } }
#[doc(hidden)] pub fn field<T: Form>(j: &Json, key: &str) -> Result<T, Fault> { T::read(j.at(&format!("/{key}")).unwrap_or(&Json::Null)).map_err(|e| under(key, e)) }

/// Every pick in `data`: (place, target, name). A row without a name is a pick too (`None`).
pub fn picks(shape: &Shape, data: &Json, place: &str, out: &mut Vec<(String, &'static str, Option<String>)>) {
    match (shape, data) {
        (Shape::Pick(t), Json::Str(n)) => out.push((place.into(), t, Some(n.clone()))),
        (Shape::Pick(t), Json::Null) => out.push((place.into(), t, None)),
        (Shape::Maybe(_), Json::Null) => {}
        (Shape::Maybe(s), d) => picks(s, d, place, out),
        (Shape::List(s), Json::List(l)) => for (i, d) in l.iter().enumerate() { picks(s, d, &format!("{place}/{i}"), out) },
        (Shape::Dict(s), Json::Map(m)) => for (k, d) in m { picks(s, d, &format!("{place}/{k}"), out) },
        (Shape::Record(f), Json::Map(m)) => for (k, s) in f { picks(s, m.get(*k).unwrap_or(&Json::Null), &format!("{place}/{k}"), out) },
        (Shape::Union(v), Json::Map(_)) => if let Some((_, s)) = data.at("/mode").and_then(Json::text).and_then(|t| v.iter().find(|(n, _)| *n == t)) { picks(s, data.at("/value").unwrap_or(&Json::Null), &format!("{place}/value"), out) },
        _ => {}
    }
}
/// Everything in `data` that does not fit the form, all at once. `later(place)`: a source fills this place, it is looked at before the step.
pub fn unfit(shape: &Shape, data: &Json, at: &str, later: &dyn Fn(&str) -> bool, out: &mut Vec<String>) {
    if later(at) { return }
    match (shape, data) {
        (Shape::Any, _) | (Shape::Nothing | Shape::Maybe(_) | Shape::Pick(_), Json::Null) | (Shape::Text | Shape::Pick(_), Json::Str(_)) | (Shape::Number, Json::Num(_)) | (Shape::Bool, Json::Bool(_)) => {}
        (Shape::Nothing, Json::Map(m)) if m.is_empty() => {}
        (Shape::Maybe(s), d) => unfit(s, d, at, later, out),
        (Shape::List(s), Json::List(l)) => for (i, d) in l.iter().enumerate() { unfit(s, d, &format!("{at}/{i}"), later, out) },
        (Shape::Dict(s), Json::Map(m)) => for (k, d) in m { unfit(s, d, &format!("{at}/{k}"), later, out) },
        (Shape::Record(f), Json::Map(m)) => { for k in m.keys() { if !f.iter().any(|(n, _)| n == k) { out.push(format!("{at}/{k} is unknown")) } } for (n, s) in f { unfit(s, m.get(*n).unwrap_or(&Json::Null), &format!("{at}/{n}"), later, out) } }
        (Shape::Union(v), Json::Map(_)) => match data.at("/mode").and_then(Json::text).and_then(|t| v.iter().find(|(n, _)| *n == t)) { Some((_, s)) => unfit(s, data.at("/value").unwrap_or(&Json::Null), &format!("{at}/value"), later, out), None => out.push(format!("{at}/mode is no variant")) },
        (_, Json::Null) => out.push(format!("{} is missing", if at.is_empty() { "/" } else { at })),
        _ => out.push(format!("{} does not fit", if at.is_empty() { "/" } else { at })),
    }
}
/// Every target a form can pick from.
pub fn pick_targets(shape: &Shape, out: &mut Vec<&'static str>) {
    match shape { Shape::Pick(t) => out.push(t), Shape::Maybe(s) | Shape::List(s) | Shape::Dict(s) => pick_targets(s, out), Shape::Record(f) | Shape::Union(f) => for (_, s) in f { pick_targets(s, out) }, _ => {} }
}
/// `#[derive(Schema, Deserialize)]` on a struct, and on an enum of named-field variants, stored as main stores every union: `{"mode": tag, "value": fields}`.
#[macro_export] macro_rules! form {
    ($(#[$($m:tt)*])* $v:vis struct $n:ident { $($f:ident : $t:ty),* $(,)? }) => {
        $(#[$($m)*])* #[derive(Clone, Debug, PartialEq)] $v struct $n { $(pub $f: $t),* }
        impl $crate::Form for $n {
            fn shape() -> $crate::Shape { $crate::Shape::Record(vec![$((stringify!($f), <$t as $crate::Form>::shape())),*]) }
            fn read(j: &$crate::Json) -> Result<Self, $crate::Fault> { let _ = j; Ok(Self { $($f: $crate::form::field(j, stringify!($f))?),* }) }
            fn loaders(at: &str, out: &mut Vec<$crate::Loader>) { let _ = (at, &out); $(<$t as $crate::Form>::loaders(&format!("{at}/{}", stringify!($f)), out);)* }
            fn write(&self) -> $crate::Json { $crate::Json::Map([$((stringify!($f).to_string(), $crate::Form::write(&self.$f))),*].into_iter().collect()) }
        }
    };
    ($v:vis enum $n:ident { $($c:ident = $tag:literal { $($f:ident : $t:ty),* $(,)? }),* $(,)? }) => {
        #[derive(Clone, Debug, PartialEq)] $v enum $n { $($c { $($f: $t),* }),* }
        impl $crate::Form for $n {
            fn shape() -> $crate::Shape { $crate::Shape::Union(vec![$(($tag, $crate::Shape::Record(vec![$((stringify!($f), <$t as $crate::Form>::shape())),*]))),*]) }
            fn read(j: &$crate::Json) -> Result<Self, $crate::Fault> {
                $(if j.at("/mode").and_then($crate::Json::text) == Some($tag) { let null = $crate::Json::Null; let j = j.at("/value").unwrap_or(&null); let _ = j; return Ok(Self::$c { $($f: $crate::form::field(j, stringify!($f)).map_err(|e| $crate::form::under("value", e))?),* }) })*
                $crate::bad(concat!("one of", $(" `", $tag, "`"),*))
            }
            fn write(&self) -> $crate::Json { match self { $(Self::$c { $($f),* } => $crate::Json::Map([("mode".to_string(), $crate::Json::from($tag)), ("value".to_string(), $crate::Json::Map([$((stringify!($f).to_string(), $crate::Form::write($f))),*].into_iter().collect()))].into_iter().collect())),* } }
        }
    };
}
