//! Stand-in for nebula-schema: plain data with a shape that is known without an instance.
use crate::{Fault, Json};

#[derive(Debug, Clone, Copy)]
pub enum Shape { Any, Text, Num, Flag, Sealed, Blob, List(&'static Shape), Maybe(&'static Shape), Fields(&'static [Field]),
    /// `{"is": "commit", ..}`
    OneOf(&'static [(&'static str, &'static [Field])]) }
#[derive(Debug, Clone, Copy)]
pub struct Field { pub name: &'static str, pub shape: &'static Shape }

#[diagnostic::on_unimplemented(message = "`{Self}` is not plain data", label = "not plain data",
    note = "derive `Form`; a connection or a login is an argument of its own, `On<_>`, and never a part of a form")]
pub trait Form: Sized + Send + Sync + 'static {
    const SHAPE: Shape;
    fn read(from: &Json) -> Result<Self, Fault>;
    fn write(&self) -> Json;
}
macro_rules! nums { ($($t:ty)*) => { $(impl Form for $t { const SHAPE: Shape = Shape::Num;
    fn read(j: &Json) -> Result<Self, Fault> { if let Json::Num(n) = j { <$t>::try_from(*n).map_err(|_| Fault::wrong("number out of range")) } else { Err(Fault::wrong(format!("a number is needed, found {j}"))) } }
    fn write(&self) -> Json { Json::Num(*self as i64) } })* } }
nums!(u32 u64 i64);
impl Form for String { const SHAPE: Shape = Shape::Text;
    fn read(j: &Json) -> Result<Self, Fault> { j.as_str().map(str::to_owned).ok_or_else(|| Fault::wrong(format!("a text is needed, found {j}"))) } fn write(&self) -> Json { Json::text(self.clone()) } }
impl Form for bool { const SHAPE: Shape = Shape::Flag;
    fn read(j: &Json) -> Result<Self, Fault> { if let Json::Bool(b) = j { Ok(*b) } else { Err(Fault::wrong("a flag is needed")) } } fn write(&self) -> Json { Json::Bool(*self) } }
impl Form for Json { const SHAPE: Shape = Shape::Any; fn read(j: &Json) -> Result<Self, Fault> { Ok(j.clone()) } fn write(&self) -> Json { self.clone() } }
impl Form for () { const SHAPE: Shape = Shape::Fields(&[]); fn read(_: &Json) -> Result<Self, Fault> { Ok(()) } fn write(&self) -> Json { Json::Null } }
impl<T: Form> Form for Vec<T> { const SHAPE: Shape = Shape::List(&T::SHAPE);
    fn read(j: &Json) -> Result<Self, Fault> { if let Json::List(l) = j { l.iter().map(T::read).collect() } else { Err(Fault::wrong("a list is needed")) } }
    fn write(&self) -> Json { Json::List(self.iter().map(T::write).collect()) } }
impl<T: Form> Form for Option<T> { const SHAPE: Shape = Shape::Maybe(&T::SHAPE);
    fn read(j: &Json) -> Result<Self, Fault> { if *j == Json::Null { Ok(None) } else { T::read(j).map(Some) } }
    fn write(&self) -> Json { self.as_ref().map_or(Json::Null, T::write) } }

#[derive(Debug, Clone, PartialEq)]
pub struct Choice { pub value: String, pub label: String }
impl Form for Choice { const SHAPE: Shape = Shape::Fields(&[Field { name: "value", shape: &Shape::Text }, Field { name: "label", shape: &Shape::Text }]);
    fn read(j: &Json) -> Result<Self, Fault> { Ok(Choice { value: String::read(j.get("value"))?, label: String::read(j.get("label"))? }) }
    fn write(&self) -> Json { Json::map([("value", self.value.write()), ("label", self.label.write())]) } }

/// Bytes that are somewhere else. Requests, answers, outputs and the ledger hold only this: which file, from where, how much.
/// The id is made by the engine, cannot be guessed and belongs to one tenant.
#[derive(Debug, Clone, PartialEq)] pub struct Blob { pub id: String, pub from: u64, pub len: u64 }
impl Blob {
    /// Pieces to send one by one, numbered from 1. Each is again a `Blob`, so a request for a part is a few bytes long.
    pub fn parts(&self, size: u64) -> impl Iterator<Item = (u32, Blob)> + '_ { let size = size.max(1);
        (0..self.len.div_ceil(size)).map(move |i| (i as u32 + 1, Blob { id: self.id.clone(), from: self.from + i * size, len: size.min(self.len - i * size) })) }
}
impl Form for Blob { const SHAPE: Shape = Shape::Blob;
    fn read(j: &Json) -> Result<Self, Fault> { Ok(Blob { id: String::read(j.get("blob")).map_err(|_| Fault::wrong("a file is needed"))?, from: u64::read(j.get("from"))?, len: u64::read(j.get("len"))? }) }
    fn write(&self) -> Json { Json::map([("blob", self.id.write()), ("from", self.from.write()), ("len", self.len.write())]) } }

/// Where a value that rests does not fit, in words. `None` means it fits. Fields that nobody listed are no fault here: a mark, a ticket, a stored request.
pub fn misfit(s: &Shape, j: &Json, at: &str) -> Option<String> { fit(s, j, at, false, &|_| false) }
/// The same for what a person or a machine wrote: a field that does not exist is a fault, at any depth. `filled(address)`: a source stands there.
pub fn strict(s: &Shape, j: &Json, at: &str, filled: &dyn Fn(&str) -> bool) -> Option<String> { fit(s, j, at, true, filled) }
fn fit(s: &Shape, j: &Json, at: &str, closed: bool, filled: &dyn Fn(&str) -> bool) -> Option<String> {
    if filled(at) { return None }
    let bad = |need: &str| Some(format!("{}: {need} is needed, found {j}", if at.is_empty() { "/" } else { at }));
    let fields = |f: &[Field], m: &std::collections::BTreeMap<String, Json>| f.iter().find_map(|f| fit(f.shape, j.get(f.name), &format!("{at}/{}", f.name), closed, filled))
        .or_else(|| m.keys().find(|k| closed && *k != "is" && !f.iter().any(|f| f.name == **k)).map(|k| format!("{at}/{k}: there is no such field")));
    match (s, j) {
        (Shape::Any, _) | (Shape::Text | Shape::Sealed, Json::Text(_)) | (Shape::Sealed, Json::Clear(_)) | (Shape::Text, Json::Hidden(_)) | (Shape::Num, Json::Num(_)) | (Shape::Flag, Json::Bool(_)) | (Shape::Maybe(_), Json::Null) | (Shape::Fields([]), Json::Null) => None,
        (Shape::Maybe(s), j) => fit(s, j, at, closed, filled),
        (Shape::List(s), Json::List(l)) => l.iter().enumerate().find_map(|(i, x)| fit(s, x, &format!("{at}/{i}"), closed, filled)),
        (Shape::Fields(f), Json::Map(m)) => fields(f, m),
        (Shape::OneOf(c), Json::Map(m)) => match c.iter().find(|c| Some(c.0) == j.get("is").as_str()) { Some(c) => fields(c.1, m), None => bad("a known choice") },
        (Shape::Blob, j) if j.get("blob").as_str().is_some() => None,
        _ => bad(match s { Shape::Text | Shape::Sealed => "a text", Shape::Num => "a number", Shape::Flag => "a flag", Shape::List(_) => "a list", Shape::Blob => "a file", _ => "an object" }),
    }
}
/// Is there such a place inside this shape? `/series/id` below a text is none.
pub fn inside<'a>(s: &'a Shape, path: &str) -> Option<&'a Shape> {
    let Some((first, rest)) = path.strip_prefix('/').map(|p| p.split_once('/').map_or((p, String::new()), |(a, b)| (a, format!("/{b}")))) else { return Some(s) };
    match s { Shape::Any => Some(s), Shape::Maybe(s) => inside(s, path), Shape::List(s) => first.parse::<u32>().ok().and_then(|_| inside(s, &rest)),
        Shape::Fields(f) => f.iter().find(|f| f.name == first).and_then(|f| inside(f.shape, &rest)), Shape::OneOf(c) => c.iter().flat_map(|c| c.1).find(|f| f.name == first).and_then(|f| inside(f.shape, &rest)), _ => None }
}
/// Can a value of shape `from` stand where `to` is expected? `Any` on the left is accepted and checked in the run.
pub fn flows(from: &Shape, to: &Shape) -> bool { match (from, to) {
    (_, Shape::Any | Shape::Fields([])) | (Shape::Any, _) => true,
    (Shape::Maybe(a), Shape::Maybe(b)) => flows(a, b), (a, Shape::Maybe(b)) => flows(a, b),
    (Shape::List(a), Shape::List(b)) => flows(a, b),
    (Shape::Fields(a), Shape::Fields(b)) => b.iter().all(|t| a.iter().find(|f| f.name == t.name).map_or(matches!(t.shape, Shape::Maybe(_) | Shape::Any), |f| flows(f.shape, t.shape))),
    (a, b) => std::mem::discriminant(a) == std::mem::discriminant(b) } }
