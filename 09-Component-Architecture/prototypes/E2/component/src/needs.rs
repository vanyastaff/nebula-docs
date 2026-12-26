//! Needs: named slots, declared once, bound once, never inside the form.
use crate::{Component, Fault, Form, Json, Kind, Shape, Stop, bad};
use std::{any::{Any, TypeId}, collections::BTreeMap, fmt, marker::PhantomData, sync::{Arc, RwLock}};
#[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum Family { Resource, Credential }
#[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum Count { One, Maybe, Many }
/// One slot, as the catalog sees it. This constant is the only report of a need.
#[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct Slot { pub name: &'static str, pub count: Count, pub family: Family, pub target: &'static str, pub ability: bool, pub of: TypeId }

/// What a slot may point at: a component type (`Postgres`) or an ability (`dyn HttpAuth`).
#[diagnostic::on_unimplemented(message = "`{Self}` cannot be needed", note = "a slot takes a resource type, a credential type, or an ability like `dyn HttpAuth`")]
pub trait Target: 'static { const KEY: &'static str; const FAMILY: Family; const ABILITY: bool; }
/// Kinds a slot may point at: resources and credentials. An action is not one of them.
#[diagnostic::on_unimplemented(message = "a component of kind `{Self}` cannot be needed", note = "only resources and credentials can be bound to a slot")]
pub trait Needable: Kind { const FAMILY: Family; }
impl<C: Component<Kind: Needable>> Target for C { const KEY: &'static str = C::KEY; const FAMILY: Family = <C::Kind as Needable>::FAMILY; const ABILITY: bool = false; }

/// The live thing behind one binding; the engine swaps it on rotation (a running call keeps the old one alive) and closes it on revocation.
/// `edit` counts the times a person changed the settings of the row; a new credential or an upgrade of the record does not count.
pub struct Seat { pub id: String, live: RwLock<Sits> }
struct Sits { turn: u64, edit: u32, live: Option<Arc<dyn Any + Send + Sync>> }
impl Seat {
    pub fn new(id: &str, edit: u32, live: Option<Arc<dyn Any + Send + Sync>>) -> Arc<Self> { Arc::new(Self { id: id.into(), live: RwLock::new(Sits { turn: 1, edit, live }) }) }
    fn set(&self, f: impl FnOnce(&mut Sits)) { f(&mut self.live.write().unwrap_or_else(|e| e.into_inner())) }
    pub fn swap(&self, edit: u32, live: Arc<dyn Any + Send + Sync>) { self.set(|s| { s.turn += 1; s.edit = edit; s.live = Some(live) }) }
    /// A stolen credential: from here on nobody gets the live thing.
    pub fn close(&self) { self.set(|s| { s.turn += 1; s.live = None }) }
    fn peek<L: ?Sized + Send + Sync + 'static>(&self) -> Result<(u64, Arc<L>), Fault> {
        let g = self.live.read().unwrap_or_else(|e| e.into_inner());
        let Some(live) = &g.live else { return Err(Stop::Revoked(self.id.clone()).into()) };
        match live.downcast_ref::<Arc<L>>() { Some(l) => Ok((g.turn, l.clone())), None => bad(format!("engine error: `{}` was seated with another type", self.id)) }
    }
}
type Desk = Arc<dyn Any + Send + Sync>;
/// Opens a seat. The sdk does not re-export it, and a plugin depends on the sdk only.
pub struct Grip(());
impl Grip { pub const fn engine_crates_only() -> Self { Self(()) } }
/// The desk of a test double: every operation runs, nothing is written down.
pub struct Unbooked;
/// A bound need. It shows nothing by itself: `Run` (resources) and `Reveal` (credentials) say what a holder may do.
pub struct On<T: ?Sized + Target> { seat: Arc<Seat>, desk: Option<Desk>, _t: PhantomData<fn(&T)> }
impl<T: ?Sized + Target> Clone for On<T> { fn clone(&self) -> Self { Self { seat: self.seat.clone(), desk: self.desk.clone(), _t: PhantomData } } }
impl<T: ?Sized + Target> On<T> {
    pub fn id(&self) -> &str { &self.seat.id }
    /// A test double: a need without an engine.
    pub fn fake<L: ?Sized + Send + Sync + 'static>(live: Arc<L>) -> Self { Self { seat: Seat::new("fake", 0, Some(Arc::new(live))), desk: Some(Arc::new(Unbooked)), _t: PhantomData } }
    pub fn peek<L: ?Sized + Send + Sync + 'static>(&self, _: &Grip) -> Result<(u64, Arc<L>), Fault> { self.seat.peek() }
    #[doc(hidden)] pub fn edit(&self) -> u32 { self.seat.live.read().unwrap_or_else(|e| e.into_inner()).edit }
    #[doc(hidden)] pub fn desk(&self) -> Option<&Desk> { self.desk.as_ref() }
}
/// A group of bound needs, each under the name a person gave it.
pub struct Many<T: ?Sized + Target> { by_name: BTreeMap<String, On<T>> }
impl<T: ?Sized + Target> Many<T> {
    /// A row without a name takes the only member. With two members it is refused, so binding a second one never moves a row.
    pub fn at(&self, pick: &Pick<T>) -> Result<&On<T>, Fault> {
        let all = || self.by_name.keys().cloned().collect::<Vec<_>>().join(", ");
        match &pick.name { Some(n) => match self.by_name.get(n) { Some(on) => Ok(on), None => bad(format!("no connection named `{n}`; there are: {}", all())) },
            None if self.by_name.len() == 1 => self.by_name.values().next().map_or_else(|| bad("nothing is bound"), Ok), None => bad(format!("name one of: {}", all())) }
    }
    pub fn iter(&self) -> impl Iterator<Item = (&str, &On<T>)> { self.by_name.iter().map(|(k, v)| (k.as_str(), v)) }
    pub fn fake(of: impl IntoIterator<Item = (&'static str, On<T>)>) -> Self { Self { by_name: of.into_iter().map(|(k, v)| (k.into(), v)).collect() } }
}
/// A form field that names one member of the `Many<T>` slot. It is plain text in `data`: it can choose among what a person bound, nothing else.
pub struct Pick<T: ?Sized> { name: Option<String>, _t: PhantomData<fn(&T)> }
impl<T: ?Sized> Pick<T> { pub fn named(name: &str) -> Self { Self { name: Some(name.into()), _t: PhantomData } } pub fn only() -> Self { Self { name: None, _t: PhantomData } } pub fn name(&self) -> &str { self.name.as_deref().unwrap_or("") } }
impl<T: ?Sized> Clone for Pick<T> { fn clone(&self) -> Self { Self { name: self.name.clone(), _t: PhantomData } } }
impl<T: ?Sized> PartialEq for Pick<T> { fn eq(&self, o: &Self) -> bool { self.name == o.name } }
impl<T: ?Sized> fmt::Debug for Pick<T> { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "Pick({:?})", self.name) } }
impl<T: ?Sized + Target> Form for Pick<T> { fn shape() -> Shape { Shape::Pick(T::KEY) } fn read(j: &Json) -> Result<Self, Fault> { Ok(Self { name: <Option<String> as Form>::read(j)?, _t: PhantomData }) } fn write(&self) -> Json { self.name.write() } }

/// The bindings of one component, resolved. A single need sits under the empty name.
#[derive(Clone, Default)] pub struct Bound { pub seats: BTreeMap<String, BTreeMap<String, Arc<Seat>>>, pub desk: Option<Desk> }
/// What may stand in a needs struct.
#[diagnostic::on_unimplemented(message = "`{Self}` is not a need", note = "write `On<T>`, `Option<On<T>>` or `Many<T>`; a value a person types belongs to `Config`")]
pub trait Need: Sized { const COUNT: Count; type Of: ?Sized + Target; fn take(name: &str, from: &Bound) -> Result<Self, Fault>; }
impl<T: ?Sized + Target> Need for On<T> { const COUNT: Count = Count::One; type Of = T;
    fn take(name: &str, from: &Bound) -> Result<Self, Fault> { match <Option<On<T>> as Need>::take(name, from)? { Some(on) => Ok(on), None => bad(format!("`{name}` is not bound")) } } }
impl<T: ?Sized + Target> Need for Option<On<T>> { const COUNT: Count = Count::Maybe; type Of = T;
    fn take(name: &str, from: &Bound) -> Result<Self, Fault> { Ok(from.seats.get(name).and_then(|m| m.get("")).map(|s| On { seat: s.clone(), desk: from.desk.clone(), _t: PhantomData })) } }
impl<T: ?Sized + Target> Need for Many<T> { const COUNT: Count = Count::Many; type Of = T;
    fn take(name: &str, from: &Bound) -> Result<Self, Fault> { Ok(Self { by_name: from.seats.get(name).into_iter().flatten().map(|(n, s)| (n.clone(), On { seat: s.clone(), desk: from.desk.clone(), _t: PhantomData })).collect() }) } }
pub const fn slot<N: Need>(name: &'static str) -> Slot { Slot { name, count: N::COUNT, family: <N::Of as Target>::FAMILY, target: <N::Of as Target>::KEY, ability: <N::Of as Target>::ABILITY, of: TypeId::of::<N::Of>() } }
pub trait Needs: Sized + Send + Sync + 'static { const SLOTS: &'static [Slot]; fn take(from: &Bound) -> Result<Self, Fault>; }
impl Needs for () { const SLOTS: &'static [Slot] = &[]; fn take(_: &Bound) -> Result<Self, Fault> { Ok(()) } }
/// The needs of a component with one connection; the slot is called `on`.
pub struct Only<T: ?Sized + Target> { pub on: On<T> }
impl<T: ?Sized + Target> Needs for Only<T> { const SLOTS: &'static [Slot] = &[slot::<On<T>>("on")]; fn take(from: &Bound) -> Result<Self, Fault> { Ok(Self { on: <On<T> as Need>::take("on", from)? }) } }
/// `#[derive(Needs)]`: this is the whole output.
#[macro_export] macro_rules! needs { ($v:vis struct $n:ident { $($f:ident : $t:ty),* $(,)? }) => {
    $v struct $n { $(pub $f: $t),* }
    impl $crate::Needs for $n {
        const SLOTS: &'static [$crate::Slot] = &[$($crate::needs::slot::<$t>(stringify!($f))),*];
        fn take(from: &$crate::Bound) -> Result<Self, $crate::Fault> { Ok(Self { $($f: <$t as $crate::Need>::take(stringify!($f), from)?),* }) }
    }
} }
