//! What a need may ask for, in versions; who offers it; and the live value behind it. `nebula-component`.
use crate::{Fault, form::{Fut, Use, same}, kind::{Component, Kind, Lends, LiveOf}};
use std::{any::Any, marker::PhantomData, ops::Deref, sync::{Arc, Mutex, atomic::{AtomicBool, Ordering}}};

pub type AnyArc = Arc<dyn Any + Send + Sync>;
/// An `Arc<A>` for an `A` that is not known here.
pub struct Erased(Box<dyn Any + Send + Sync>);
impl Erased { pub fn new<A: ?Sized + Send + Sync + 'static>(a: Arc<A>) -> Self { Self(Box::new(a)) } pub fn get<A: ?Sized + Send + Sync + 'static>(self) -> Option<Arc<A>> { self.0.downcast().ok().map(|b| *b) } }

/// One resource or credential type, or an ability of many (`dyn SignHttp`). A new major is a new trait with the same `KEY`.
#[diagnostic::on_unimplemented(message = "`{Self}` cannot fill a need", note = "a need names a component that gives `Open`, `Pooled` or `Grant`, or an ability `dyn Trait`")]
pub trait Ability: 'static {
    type Live: ?Sized + Send + Sync + 'static;
    const KEY: &'static str;
    const MAJOR: u32;
    /// `First`, or `Lifts<dyn Old>`, or `Cuts<dyn Old>`: a new major does not compile until its owner says what becomes of the old suppliers.
    type Before: Before<Self>;
    /// What somebody has who is given one. The owner of the ability says it; without a word the catalog of every user says "not known".
    const HOLDS: Holds = Holds::Unknown;
}
/// `Login`: a secret can be read out of it, so only a connection may ask for one. `Passes`: nothing in it changes anything without a `Pass`. `Unknown`: its methods can be called by a body, and nobody has said what they do.
#[derive(Clone, Copy, PartialEq, Debug)] pub enum Holds { Login, Passes, Unknown }
impl<C: Component> Ability for C where C::Gives: Lends<C> { type Live = LiveOf<C>; const KEY: &'static str = C::KEY; const MAJOR: u32 = 1; type Before = First; const HOLDS: Holds = <C::Gives as Lends<C>>::HOLDS; }

pub struct First;
pub struct Lifts<Old: ?Sized>(PhantomData<fn(&Old)>);
pub struct Cuts<Old: ?Sized>(PhantomData<fn(&Old)>);
pub trait Before<New: ?Sized> { const LIFT: Option<LiftRow>; }
#[derive(Clone, Copy)]
pub struct LiftRow { pub key: &'static str, pub from: u32, pub by: fn(Erased) -> Option<Erased>, pub older: Option<&'static LiftRow> }
#[diagnostic::on_unimplemented(message = "`{Self}` does not say how a `{Old}` becomes one", note = "implement `Lift<{Old}>` for it, or say `type Before = Cuts<{Old}>` if old suppliers cannot serve it")]
pub trait Lift<Old: ?Sized + Ability>: Ability { fn lift(old: Arc<Old::Live>) -> Arc<Self::Live>; }
impl<New: ?Sized + Ability> Before<New> for First { const LIFT: Option<LiftRow> = { assert!(New::MAJOR == 1, "only major 1 is the first: say `Lifts<..>` or `Cuts<..>`"); None }; }
impl<New: ?Sized + Lift<Old>, Old: ?Sized + Ability> Before<New> for Lifts<Old> {
    const LIFT: Option<LiftRow> = { assert!(same(New::KEY, Old::KEY) && New::MAJOR == Old::MAJOR + 1, "a lift goes from one major of a key to the next");
        Some(LiftRow { key: Old::KEY, from: Old::MAJOR, by: |old| Some(Erased::new(New::lift(old.get::<Old::Live>()?))), older: older::<Old>() }) };
}
impl<New: ?Sized + Ability, Old: ?Sized + Ability> Before<New> for Cuts<Old> { const LIFT: Option<LiftRow> = { assert!(same(New::KEY, Old::KEY) && New::MAJOR == Old::MAJOR + 1); None }; }
const fn older<A: ?Sized + Ability>() -> Option<&'static LiftRow> { const { &<A::Before as Before<A>>::LIFT }.as_ref() }

/// What a field asks for; the way from older majors comes with the type, so nobody registers a bridge.
#[derive(Clone, Copy)]
pub struct Want { pub key: &'static str, pub major: u32, pub lifts: Option<&'static LiftRow>, pub direct: fn(&AnyArc) -> Option<Erased>, pub holds: Holds }
impl Want {
    pub const fn of<A: ?Sized + Ability>() -> Self { Self { key: A::KEY, major: A::MAJOR, lifts: older::<A>(), direct: direct::<A>, holds: A::HOLDS } }
}
fn direct<A: ?Sized + Ability>(live: &AnyArc) -> Option<Erased> { live.downcast_ref::<Direct<A::Live>>().map(|d| Erased::new(d.0.clone())) }
/// How the engine keeps a live thing: with its own type, so that `Use<Database>` finds it again.
pub struct Direct<L: ?Sized>(pub Arc<L>);

/// One row of `OFFERS`: data for the catalog, and the cast. `only` is a fact: the hosts this supplier may serve.
pub struct Offer<L: ?Sized> { pub key: &'static str, pub major: u32, pub only: &'static [&'static str], pub cast: fn(Arc<L>) -> Erased }
#[macro_export]
macro_rules! offers { ($($A:ty $(, only $h:literal)*);+ $(;)?) => { &[$($crate::ability::Offer { key: <$A as $crate::ability::Ability>::KEY, major: <$A as $crate::ability::Ability>::MAJOR, only: &[$($h),*],
    cast: |live| $crate::ability::Erased::new::<<$A as $crate::ability::Ability>::Live>(live) }),+] } }
pub type OfferInfo = (&'static str, u32, &'static [&'static str]);
pub type Lens = Arc<dyn Fn(&AnyArc) -> Option<Erased> + Send + Sync>;

/// The live value of one saved connection, in generations. A rotation publishes the next one; a revoke leaves none. `to`: a digest of where it leads.
pub struct Cell { pub id: String, pub scope: bool, to: Mutex<String>, now: Mutex<(u64, Option<AnyArc>)> }
impl Cell {
    pub fn new(id: &str, live: AnyArc) -> Arc<Self> { Self::at(id, live, String::new(), false) }
    pub fn at(id: &str, live: AnyArc, to: String, scope: bool) -> Arc<Self> { Arc::new(Self { id: id.into(), scope, to: Mutex::new(to), now: Mutex::new((1, Some(live))) }) }
    pub fn to(&self) -> String { self.to.lock().unwrap().clone() }
    pub fn moved(&self, to: String) { *self.to.lock().unwrap() = to }
    pub fn revoked(&self) -> bool { self.now.lock().unwrap().1.is_none() }
    pub fn get(&self) -> (u64, Option<AnyArc>) { self.now.lock().unwrap().clone() }
    /// Returns the old generation: it may be revoked at the provider once nobody holds it (`Arc::strong_count == 1`) or the grace is over.
    pub fn publish(&self, live: AnyArc) -> Option<AnyArc> { let mut now = self.now.lock().unwrap(); now.0 += 1; now.1.replace(live) }
    /// A stolen secret: from now on nobody gets it, and every gate that was opened with it is shut.
    pub fn revoke(&self) { let mut now = self.now.lock().unwrap(); now.0 += 1; now.1 = None }
}
/// Notes which generations a `run` read while it ran. That is the whole rotation rule: what was read then is replaced when it changes.
#[derive(Default)]
pub struct Watch { closed: AtomicBool, reads: Mutex<Vec<(Arc<Cell>, u64)>> }
impl Watch {
    pub fn close(&self) { self.closed.store(true, Ordering::SeqCst) }
    pub fn stale(&self) -> bool { self.reads.lock().unwrap().iter().any(|(c, g)| c.get().0 != *g) }
    /// The first connection it was opened with that has been revoked.
    pub fn revoked(&self) -> Option<String> { self.reads.lock().unwrap().iter().find(|(c, _)| c.get().1.is_none()).map(|(c, _)| c.id.clone()) }
    pub fn captured(&self) -> Vec<String> { self.reads.lock().unwrap().iter().map(|(c, _)| c.id.clone()).collect() }
}
#[derive(Clone)]
pub struct Link { pub cell: Arc<Cell>, pub lens: Lens, pub watch: Arc<Watch> }

/// The live thing, for as long as this borrow of the need lasts. It is no `Clone` and its lifetime ends with the need, so a client cannot keep one:
/// it keeps the `Use` and asks again.
pub struct Held<'a, L: ?Sized> { live: Arc<L>, pub generation: u64, _pin: AnyArc, _of: PhantomData<&'a ()> }
/// What a request can be sent to: a need of the form, or a client that was made on the spot (`Here`, for a sign-in).
#[diagnostic::on_unimplemented(message = "this request does not go to `{Self}`", label = "another kind of connection", note = "`type Live` of the operation has to be what this connection gives")]
pub trait Reach<L: ?Sized>: Sync { fn reach(&self) -> Result<Reached<L>, Fault>; }
pub struct Reached<L: ?Sized> { pub(crate) live: Arc<L>, pub(crate) cell: Arc<Cell>, _pin: Option<AnyArc> }
impl<A: ?Sized + Ability> Reach<A::Live> for Use<A> { fn reach(&self) -> Result<Reached<A::Live>, Fault> { let h = self.now().0.unwrap_or(Err(Fault::NotData))?; Ok(Reached { live: h.live, cell: self.link.cell.clone(), _pin: Some(h._pin) }) } }
pub struct Here<L>(Arc<L>, Arc<Cell>);
impl<L: Send + Sync + 'static> Here<L> { pub(crate) fn new(live: L) -> Self { Self(Arc::new(live), Cell::new("here", Arc::new(()))) } }
impl<L: Send + Sync + 'static> Reach<L> for Here<L> { fn reach(&self) -> Result<Reached<L>, Fault> { Ok(Reached { live: self.0.clone(), cell: self.1.clone(), _pin: None }) } }
impl<L: ?Sized> Deref for Held<'_, L> { type Target = L; fn deref(&self) -> &L { &self.live } }
pub struct Now<'a, L: ?Sized>(Option<Result<Held<'a, L>, Fault>>); // the real one waits while the connection is being opened again
impl<L: ?Sized> Unpin for Now<'_, L> {}
impl<'a, L: ?Sized> Future for Now<'a, L> { type Output = Result<Held<'a, L>, Fault>; fn poll(mut self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<Self::Output> { std::task::Poll::Ready(self.0.take().unwrap_or(Err(Fault::NotData))) } }
impl<A: ?Sized + Ability> Use<A> {
    /// The connection as it is now. Hold it for one call. The future is a named type over the live thing, not an `async fn` over `A`:
    /// with `async fn` every author's future fails with "implementation of `Ability` is not general enough" (tried, rustc 1.100).
    pub fn now(&self) -> Now<'_, A::Live> {
        let (generation, pin) = self.link.cell.get();
        let Some(pin) = pin else { return Now(Some(Err(Fault::Revoked(self.link.cell.id.clone())))) };
        if !self.link.watch.closed.load(Ordering::SeqCst) { self.link.watch.reads.lock().unwrap().push((self.link.cell.clone(), generation)) }
        let live = (self.link.lens)(&pin).and_then(Erased::get::<A::Live>).ok_or_else(|| Fault::bad(format!("{} does not give {}@{}", self.link.cell.id, A::KEY, A::MAJOR)));
        Now(Some(live.map(|live| Held { live, generation, _pin: pin, _of: PhantomData })))
    }
    /// For unit tests (behind `nebula-testing` in the real crate).
    pub fn fake(live: Arc<A::Live>) -> Self {
        Self { link: Link { cell: Cell::new("fake", Arc::new(())), lens: Arc::new(move |_| Some(Erased::new(live.clone()))), watch: Arc::default() }, of: PhantomData }
    }
}

/// Connections of one kind, made by `run` one at a time. A connection that was made with an older login is closed when it comes back. One that nobody can reset is used once: what a run has set in it must not reach the next.
pub struct Pool<L> { pub(crate) dial: Box<dyn Fn() -> Fut<'static, Result<(L, Arc<Watch>), Fault>> + Send + Sync>, reset: Option<crate::kind::ResetFn>, idle: Mutex<Vec<(L, Arc<Watch>)>> }
pub struct Lease<'a, L> { it: Option<(L, Arc<Watch>)>, pool: &'a Pool<L> }
impl<L: Send + Sync + 'static> Pool<L> {
    pub fn new(dial: Box<dyn Fn() -> Fut<'static, Result<(L, Arc<Watch>), Fault>> + Send + Sync>, reset: Option<crate::kind::ResetFn>) -> Self { Self { dial, reset, idle: Mutex::new(vec![]) } }
    pub async fn lease(&self) -> Result<Lease<'_, L>, Fault> {
        loop {
            let ready = { let mut idle = self.idle.lock().unwrap(); idle.retain(|(_, w)| !w.stale()); idle.pop() }; // stale: rotated or revoked
            let (Some(c), Some(reset)) = (ready, self.reset) else { return Ok(Lease { it: Some((self.dial)().await?), pool: self }) };
            if reset(&c.0).await.is_ok() { return Ok(Lease { it: Some(c), pool: self }) } // it cannot be made clean: it is dropped, and the next one is tried
        }
    }
}
impl<L> Deref for Lease<'_, L> { type Target = L; fn deref(&self) -> &L { match &self.it { Some((l, _)) => l, None => unreachable!() } } }
impl<L> Drop for Lease<'_, L> { fn drop(&mut self) { if let Some(c) = self.it.take() && self.pool.reset.is_some() && !c.1.stale() { self.pool.idle.lock().unwrap().push(c) } } }

pub(crate) fn offers_of<C: Component>() -> Vec<OfferInfo> { C::OFFERS.iter().map(|o| (o.key, o.major, o.only)).collect() }
/// The live thing as what an operation wants, for the engine, which knows no types.
pub(crate) fn live_of<L: ?Sized + Send + Sync + 'static>(offers: usize, offered: fn(usize, &AnyArc) -> Option<Erased>, live: &AnyArc) -> Option<Erased> {
    live.downcast_ref::<Direct<L>>().map(|d| Erased::new(d.0.clone())).or_else(|| (0..offers).filter_map(|i| offered(i, live)).find(|e| e.0.is::<Arc<L>>())) }
pub(crate) fn offered<C: Component>(row: usize, live: &AnyArc) -> Option<Erased> { Some((C::OFFERS.get(row)?.cast)(live.downcast_ref::<Direct<<C::Gives as Kind<C>>::Live>>()?.0.clone())) }

#[cfg(test)]
mod care {
    use super::*;
    #[test] fn a_connection_that_nobody_can_reset_is_used_once() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst}; static DIALS: AtomicUsize = AtomicUsize::new(0);
        let pool = |reset| Pool::<i64>::new(Box::new(|| Box::pin(async { DIALS.fetch_add(1, SeqCst); Ok((7, Arc::<Watch>::default())) })), reset); let twice = |p: Pool<i64>| { let was = DIALS.load(SeqCst); for _ in 0..2 { drop(crate::block_on(p.lease()).unwrap()) } DIALS.load(SeqCst) - was };
        assert_eq!(twice(pool(None)), 2); assert_eq!(twice(pool(Some(|_| Box::pin(async { Ok(()) })))), 1); assert_eq!(twice(pool(Some(|_| Box::pin(async { Err(crate::gate::Miss::Gone("closed".into())) })))), 2);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_running_call_keeps_its_generation_and_the_old_one_can_be_drained() {
        let live = |t: &str| Arc::new(t.to_string()) as AnyArc; let cell = Cell::new("k", live("one"));
        let watch = Arc::<Watch>::default(); let link = Link { cell: cell.clone(), watch: watch.clone(), lens: Arc::new(|l| l.clone().downcast::<String>().ok().map(Erased::new)) };
        struct Text; impl Ability for Text { type Live = String; const KEY: &'static str = "t"; const MAJOR: u32 = 1; type Before = First; }
        trait T {} impl T for Text {}
        let need = Use::<Text> { link, of: PhantomData }; let held = crate::block_on(need.now()).unwrap(); assert_eq!(watch.captured(), ["k"]); watch.close();
        let old = cell.publish(live("two")).unwrap(); assert_eq!((held.as_str(), held.generation), ("one", 1)); assert!(watch.stale() && Arc::strong_count(&old) > 1); // in use: not to be revoked yet
        assert_eq!(crate::block_on(need.now()).unwrap().as_str(), "two"); drop(held); assert_eq!(Arc::strong_count(&old), 1); assert_eq!(watch.captured().len(), 1); // reads after `run` are not captures
        cell.revoke(); assert_eq!(watch.revoked().as_deref(), Some("k")); assert!(matches!(crate::block_on(need.now()), Err(Fault::Revoked(_))));
    }
}
