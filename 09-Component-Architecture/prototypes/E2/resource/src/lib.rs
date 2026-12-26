//! Business. The resource kind, journaled operations and the operation book.
pub use component::Miss;
use component::{BoxFut, Bound, Component, Family, Fault, Form, Gives, Grip, Json, LiveSet, Needable, On, Rotation, Stop, Target, Thing, bad, stored::Entry};
use std::{any::Any, collections::{BTreeMap, BTreeSet}, future::Future, marker::PhantomData, sync::{Arc, Mutex, MutexGuard}};
pub mod http;
pub mod net;
pub mod kind { pub struct Resource; }
impl component::Kind for kind::Resource { const NAME: &'static str = "resource"; }
impl Needable for kind::Resource { const FAMILY: Family = Family::Resource; }
#[diagnostic::on_unimplemented(message = "`{Self}` says it is a resource, but does not implement `Resource`")]
pub trait Resource: Component<Kind = kind::Resource> {
    /// What operations work with. Shared by all calls; a pool, a client, a session. (`type Topology` stays as today, left out here.)
    type Live: Send + Sync + 'static;
    /// Opening only looks: `Inside` is the pass of a read. A thing whose opening changes the other side needs an end, so it is a `Scope`.
    fn open(config: &Self::Config, needs: &Self::Needs, cx: &Inside) -> impl Future<Output = Result<Self::Live, Fault>> + Send;
    fn rotated(live: &Self::Live, needs: &Self::Needs, slot: &str) -> impl Future<Output = Result<Rotation, Fault>> + Send { let _ = (live, needs, slot); async { Ok(Rotation::Replace) } }
    /// A credential below was revoked. The engine has closed the seat already; drop physical connections now, also under calls that run.
    fn cut(live: &Self::Live) -> impl Future<Output = ()> + Send { let _ = live; async {} }
    fn gives() -> Gives<Self::Live> { Gives::none() }
}

// ── what a request does to the other side is a type ─────────────────────────
#[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum Effect { Read, RecordedRead, Idempotent, Write }
pub mod does { /** Looks; not recorded. */ pub struct Read; /** Looks; the answer is kept, so a second life sees the same. */ pub struct RecordedRead; /** Changes something; the provider drops a repeated key. */ pub struct Idempotent; /** Changes something; a repeat may do it twice. */ pub struct Write; }
#[diagnostic::on_unimplemented(message = "`{Self}` is not one of `does::Read`, `does::RecordedRead`, `does::Idempotent`, `does::Write`")]
pub trait Does: Send + Sync + 'static { const EFFECT: Effect; }
macro_rules! does { ($($t:ident)*) => { $(impl Does for does::$t { const EFFECT: Effect = Effect::$t; })* } } does!(Read RecordedRead Idempotent Write);
/// Every sending method of a client asks for `Inside<impl Changes>`.
#[diagnostic::on_unimplemented(message = "this request changes something, and the operation says it only looks (`{Self}`)", note = "write `type Does = does::Idempotent` or `type Does = does::Write`")]
pub trait Changes: Does {}
impl Changes for does::Idempotent {} impl Changes for does::Write {}
/// Only the inside of a resource holds this: `open` and `Operation::send`. An action cannot make one, so it cannot go around the book.
pub struct Inside<D = does::Read> { once: String, watch: Option<(Arc<Book>, String)>, _d: PhantomData<fn() -> D> }
impl<D> Inside<D> {
    fn with(once: String, watch: Option<(Arc<Book>, String)>) -> Self { Self { once, watch, _d: PhantomData } }
    #[doc(hidden)] pub fn engine_only(_: &Grip) -> Self { Self::with(String::new(), None) }
    /// A piece of the answer for whoever watches (tokens). Not durable: the returned value is.
    pub fn piece(&self, p: &str) { if let Some((book, step)) = &self.watch { lock(&book.shown).push((step.clone(), p.into())) } }
    /// The key to send with an idempotent request: the same in every life of the step, different for every tenant.
    pub fn once(&self) -> &str { &self.once }
}
pub trait Reach<T: ?Sized + Callable> { fn reach<D>(&self, cx: &Inside<D>) -> Result<Arc<T::Live>, Fault>; }
impl<T: ?Sized + Callable> Reach<T> for On<T> { fn reach<D>(&self, _: &Inside<D>) -> Result<Arc<T::Live>, Fault> { Ok(self.peek::<T::Live>(&Grip::engine_crates_only())?.1) } }
/// What operations can be sent to: a resource type, or an ability of resources (`dyn Chat`).
pub trait Callable: Target { type Live: ?Sized + Send + Sync + 'static; }
impl<R: Resource> Callable for R { type Live = R::Live; }
#[macro_export] macro_rules! resource_ability { (dyn $t:ident = $k:literal) => {
    impl $crate::reexport::Target for dyn $t { const KEY: &'static str = $k; const FAMILY: $crate::reexport::Family = $crate::reexport::Family::Resource; const ABILITY: bool = true; }
    impl $crate::Callable for dyn $t { type Live = dyn $t; }
} }
#[doc(hidden)] pub mod reexport { pub use component::{Family, Target}; }

/// One provider call as data: the only way from an action to the outside.
#[diagnostic::on_unimplemented(message = "`{Self}` is not an operation of `{T}`")]
pub trait Operation<T: ?Sized + Callable>: Form {
    type Does: Does;
    type Output: Form;
    const KEY: &'static str;
    /// A name the provider can recognise in every run ("order-7"). Without it the key of the row is used.
    fn once_key(&self) -> Option<String> { None }
    /// Sends, and gives back what came, unread.
    fn send(&self, live: &T::Live, cx: &Inside<Self::Does>) -> impl Future<Output = Result<Json, Miss>> + Send;
    /// Reads the answer, after the book has it. A later build with a better reader goes on from here.
    fn answer(raw: &Json) -> Result<Self::Output, Fault> { Self::Output::read(raw) }
}
pub trait Run<T: ?Sized + Callable> {
    fn run<O: Operation<T>>(&self, op: O) -> impl Future<Output = Result<O::Output, Fault>> + Send;
    /// The second call of one operation in one step needs a name; the book finds rows by name, never by order.
    fn run_as<O: Operation<T>>(&self, name: &str, op: O) -> impl Future<Output = Result<O::Output, Fault>> + Send;
}
impl<T: ?Sized + Callable> Run<T> for On<T> {
    fn run<O: Operation<T>>(&self, op: O) -> impl Future<Output = Result<O::Output, Fault>> + Send { self.run_as("", op) }
    async fn run_as<O: Operation<T>>(&self, name: &str, op: O) -> Result<O::Output, Fault> {
        let (effect, live) = (O::Does::EFFECT, self.peek::<T::Live>(&Grip::engine_crates_only()));
        let looks = matches!(effect, Effect::Read | Effect::RecordedRead);
        let Some(desk) = self.desk().and_then(|d| d.downcast_ref::<Desk>()) else {
            // While a resource opens or a credential is obtained there is no book. Looking is fine, changing something is not.
            if !looks && !self.desk().is_some_and(|d| d.is::<component::needs::Unbooked>()) { return bad(format!("`{}` changes something, and there is no operation book here", O::KEY)) }
            return match op.send(&*live?.1, &Inside::with(op.once_key().unwrap_or_default(), None)).await { Ok(raw) => O::answer(&raw), Err(Miss::Crash) => Err(Stop::Crash.into()), Err(Miss::Unknown(_)) if !looks => Err(Stop::Unsettled { key: O::KEY.into(), again: false }.into()), Err(Miss::NotSent(m) | Miss::Refused(m) | Miss::Unknown(m)) => bad(m) } };
        let (key, request, first) = match desk.claim(self.id(), self.edit(), O::KEY, name, effect, op.write(), live.is_ok())? { Claim::Answer(key, raw) => return desk.read::<T, O>(key, &raw), Claim::Refused(m) => return bad(m), Claim::Send { key, request, first } => (key, request, first) };
        let live = match live { Ok(l) => l.1, Err(Fault::Stop(s)) => return Err(desk.stop(s)), Err(e) => return Err(e) };
        // The committed request wins: a second life sends what the first one sent, not what it would write today.
        let op = if first { op } else { match O::read(&request) { Ok(o) => o, Err(_) => return Err(desk.stop(Stop::Unsettled { key, again: false })) } };
        let once = op.once_key().map_or_else(|| key.clone(), |k| format!("{}{k}", desk.tenant));
        let end = op.send(&live, &Inside::with(once, Some((desk.book.clone(), desk.step.clone())))).await;
        match end {
            Ok(raw) => { desk.book.set(&key, State::Done(raw.clone())); desk.read::<T, O>(key, &raw) }
            Err(Miss::Crash) => Err(desk.stop(Stop::Crash)),
            Err(Miss::Refused(m)) => { desk.book.set(&key, State::Refused(m.clone())); bad(m) }
            Err(Miss::NotSent(m)) if first => { lock(&desk.book.rows).remove(&key); bad(m) }
            Err(Miss::Unknown(m)) if effect == Effect::Read => bad(format!("no answer: {m}")),
            Err(Miss::NotSent(_) | Miss::Unknown(_)) => Err(desk.stop(Stop::Unsettled { key, again: effect != Effect::Write })),
        }
    }
}

/// The durable operation book (the ledger of today, reduced to what the claims need).
#[derive(Default)] pub struct Book { rows: Mutex<BTreeMap<String, Row>>, halted: Mutex<BTreeSet<String>>, /** Stands for the live channel to the UI. */ pub shown: Mutex<Vec<(String, String)>> }
#[derive(Clone, Debug, PartialEq)] pub enum State { Maybe, /** The answer as it came. */ Done(Json), Refused(String) }
#[derive(Clone, Debug)] pub struct Row { pub step: String, pub on: String, pub edit: u32, pub op: &'static str, pub effect: Effect, pub request: Json, pub state: State }
impl Row { pub fn changes(&self) -> bool { matches!(self.effect, Effect::Idempotent | Effect::Write) } }
enum Claim { Answer(String, Json), Refused(String), Send { key: String, request: Json, first: bool } }
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> { m.lock().unwrap_or_else(|e| e.into_inner()) }
/// A name that came from data cannot reach into the key of its neighbour.
pub fn clean(name: &str) -> String { name.replace('%', "%25").replace('/', "%2F").replace('#', "%23") }
impl Book {
    pub fn rows(&self) -> BTreeMap<String, Row> { lock(&self.rows).clone() }
    fn set(&self, key: &str, state: State) { if let Some(r) = lock(&self.rows).get_mut(key) { r.state = state } }
    /// All rows of `at` and of everything below it.
    pub fn below(&self, at: &str) -> Vec<(String, Row)> { let from = format!("{at}/"); lock(&self.rows).range(from.clone()..).take_while(|(k, _)| k.starts_with(&from)).map(|(k, r)| (k.clone(), r.clone())).collect() }
    /// Sent, end unknown, and it changes something.
    pub fn open(&self, at: &str) -> Vec<(String, Row)> { self.below(at).into_iter().filter(|(_, r)| r.state == State::Maybe && r.changes()).collect() }
    /// From here on, `at` and everything below it only replays.
    pub fn halt(&self, at: &str) { lock(&self.halted).insert(at.into()); }
    pub fn is_halted(&self, at: &str) -> bool { let h = lock(&self.halted); at.match_indices('/').map(|(i, _)| &at[..i]).chain([at]).any(|p| h.contains(p)) }
    /// A person looked at the other side: it happened and this is the answer, or it did not.
    pub fn decide(&self, key: &str, happened: Option<Json>) { match happened { Some(raw) => self.set(key, State::Done(raw)), None => { lock(&self.rows).remove(key); } } }
    pub fn forget(&self, which: impl Fn(&Row) -> bool) { lock(&self.rows).retain(|_, r| !which(r)) }
}
/// One step of one node writes here. A new life of the step gets a new desk over the same rows.
pub struct Desk { pub book: Arc<Book>, pub step: String, tenant: String, ending: bool, used: Mutex<BTreeSet<String>>, left: Mutex<BTreeSet<String>>, stopped: Mutex<Option<Stop>> }
impl Desk {
    pub fn new(book: Arc<Book>, step: String, tenant: &str) -> Arc<Self> { let left = book.open(&step).into_iter().filter(|(_, r)| r.step == step).map(|(k, _)| k).collect(); Arc::new(Self { book, step, tenant: tenant.into(), ending: false, used: Mutex::default(), left: Mutex::new(left), stopped: Mutex::default() }) }
    /// The desk of `cancel`, `unregister` and `leave`: the one place where a halted node may still send.
    pub fn ending(book: Arc<Book>, step: String, tenant: &str) -> Arc<Self> { Arc::new(Self { book, step, tenant: tenant.into(), ending: true, used: Mutex::default(), left: Mutex::default(), stopped: Mutex::default() }) }
    pub fn any(self: &Arc<Self>) -> Arc<dyn Any + Send + Sync> { self.clone() }
    fn stop(&self, s: Stop) -> Fault { lock(&self.stopped).get_or_insert(s.clone()); Fault::Stop(s) }
    /// Asked after the body, whatever the body said: a stop it swallowed, or an open row it did not ask for again.
    pub fn verdict(&self) -> Option<Stop> { lock(&self.stopped).clone().or_else(|| lock(&self.left).iter().next().map(|k| Stop::Unsettled { key: k.clone(), again: false })) }
    fn read<T: ?Sized + Callable, O: Operation<T>>(&self, key: String, raw: &Json) -> Result<O::Output, Fault> {
        O::answer(raw).map_err(|e| match (e, O::Does::EFFECT) { (Fault::Bad(why), Effect::Idempotent | Effect::Write) => self.stop(Stop::Unread { key, why }), (e, _) => { lock(&self.book.rows).remove(&key); e } }) }
    #[allow(clippy::too_many_arguments)]
    fn claim(&self, on: &str, edit: u32, op: &'static str, name: &str, effect: Effect, request: Json, alive: bool) -> Result<Claim, Fault> {
        if let Some(s) = &*lock(&self.stopped) { return Err(Fault::Stop(s.clone())) }        // nobody acts on an unknown end
        let key = format!("{}/{on}/{op}{}{}", self.step, if name.is_empty() { "" } else { "#" }, clean(name));
        if !lock(&self.used).insert(key.clone()) { return bad(format!("`{op}` ran twice in one step; name the second one: `run_as(\"…\", …)`")) }
        if effect == Effect::Read { return Ok(Claim::Send { key, request, first: true }) }
        lock(&self.left).remove(&key);
        let mut rows = lock(&self.book.rows);
        match rows.get(&key) {
            Some(Row { state: State::Done(raw), .. }) => Ok(Claim::Answer(key, raw.clone())),
            Some(Row { state: State::Refused(m), .. }) => Ok(Claim::Refused(m.clone())),
            // The old class counts as well as the new one, and so does the address: a person who edited the connection may have pointed it elsewhere.
            Some(r) if (effect == Effect::Write || r.effect == Effect::Write || r.edit != edit) && r.changes() => Err(self.stop(Stop::Unsettled { key, again: false })),
            Some(r) => Ok(Claim::Send { key, request: r.request.clone(), first: false }),
            None => {
                if let Some(old) = lock(&self.left).iter().next() { let key = old.clone(); drop(rows); return Err(self.stop(Stop::Unsettled { key, again: false })) }
                if !self.ending && self.book.is_halted(&self.step) { return Err(self.stop(Stop::Halted)) }
                if alive { rows.insert(key.clone(), Row { step: self.step.clone(), on: on.into(), edit, op, effect, request: request.clone(), state: State::Maybe }); }
                Ok(Claim::Send { key, request, first: true })
            }
        }
    }
}
pub struct AsThing<R>(PhantomData<fn() -> R>);
impl<R> Default for AsThing<R> { fn default() -> Self { Self(PhantomData) } }
fn own<R: Resource>(live: &LiveSet) -> Option<&Arc<R::Live>> { live.by_target.get(R::KEY).and_then(|l| l.downcast_ref()) }
impl<R: Resource> Thing for AsThing<R> {
    fn entry(&self) -> Entry { component::stored::admit::<R>().unwrap_or_else(|e| unreachable!("admitted at registration: {e:?}")) }
    fn gives(&self) -> Vec<(&'static str, std::any::TypeId)> { R::gives().abilities() }
    fn open<'a>(&'a self, config: &'a Json, bound: &'a Bound) -> BoxFut<'a, Result<LiveSet, Fault>> { Box::pin(async move {
        Ok(R::gives().live_set(R::KEY, Arc::new(R::open(&R::Config::read(config)?, &component::gives::needs_of::<R>(bound)?, &Inside::with(String::new(), None)).await?)))
    }) }
    fn rotated<'a>(&'a self, live: &'a LiveSet, bound: &'a Bound, slot: &'a str) -> BoxFut<'a, Result<Rotation, Fault>> { Box::pin(async move {
        match own::<R>(live) { Some(l) => R::rotated(l, &component::gives::needs_of::<R>(bound)?, slot).await, None => Ok(Rotation::Replace) }
    }) }
    fn cut<'a>(&'a self, live: &'a LiveSet) -> BoxFut<'a, ()> { Box::pin(async move { if let Some(l) = own::<R>(live) { R::cut(l).await } }) }
}
