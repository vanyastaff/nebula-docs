//! Wires, connections, credentials, and the line that a verb is given.
use crate::*;
use std::{any::Any, collections::BTreeSet, marker::PhantomData, sync::{Arc, Mutex, RwLock}};

/// Proof that the engine is calling, and what a wire may ask of it. The fields are private and the type is not `Clone`: a plugin can name it, never make it.
pub struct Pass { pub(crate) host: Arc<dyn Host>, pub(crate) call: String }
impl Pass {
    /// The bytes behind a `Blob`, piece by piece, while they are sent. A request of 5 GB is never in memory and never in the ledger.
    pub fn bytes(&self, blob: &Blob, at: u64, into: &mut [u8]) -> Result<usize> { let n = (blob.len.saturating_sub(at)).min(into.len() as u64) as usize; self.host.bytes(&blob.id, blob.from + at, &mut into[..n]) }
    /// The other way: a large answer goes into a file while it arrives, and the answer holds the `Blob`.
    pub fn store(&self, blob: Option<Blob>, more: &[u8]) -> Result<Blob> { let len = blob.as_ref().map_or(0, |b| b.len); Ok(Blob { id: self.host.ink(blob.as_ref().map(|b| b.id.as_str()), more)?, from: 0, len: len + more.len() as u64 }) }
    /// A piece of the answer for people who watch (tokens). It may get lost; what counts is the answer.
    pub fn show(&self, part: &str) { self.host.show(&self.call, part) }
    pub fn clear(&self, j: &Json) -> String { if let Json::Clear(q) = j { q.open(Unseal).to_owned() } else { String::new() } }
    /// The secret behind a `Json::Hidden` in a request: only of a login that this call was given, and only for a host that the owner of the login has named.
    pub fn reveal(&self, name: &str, to: &str) -> Result<String> { self.host.hidden(&self.call, name, to) }
}
/// A secret in the form of a credential. It has no `Debug`, and only a wire can open it.
pub struct Sealed(String);
impl Sealed { pub fn open(&self, _: &Pass) -> &str { &self.0 } }
impl Form for Sealed { const SHAPE: Shape = Shape::Sealed; fn read(j: &Json) -> Result<Self> { if let Json::Clear(q) = j { Ok(Sealed(q.open(Unseal).to_owned())) } else { String::read(j).map(Sealed) } } fn write(&self) -> Json { Json::Clear(Quiet::new(self.0.clone())) } }
impl From<Sealed> for Json { fn from(s: Sealed) -> Json { s.write() } }

/// A text of an answer that must not be printed or stored in the clear. For wires.
pub fn sealed(t: String) -> Json { Json::Clear(Quiet::new(t)) }
/// A request is data, so it is a `Form`: the ledger stores it, a person approves it, a test looks at it, and after a crash the **stored** one is sent. It holds no secret.
pub trait Ask: Form { type Answer: Form; /** for a keyed request: how many seconds the other side remembers the key. After that nobody repeats it. */ fn good_for(&self) -> Option<u64> { None }
    /** Is it a request at all? Asked before it is written down and before anything is sent: an http path that would leave its place is refused here. */ fn check(&self) -> Result<()> { Ok(()) } }
/// One way to talk to the outside: http, postgres, kafka, one per vendor SDK. A wire crate is the only code with a socket.
pub trait Wire: Sized + Send + Sync + 'static {
    const KEY: &'static str;
    type Target: Target<Wire = Self>;           // where, and as whom; plain values and `On<login>`s
    type Client: Send + Sync + 'static;         // the pool, the SDK client, the member of a consumer group; it never leaves this trait
    type Read: Ask;                             // cannot change anything
    type Write: Ask;
    type Keyed: Ask<Answer = <Self::Write as Ask>::Answer>;                    // a write that says where the once-key goes; `NoKey<_>` if there is no place
    /// Every login that is read in here is written down, and `open` runs again when one of them changes. So an SDK that takes its keys once is fine.
    fn open(to: Self::Target, pass: &Pass) -> impl Future<Output = Result<Self::Client>> + Send;
    fn read(client: &Self::Client, ask: Self::Read, pass: &Pass) -> impl Future<Output = Result<<Self::Read as Ask>::Answer, Miss>> + Send;
    fn write(client: &Self::Client, ask: Put<Self>, pass: &Pass) -> impl Future<Output = Result<<Self::Write as Ask>::Answer, Miss>> + Send;
    /// After a lost answer: has it arrived? `Some`: yes, and this is the answer. `None`: it never did, it is sent again. An error: nobody can tell, a person decides. (From B.)
    fn find(client: &Self::Client, ask: Put<Self>, pass: &Pass) -> impl Future<Output = Result<Option<<Self::Write as Ask>::Answer>, Miss>> + Send { let _ = (client, ask, pass); async { Err(Miss::Unknown("this wire cannot look it up".into())) } }
    /// A login below was **revoked**: drop every physical connection now, also those in use. What was on its way ends as `Unknown`.
    fn shut(client: &Self::Client);
    /// What an open connection of this wire can do for others: an SSH session can dial (R3).
    const OFFERS: &'static [Ability<Self::Client>] = &[];
}
/// A wire whose client can be pinned to one session (a transaction, a browser window). The session is a `Client` too, so every verb works on it unchanged (N18).
pub trait Sessions: Wire {
    /// Does ending without `keep` undo everything? True for a transaction. False for a browser: what was clicked stays clicked.
    const UNDOES: bool;
    fn begin(client: &Self::Client, pass: &Pass) -> impl Future<Output = Result<Self::Client>> + Send;
    fn end(session: &Self::Client, keep: bool, pass: &Pass) -> impl Future<Output = Result<(), Miss>> + Send;
}
pub trait Target: Send + Sync + 'static { type Wire: Wire<Target = Self>;
    /// Where requests go, in words for a person: address and database, no login. An open write is never repeated at another place, and who says yes reads it.
    fn place(&self) -> String; }
pub enum Put<W: Wire> { Write(W::Write), Keyed(W::Keyed, String) }
/// The keyed request of a wire that has no place for a key. `Step<Once>` cannot be sent there at all.
pub struct NoKey<A>(std::convert::Infallible, PhantomData<fn() -> A>);
impl<A> NoKey<A> { pub fn never(&self) -> ! { match self.0 {} } }
impl<A: Form> Form for NoKey<A> { const SHAPE: Shape = Shape::Fields(&[]); fn read(_: &Json) -> Result<Self> { Err(Fault::wrong("this wire has no keyed request")) } fn write(&self) -> Json { self.never() } }
impl<A: Form> Ask for NoKey<A> { type Answer = A; }
/// The wire must say which one it was. Same classification as `OperationError` today. A `Fault` before the first byte (`?` on a login) is `NotSent`.
#[derive(Debug)] pub enum Miss { NotSent(Fault), Refused(String), /** what the request names does not exist any more */ Gone(String), Unknown(String) }
impl Miss { pub fn not_sent(why: impl Into<String>) -> Miss { Miss::NotSent(Fault::new(Why::Later, why)) } }
impl From<Fault> for Miss { fn from(f: Fault) -> Miss { Miss::NotSent(f) } }

/// From form and logins to a target. No I/O, no client. It is a component like the others.
pub trait Connection: Component + Sync { type Wire: Wire; fn reach(self) -> Result<<Self::Wire as Wire>::Target>; }
pub type Got1<C> = <<<C as Connection>::Wire as Wire>::Read as Ask>::Answer;
pub type Wrote<C> = <<<C as Connection>::Wire as Wire>::Write as Ask>::Answer;
pub struct Line<C: Connection> { pub(crate) client: Arc<<C::Wire as Wire>::Client>, pub(crate) place: String }

/// Whatever `On<_>` can stand on: a connection, a secret, or what several secrets can do (`dyn SignHttp`).
#[diagnostic::on_unimplemented(message = "`{Self}` is not something to be on", note = "it is no connection, no secret and no ability; plain data needs no `On<_>`")]
pub trait Reach: Send + Sync + 'static { const KEY: &'static str; type Live: ?Sized + Send + Sync + 'static; }
impl<C: Connection> Reach for C { const KEY: &'static str = <C as Component>::KEY; type Live = Line<C>; }

/// The live thing can be exchanged under everybody who holds it (S4). A request on its way keeps the one it took.
pub struct Cell<L: ?Sized>(RwLock<Arc<L>>);
impl<L: ?Sized> Cell<L> {
    pub fn new(l: Arc<L>) -> Self { Cell(RwLock::new(l)) }
    fn now(&self) -> Arc<L> { Arc::clone(&self.0.read().unwrap_or_else(std::sync::PoisonError::into_inner)) }
    pub fn put(&self, l: Arc<L>) { *self.0.write().unwrap_or_else(std::sync::PoisonError::into_inner) = l }
}

/// **What `&self` is.** A line to somebody's connection, lent for one call: the connection's id, its live cell, and the ledger of this call.
/// All fields are private, there is no `Deref`, it is not `Clone`. A verb can `read`, `send` for one `Step`, and `keep` for one `Hold`.
pub struct On<T: Reach + ?Sized> { pub(crate) cell: Arc<Cell<T::Live>>, pub(crate) id: String, pub(crate) cx: Arc<CallCx> }

impl<T: Reach + ?Sized> On<T> {
    pub(crate) fn of(cx: &Arc<CallCx>, need: &Json, name: &str) -> Result<Self> {
        let id = ["id", "node"].iter().find_map(|k| need.get(k).as_str()).ok_or_else(|| Fault::wrong(format!("`{name}` needs a `{}`", T::KEY)))?;
        let cell = cx.host.live(id, T::KEY)?.downcast::<Cell<T::Live>>().map_err(|_| Fault::wrong(format!("{id} is no `{}`", T::KEY)))?;
        Ok(On { cell, id: id.to_owned(), cx: Arc::clone(cx) })
    }
    /// The secret or signer itself, for one host. Only a wire can be here: nobody else has a `Pass`. The engine compares the host with the list of the owner.
    pub fn now(&self, to: &str, _: &Pass) -> Result<Arc<T::Live>> { self.cx.host.may(&self.id, Some(to))?; self.cx.touch(&self.id, false); Ok(self.cell.now()) }
    pub fn id(&self) -> &str { &self.id }
    fn pass(&self) -> Pass { Pass { host: Arc::clone(&self.cx.host), call: self.cx.id.clone() } }
}
impl<S: Secret> On<S> {
    /// One field of a secret, for a request that needs it in its body: a **name**, which only the wire turns into the secret, and only for a host on its list.
    pub fn name(&self, field: &str) -> Json { Json::Hidden(format!("of:{}/{field}", self.id)) }
}
impl<C: Connection> On<C> {
    /// Reads as often as it likes. In a verb that also writes, the answer or the refusal is kept, so a second run of the body sees what the first one saw.
    pub async fn read(&self, ask: <C::Wire as Wire>::Read) -> Result<Got1<C>> { ask.check()?; let (line, pass) = (self.cell.now(), self.pass()); self.kept(&ask.write(), || C::Wire::read(&line.client, ask, &pass)).await }
    /// A read that a crate brings to a wire of somebody else. That it only reads is the word of that crate, so the right to ask it stands on the card (`Look<R>`; B's `Claims`, first tried in A by judge 1).
    pub async fn look<R: Bring<Wire = C::Wire>>(&self, _: &Look<R>, ask: R) -> Result<R::Answer> {
        const { assert!(matches!(R::CLASS, Class::Read), "only a request of the class `Read` is asked with `look`; a write needs a `Step<_>`") };
        ask.check()?; let (line, pass) = (self.cell.now(), self.pass()); self.kept(&Json::map([(R::KEY, ask.write())]), || ask.go(&line.client, "", &pass)).await
    }
    async fn kept<A: Form, F: Future<Output = Result<A, Miss>> + Send>(&self, ask: &Json, go: impl FnOnce() -> F) -> Result<A> {
        let label = self.cx.reading(&self.id, ask);
        let host = &self.cx.host;
        if let Some(seen) = label.as_ref().and_then(|l| host.seen(l)) { return match (seen.get("refused").as_str(), seen.get("gone").as_str()) { (Some(w), _) => Err(Fault::new(Why::Refused, w)), (_, Some(w)) => Err(Fault::new(Why::Gone, w)), _ => Form::read(seen.get("ok")) } }
        host.may(&self.id, None)?; self.cx.touch(&self.id, true);
        let said = go().await;
        if let Some(l) = &label { match &said { Ok(a) => host.see(l, Json::map([("ok", a.write())]))?, Err(Miss::Refused(w)) => host.see(l, Json::map([("refused", w.write())]))?, Err(Miss::Gone(w)) => host.see(l, Json::map([("gone", w.write())]))?, _ => {} } }
        said.map_err(no_answer)
    }
    /// One write. It takes the step **by value**, and commits a row "maybe" with the request before the first byte leaves.
    /// Only the first attempt can be refused. When a *repeat* is refused or does not leave the house, the first may still have happened: the row stays open.
    pub async fn send<E: Right<C::Wire>>(&self, step: Step<E>, ask: E::Ask) -> Result<<E::Ask as Ask>::Answer> {
        if step.row.call != self.cx.id { return Err(Fault::wrong("this step belongs to another call")) }
        ask.check()?;
        let host = &self.cx.host;
        host.may(&self.id, None)?; self.cx.touch(&self.id, true);
        let (line, name) = (self.cell.now(), &step.row.step);
        let intent = Intent { on: self.id.clone(), wire: E::BRINGS.map_or(C::Wire::KEY, |b| b.key), class: E::CLASS, ask: ask.write(), place: line.place.clone(), good_for: ask.good_for() };
        let (key, ask, again) = match host.open(&step.row, &intent)? { Opening::Known(answer) => return Form::read(&answer).map_err(|f| Fault::new(Why::Unread, f.text)), Opening::Go { key, stored: None } => (key, ask, false),
            Opening::Find { key, ask: old, cancelled, why } => { let read = || -> Result<E::Ask> { Form::read(&old).map_err(|f| Fault::new(Why::Held, format!("this build cannot read the stored request of `{name}`: {}", f.text))) };
                match E::find(&line.client, read()?, key.clone(), &self.pass()).await { Ok(Some(answer)) => { host.settle(&step.row, Ended::Done(answer.write()))?; return Ok(answer) }
                    Ok(None) if cancelled => { host.settle(&step.row, Ended::NotSent)?; return Err(Fault::new(Why::Over, format!("cancelled; `{name}` never arrived"))) }
                    Ok(None) => (key, read()?, true), Err(_) => return Err(Fault::new(Why::Unknown, why)) } }
            Opening::Go { key, stored: Some(old) } => (key, Form::read(&old).map_err(|f| Fault::new(Why::Held, format!("this build cannot read the stored request of `{name}`: {}", f.text)))?, true) };
        let open = |w: String| Err(Fault::new(Why::Unknown, format!("the repeat of `{name}` was no success ({w}); the first may have happened")));
        let no = |why, w: String| { let f = Fault::new(why, w); host.settle(&step.row, Ended::Refused(f.clone()))?; Err(f) };
        match E::go(&line.client, ask, key, &self.pass()).await {
            Ok(answer) => { host.settle(&step.row, Ended::Done(answer.write()))?; Ok(answer) }
            Err(Miss::Gone(w)) if !again || name == "end" => no(Why::Gone, w),
            Err(Miss::Refused(w)) if !again => no(Why::Refused, w),
            Err(Miss::NotSent(f)) if !again => { host.settle(&step.row, Ended::NotSent)?; Err(f) }
            Err(Miss::Gone(w) | Miss::Refused(w)) => open(w), Err(Miss::NotSent(f)) => open(f.text),
            Err(Miss::Unknown(w)) => Err(Fault::new(Why::Unknown, w)),
        }
    }
    fn opened<X: Ends<On = C>>(&self, x: &X) -> Result<Opened> { let end = x.end(); end.check()?; Ok(Opened { on: self.id.clone(), end: end.write(), thing: x.write(), by: Json::Null }) }
    /// "This job runs over there": the only way to make a `Ticket`, and it names the connection the job is on.
    pub fn ticket<J: Job<On = C>>(&self, job: J) -> Ticket<J> { Ticket(self.opened(&job), PhantomData) }
    /// Letters are proved with the secret of the door, or with one that the service gave: `.proved_by(made.secret)`.
    pub fn hook<H: Hears + Ends<On = C>>(&self, hook: H) -> Hook<H> { Hook(self.opened(&hook), PhantomData) }
    /// Something is open outside while the body goes on (an upload in parts, a cluster). If the call fails or is cancelled, the engine ends it.
    pub fn keep<X: Ends<On = C>>(&self, hold: Hold<X>, open: X) -> Result<Kept<X>> { let Row { call, step } = hold.row; self.cx.host.keep(&call, &step, Some(self.opened(&open)?))?; Ok(Kept { open, call, step, host: Arc::clone(&self.cx.host) }) }
}
fn no_answer(m: Miss) -> Fault { match m { Miss::Refused(w) => Fault::new(Why::Refused, w), Miss::Gone(w) => Fault::new(Why::Gone, w), Miss::NotSent(f) => f, Miss::Unknown(w) => Fault::new(Why::Later, w) } }
impl<C: Connection> On<C> where C::Wire: Sessions {
    /// The same connection, pinned. The engine lends it to the nodes of the scope and ends it: kept when all are done, dropped otherwise.
    pub async fn begin(&self) -> Result<Open<C>> { let pass = Arc::new(self.pass()); let line = self.cell.now(); Ok(Open { session: Arc::new(C::Wire::begin(&line.client, &pass).await?), pass, place: line.place.clone() }) }
}
pub struct Open<C: Connection> { session: Arc<<C::Wire as Wire>::Client>, pass: Arc<Pass>, place: String }
#[derive(Clone)] pub struct Pinned { pub live: Arc<dyn Live>, pub undoes: bool, pub end: Arc<dyn Fn(bool) -> BoxFut<'static, Result<(), Miss>> + Send + Sync> }
impl std::fmt::Debug for Pinned { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("Pinned") } }
impl PartialEq for Pinned { fn eq(&self, o: &Pinned) -> bool { Arc::ptr_eq(&self.live, &o.live) } }
impl<C: Connection> Reply for Open<C> where C::Wire: Sessions { type Gives = (); const KIND: Kind = Kind::Open;
    fn settle(self) -> Settled { let (s, pass) = (Arc::clone(&self.session), self.pass); Settled::Open(Pinned { undoes: <C::Wire as Sessions>::UNDOES, live: line::<C>(self.session, self.place).into(),
        end: Arc::new(move |keep| { let (s, pass) = (Arc::clone(&s), Arc::clone(&pass)); Box::pin(async move { C::Wire::end(&s, keep, &pass).await }) }) }) } }

// ── steps: the right to write once; holds: the right to leave one thing open ───────────────────
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class { Read, Write, Again, Once }
/// What a repeat does to the other side. `CLASS` says what the engine may do with a "maybe".
#[diagnostic::on_unimplemented(message = "`{Self}` does not say what a repeat does", note = "use `Step<Once>`, `Step<Again>`, `Step<Write>`, or a request of your own that implements `Bring`")]
pub trait Effect: Send + 'static { const CLASS: Class; const BRINGS: Option<Brought> = None; }
/// The right `E` on the wire `W`: which request it takes, and how that is sent. The three rights of every wire speak the wire's own language.
#[diagnostic::on_unimplemented(message = "`{Self}` cannot be sent on `{W}`", note = "a brought request belongs to one wire; its connection must stand on that wire")]
pub trait Right<W: Wire>: Effect { type Ask: Ask;
    fn find(c: &W::Client, ask: Self::Ask, key: String, pass: &Pass) -> impl Future<Output = Result<Option<<Self::Ask as Ask>::Answer>, Miss>> + Send;
    fn go(c: &W::Client, ask: Self::Ask, key: String, pass: &Pass) -> impl Future<Output = Result<<Self::Ask as Ask>::Answer, Miss>> + Send; }
/// Nobody can tell after a lost answer: the call stops and a person decides.
pub struct Write;
/// A repeat changes nothing (PUT, DELETE, adding a label): sent again.
pub struct Again;
/// The other side knows the key: sent again with the same key. Takes only a request that says where the key goes.
pub struct Once;
impl Effect for Write { const CLASS: Class = Class::Write; } impl Effect for Again { const CLASS: Class = Class::Again; } impl Effect for Once { const CLASS: Class = Class::Once; }
impl<W: Wire> Right<W> for Write { type Ask = W::Write; fn find(c: &W::Client, a: W::Write, _: String, p: &Pass) -> impl Future<Output = Result<Option<<W::Write as Ask>::Answer>, Miss>> + Send { W::find(c, Put::Write(a), p) }
    fn go(c: &W::Client, a: W::Write, _: String, p: &Pass) -> impl Future<Output = Result<<W::Write as Ask>::Answer, Miss>> + Send { W::write(c, Put::Write(a), p) } }
impl<W: Wire> Right<W> for Again { type Ask = W::Write; fn find(c: &W::Client, a: W::Write, _: String, p: &Pass) -> impl Future<Output = Result<Option<<W::Write as Ask>::Answer>, Miss>> + Send { W::find(c, Put::Write(a), p) }
    fn go(c: &W::Client, a: W::Write, _: String, p: &Pass) -> impl Future<Output = Result<<W::Write as Ask>::Answer, Miss>> + Send { W::write(c, Put::Write(a), p) } }
impl<W: Wire> Right<W> for Once { type Ask = W::Keyed; fn find(c: &W::Client, a: W::Keyed, k: String, p: &Pass) -> impl Future<Output = Result<Option<<W::Write as Ask>::Answer>, Miss>> + Send { W::find(c, Put::Keyed(a, k), p) }
    fn go(c: &W::Client, a: W::Keyed, k: String, p: &Pass) -> impl Future<Output = Result<<W::Write as Ask>::Answer, Miss>> + Send { W::write(c, Put::Keyed(a, k), p) } }
/// **A request that a crate brings to a wire of somebody else** (from E, narrowed): one more SDK operation, a key in an odd place, an answer in an odd form. The connection, its row and its login stay the owner's.
/// It is data like every request, it stands on the card of each verb that may send it (`copy: Step<CopyObject>`), and its class is said once, here. `go` is lent the client; no body ever is.
pub trait Bring: Ask { type Wire: Wire; const KEY: &'static str; const CLASS: Class; fn go(self, client: &<Self::Wire as Wire>::Client, key: &str, pass: &Pass) -> impl Future<Output = Result<Self::Answer, Miss>> + Send;
    /// The same question as `Wire::find`, for this request.
    fn find(self, client: &<Self::Wire as Wire>::Client, key: &str, pass: &Pass) -> impl Future<Output = Result<Option<Self::Answer>, Miss>> + Send { let _ = (self, client, key, pass); async { Err(Miss::Unknown("nobody can look it up".into())) } } }
impl<R: Bring> Effect for R { const CLASS: Class = { assert!(!matches!(R::CLASS, Class::Read), "a read needs no step: ask it with `look`"); R::CLASS }; const BRINGS: Option<Brought> = Some(Brought { key: R::KEY, ask: &R::SHAPE, answer: &<R::Answer as Form>::SHAPE }); }
impl<R: Bring> Right<R::Wire> for R { type Ask = R; async fn find(c: &<R::Wire as Wire>::Client, ask: R, key: String, pass: &Pass) -> Result<Option<R::Answer>, Miss> { Bring::find(ask, c, &key, pass).await }
    async fn go(c: &<R::Wire as Wire>::Client, ask: R, key: String, pass: &Pass) -> Result<R::Answer, Miss> { ask.go(c, &key, pass).await } }

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Row { pub call: String, pub step: String }
/// The right to one write, named after the argument. Not `Clone`, no constructor: `send` uses it up.
#[must_use = "a step that is not sent is a row in the catalog that never happens"]
pub struct Step<E: Effect> { pub(crate) row: Row, pub(crate) kind: PhantomData<E> }
/// The right to ask what another crate calls a read.
pub struct Look<R>(pub(crate) PhantomData<fn() -> R>);
impl<R: Bring> Arg<AsNeed> for Look<R> { const SPEC: Spec = Spec::Look; const BRINGS: Option<Brought> = Some(Brought { key: R::KEY, ask: &R::SHAPE, answer: &<R::Answer as Form>::SHAPE }); fn take(_: &mut Args, _: &'static str) -> Result<Self> { Ok(Look(PhantomData)) } }
/// As many writes as there are keys. The key must come from the data (`"part-3"`), never from a counter of attempts.
pub struct Steps<E: Effect> { pub(crate) row: Row, pub(crate) used: Mutex<Vec<String>>, pub(crate) kind: PhantomData<E> }
impl<E: Effect> Steps<E> {
    /// All of them at once: a key that stands twice is refused before the first request leaves.
    pub fn each<K: std::fmt::Display>(&self, keys: impl IntoIterator<Item = K>) -> Result<Vec<Step<E>>> { keys.into_iter().map(|k| self.at(k)).collect() }
    pub fn at(&self, key: impl std::fmt::Display) -> Result<Step<E>> {
        let key = key.to_string();
        let mut used = lock(&self.used);
        if used.contains(&key) { return Err(Fault::wrong(format!("the step `{}` was used twice with the key `{key}`", self.row.step))) }
        used.push(key.clone());
        Ok(Step { row: Row { call: self.row.call.clone(), step: format!("{}[{key}]", self.row.step) }, kind: PhantomData })
    }
}
impl<E: Effect> Arg<AsNeed> for Step<E> { const SPEC: Spec = Spec::Step(E::CLASS); const BRINGS: Option<Brought> = E::BRINGS;
    fn take(from: &mut Args, name: &'static str) -> Result<Self> { Ok(Step { row: from.right(name)?, kind: PhantomData }) } }
impl<E: Effect> Arg<AsNeed> for Steps<E> { const SPEC: Spec = Spec::Steps(E::CLASS); const BRINGS: Option<Brought> = E::BRINGS;
    fn take(from: &mut Args, name: &'static str) -> Result<Self> { Ok(Steps { row: from.right(name)?, used: Mutex::default(), kind: PhantomData }) } }
/// The right to have one `X` open outside while the body goes on. It stands on the card like a step.
pub struct Hold<X> { pub(crate) row: Row, pub(crate) kind: PhantomData<fn() -> X> }
impl<X: Ends> Arg<AsNeed> for Hold<X> { const SPEC: Spec = Spec::Hold(&X::SHAPE); fn take(from: &mut Args, name: &'static str) -> Result<Self> { Ok(Hold { row: from.right(name)?, kind: PhantomData }) } }
/// It is open. If nothing is said, the engine ends it when the call is over, however that comes.
pub struct Kept<X> { open: X, call: String, step: String, host: Arc<dyn Host> }
impl<X> Kept<X> { /// The body has closed it itself (the upload is complete): nothing is left to end.
    pub fn closed(self) -> Result<X> { self.host.keep(&self.call, &self.step, None)?; Ok(self.open) } }
impl<X> std::ops::Deref for Kept<X> { type Target = X; fn deref(&self) -> &X { &self.open } }

// ── credentials ────────────────────────────────────────────────────────────────────────────────
pub struct Leased<S> { pub secret: S, pub until: Option<u64> }
impl<S> Leased<S> { pub fn for_good(secret: S) -> Self { Leased { secret, until: None } } pub fn until(at: u64, secret: S) -> Self { Leased { secret, until: Some(at) } } }
/// A way to come by a secret. It is a component like the others, so it may stand on other credentials and on connections (C2).
/// It runs again when its lease ends and when something it looked at changes. Its answers are secrets, so they are **not** in the ledger; that is why `Step<Write>` is refused here.
pub trait Credential: Component { type Gives: Grant; fn issue(self) -> impl Future<Output = Result<Self::Gives>> + Send; }
/// C1. Where the browser of a person comes back to, and the code it brought. `url` carries the engine's `state`, and the engine compares it.
pub struct Back { url: String, code: Option<String> }
impl Back { pub fn url(&self) -> &str { &self.url } pub fn code(&self) -> Option<&str> { self.code.as_deref() } }
impl Arg<AsNeed> for Back { const SPEC: Spec = Spec::Back; fn take(from: &mut Args, _: &'static str) -> Result<Self> { Ok(Back { url: from.given.door.clone().unwrap_or_default(), code: if let Json::Clear(q) = from.record.get("code") { Some(q.open(Unseal).to_owned()) } else { None } }) } }
/// Either a person has to go somewhere first, or here is the secret and what is needed for the next one. What is left (`Since<M>`) lies in the sealed column.
pub enum Login<S, M> { Ask(String), Have(Leased<S>, M) }
pub enum Issued<S> { Ask(String), Have { secret: S, until: Option<u64>, left: Json } }
/// What a credential may hand back: `Leased<S>` or `Login<S, M>`.
#[diagnostic::on_unimplemented(message = "a credential hands back `Leased<_>` or `Login<_, _>`, not `{Self}`")]
pub trait Grant { type Secret: Secret; fn issued(self) -> Issued<Self::Secret>; }
impl<S: Secret> Grant for Leased<S> { type Secret = S; fn issued(self) -> Issued<S> { Issued::Have { secret: self.secret, until: self.until, left: Json::Null } } }
impl<S: Secret, M: Form> Grant for Login<S, M> { type Secret = S; fn issued(self) -> Issued<S> { match self { Login::Ask(url) => Issued::Ask(url), Login::Have(l, m) => Issued::Have { secret: l.secret, until: l.until, left: m.write() } } } }
pub trait Secret: Reach<Live = Self> + Sized { const OFFERS: &'static [Ability<Self>] = &[]; }
/// `S` can stand in for `A`. The derive writes it as `{ s }`, which compiles only if `S: SignHttp`.
pub trait Gives<A: Reach + ?Sized>: Send + Sync + Sized + 'static { fn up(s: Arc<Self>) -> Arc<A::Live>; }
/// One ability as data: the catalog knows who fits `dyn SignHttp` without an instance.
pub struct Ability<S> { pub key: &'static str, slot: fn(&Arc<S>) -> Box<dyn Slot<S>> }
pub const fn ability<S: Gives<A>, A: Reach + ?Sized>() -> Ability<S> { Ability { key: A::KEY, slot: |s| Box::new(Offered { key: A::KEY, cell: Arc::new(Cell::new(S::up(Arc::clone(s)))), up: S::up }) } }
trait Slot<S>: Send + Sync { fn key(&self) -> &'static str; fn cell(&self) -> Arc<dyn Any + Send + Sync>; fn put(&self, s: &Arc<S>, place: &str); }
struct Offered<S, L: ?Sized> { key: &'static str, cell: Arc<Cell<L>>, up: fn(Arc<S>) -> Arc<L> }
impl<S: Send + Sync + 'static, L: ?Sized + Send + Sync + 'static> Slot<S> for Offered<S, L> {
    fn key(&self) -> &'static str { self.key }
    fn cell(&self) -> Arc<dyn Any + Send + Sync> { self.cell.clone() }
    fn put(&self, s: &Arc<S>, _: &str) { self.cell.put((self.up)(Arc::clone(s))) }
}
struct Standing<S> { now: Mutex<Arc<S>>, slots: Vec<Box<dyn Slot<S>>>, shut: fn(&S), place: String }
/// engine only: one live thing (an open connection or an issued secret) and all its cells
pub trait Live: Send + Sync { fn cell(&self, reach: &str) -> Option<Arc<dyn Any + Send + Sync>>; fn renew(&self, new: &dyn Live) -> Result<()>; fn inner(&self) -> Arc<dyn Any + Send + Sync>; fn shut(&self); fn place(&self) -> String; }
struct Placed<C: Connection> { cell: Arc<Cell<Line<C>>> }
impl<C: Connection> Slot<<C::Wire as Wire>::Client> for Placed<C> { fn key(&self) -> &'static str { <C as Component>::KEY } fn cell(&self) -> Arc<dyn Any + Send + Sync> { self.cell.clone() }
    fn put(&self, client: &Arc<<C::Wire as Wire>::Client>, place: &str) { self.cell.put(Arc::new(Line { client: Arc::clone(client), place: place.into() })) } }
impl<S: Send + Sync + 'static> Live for Standing<S> {
    fn cell(&self, reach: &str) -> Option<Arc<dyn Any + Send + Sync>> { self.slots.iter().find(|s| s.key() == reach).map(|s| s.cell()) }
    fn renew(&self, new: &dyn Live) -> Result<()> { let place = new.place(); let new = new.inner().downcast::<S>().map_err(|_| Fault::wrong("another kind of thing"))?; self.slots.iter().for_each(|s| s.put(&new, &place)); *lock(&self.now) = new; Ok(()) }
    fn inner(&self) -> Arc<dyn Any + Send + Sync> { lock(&self.now).clone() }
    fn shut(&self) { (self.shut)(&lock(&self.now)) }
    fn place(&self) -> String { self.place.clone() }
}
/// What a plugin registers for a connection or a credential. `can` answers "does it fit here?" without an instance.
/// `put` sends a stored request (an end, an ack) on an open connection, without any code of the verb that wrote it.
#[derive(Clone, Copy)] pub struct Thing { pub def: Definition, pub can: fn(&str) -> bool, pub make: fn(Arc<CallCx>, Json, Option<String>) -> BoxFut<'static, Result<Made>>, pub put: Option<fn(Arc<CallCx>, Opened) -> BoxFut<'static, Result<()>>> }
pub enum Made { SignIn(String), Up { live: Box<dyn Live>, until: Option<u64>, left: Json } }
fn stand<S: Send + Sync + 'static, A: Reach + ?Sized>(now: Arc<S>, up: fn(Arc<S>) -> Arc<A::Live>, offers: &[Ability<S>], shut: fn(&S), place: String) -> Box<dyn Live> {
    let mut slots: Vec<Box<dyn Slot<S>>> = vec![Box::new(Offered { key: A::KEY, cell: Arc::new(Cell::new(up(Arc::clone(&now)))), up })];
    slots.extend(offers.iter().map(|o| (o.slot)(&now)));
    Box::new(Standing { now: Mutex::new(now), slots, shut, place })
}
fn line<C: Connection>(client: Arc<<C::Wire as Wire>::Client>, place: String) -> Box<dyn Live> {
    let first = Arc::new(Line::<C> { client: Arc::clone(&client), place: place.clone() });
    let mut slots: Vec<Box<dyn Slot<<C::Wire as Wire>::Client>>> = vec![Box::new(Placed::<C> { cell: Arc::new(Cell::new(first)) })]; slots.extend(C::Wire::OFFERS.iter().map(|o| (o.slot)(&client)));
    Box::new(Standing { now: Mutex::new(client), slots, shut: C::Wire::shut, place })
}
pub const fn connection<C: Connection>() -> Thing {
    const { lawful(VerbId { key: <C as Component>::KEY, on: "" }, C::INPUTS) };
    Thing { def: Definition { key: <C as Component>::KEY, metadata: C::METADATA, inputs: C::INPUTS, gives: &<() as Form>::SHAPE, kind: Kind::Connection { write: &<<C::Wire as Wire>::Write as Form>::SHAPE, keyed: &<<C::Wire as Wire>::Keyed as Form>::SHAPE, said: &<Wrote<C> as Form>::SHAPE } },
        can: |k| k == <C as Component>::KEY || C::Wire::OFFERS.iter().any(|o| o.key == k),
        make: |cx, record, _| Box::pin(async move { let pass = Pass { host: Arc::clone(&cx.host), call: cx.id.clone() };
            let to = <C as Inputs>::take(&mut Args::new(record, cx, C::INPUTS, Given::default()))?.reach()?; let place = to.place();
            Ok(Made::Up { left: Json::Null, live: line::<C>(Arc::new(C::Wire::open(to, &pass).await?), place), until: None }) }),
        put: Some(|cx, o| Box::pin(async move { let on = On::<C>::of(&cx, &Json::map([("id", o.on.write())]), "on")?; let step = Step::<Again> { row: Row { call: cx.id.clone(), step: "end".into() }, kind: PhantomData };
            on.send(step, Form::read(&o.end)?).await.map(drop) })) }
}
pub const fn credential<K: Credential>() -> Thing {
    const { repeatable(K::INPUTS); lawful(VerbId { key: K::KEY, on: "" }, K::INPUTS) };
    Thing { def: Definition { key: K::KEY, metadata: K::METADATA, inputs: K::INPUTS, gives: &<() as Form>::SHAPE, kind: Kind::Credential }, can: |k| k == <<K::Gives as Grant>::Secret as Reach>::KEY || <K::Gives as Grant>::Secret::OFFERS.iter().any(|o| o.key == k), put: None,
        make: |cx, record, back| Box::pin(async move { let left = record.get("left").clone(); let me = <K as Inputs>::take(&mut Args::new(record, cx, K::INPUTS, Given { left, door: back, ..Given::default() }))?; Ok(match me.issue().await?.issued() { Issued::Ask(url) => Made::SignIn(url),
            Issued::Have { secret, until, left } => Made::Up { live: stand::<_, <K::Gives as Grant>::Secret>(Arc::new(secret), |s| s, <K::Gives as Grant>::Secret::OFFERS, |_| {}, String::new()), until, left } }) }) }
}
/// engine only: everything a check of a job needs
pub(crate) fn line_of<C: Connection>(cx: &Arc<CallCx>, id: &str) -> Result<On<C>> { On::of(cx, &Json::map([("id", Json::text(id))]), "on") }
#[doc(hidden)] pub type Looked = BTreeSet<(String, bool)>;
