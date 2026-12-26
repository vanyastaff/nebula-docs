//! What leaves the house. A raw client is locked in a `Gate`; only the `send` of an `Operation` gets a `Pass` that opens it. A request is data: it is stored before it is
//! sent, and a second life sends what was stored. A component can send only what its form has a right for: a field `May<W>`, which `cx.send` takes away. `nebula-component`.
use crate::{Fault, ability::*, form::{Data, Field, Filled, Form, Fut, Secret, Shape}, json::{Json, digest}, store::{Act, KEEP, LedgerRow, Space}, upgrade::{self, Upgrade}, world};
use std::{collections::{BTreeMap, BTreeSet}, future::Future, marker::PhantomData, pin::Pin, sync::{Arc, Mutex}, task::{Context, Poll}};

// ───────── what an operation does ─────────
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Class { Looks, Claims, Same, Keyed, Never }
impl Class { pub fn word(self) -> &'static str { match self { Self::Looks => "looks", Self::Claims => "could change something, its author says it only looks", Self::Same => "changes; a second attempt changes nothing more", Self::Keyed => "changes; the service knows a key", Self::Never => "changes; a second attempt is a second effect" } } }
#[diagnostic::on_unimplemented(message = "`{Self}` does not say what a second attempt does", note = "`type Does` is one of Looks, Claims, Same, Keyed, Never")]
pub trait Does: Send + Sync + 'static { const CLASS: Class; }
macro_rules! does { ($($(#[$m:meta])* $N:ident)*) => { $($(#[$m])* pub enum $N {} impl Does for $N { const CLASS: Class = Class::$N; })* } }
does! {
    /** It cannot change anything: its pass opens only the view of a client that its owner has made for looking. */ Looks
    /** It could (a search by POST, a method of an SDK), and its author says it does not. Stands in the catalog. */ Claims
    /** PUT, DELETE: sent again, it changes nothing more. */ Same
    /** The service remembers a key and gives the first answer again. */ Keyed
    /** A second attempt is a second effect: after a lost answer `find` is asked, then a person. */ Never
}
/// In the `run` of a connection: `begin`, a handshake.
pub enum Opening {}
#[diagnostic::on_unimplemented(message = "a pass of `{Self}` does not open the client itself", label = "it only looks, so it gets `gate.view(pass)`", note = "if the owner of this client has made no view for looking, say `type Does = Claims`: then it stands in the catalog of whoever uses it")]
pub trait Unlocks {}
impl Unlocks for Claims {} impl Unlocks for Same {} impl Unlocks for Keyed {} impl Unlocks for Never {} impl Unlocks for Opening {}
#[diagnostic::on_unimplemented(message = "`{Self}` cannot end anything", note = "an end may have to be sent again: `type Does = Same` or `Keyed`")]
pub trait Repeats: Does {}
impl Repeats for Same {} impl Repeats for Keyed {}

/// What can open a secret: a pass, or the headers that are being signed. The body of a step never has either of them.
pub trait Opens: seal::Only {}
pub(crate) mod seal { pub trait Only {} }
impl<D: Unlocks> seal::Only for Pass<D> {} impl<D: Unlocks> Opens for Pass<D> {} // judge 3: a pass that only looks opens no secret
/// Made by the engine when the row is written. Nobody else can make one.
pub struct Pass<D> { key: String, of: PhantomData<fn() -> D> }
impl<D> Pass<D> { pub(crate) fn new(key: String) -> Self { Self { key, of: PhantomData } } }
impl<D: Does> Pass<D> { pub fn any_key(&self) -> Option<&str> { (D::CLASS == Class::Keyed).then_some(self.key.as_str()) } }
impl Pass<Claims> { /** In `find`: the key that the lost attempt went out with. */ pub fn lost_key(&self) -> &str { &self.key } }
impl Pass<Keyed> { /** The same for every attempt, another for every write. */ pub fn key(&self) -> &str { &self.key } }

/// A raw client, locked in. No getter without a pass, no `Deref`, no `Clone`.
pub struct Gate<R> { raw: R }
impl<R: Send + Sync + 'static> Gate<R> {
    pub fn new(raw: R) -> Self { Self { raw } }
    pub fn raw<'a, D: Unlocks>(&'a self, _: &'a Pass<D>) -> &'a R { &self.raw }
    pub fn view<'a>(&'a self, _: &'a Pass<Looks>) -> R::View<'a> where R: OnlyLooks { self.raw.view() }
}
/// The owner of a client says how to look without changing: a type that has only GET, a read-only transaction. One impl for each protocol; everybody's reads rest on it.
#[diagnostic::on_unimplemented(message = "nobody has said how to only look with `{Self}`", note = "say `type Does = Claims` and use `gate.raw(pass)`, or make a view that cannot change anything")]
pub trait OnlyLooks { type View<'a> where Self: 'a; fn view(&self) -> Self::View<'_>; }

/// How a call failed. Only `Unknown` leaves the row open; a repeat that is refused does, too.
#[derive(Debug)]
pub enum Miss { NotSent(String), Refused(String), Gone(String), Unknown(String) }
impl From<Miss> for Fault { fn from(m: Miss) -> Self { match m { Miss::Gone(w) => Self::Gone(w), Miss::NotSent(w) | Miss::Refused(w) | Miss::Unknown(w) => Self::Bad(w) } } } // for the opening of a connection
pub struct Answer<T>(pub(crate) Json, PhantomData<fn() -> T>);
impl<T> Answer<T> { pub fn raw(j: Json) -> Self { Self(j, PhantomData) } } // as it came: read by the shape of `T` later, and if it cannot be read, it is not lost
impl<T> Answer<T> { /** The same answer, read as something else. */ pub fn read_as<U>(self) -> Answer<U> { Answer(self.0, PhantomData) } }
impl<T: Field> Answer<T> { /** For `Checks`: a step gets its answers from the journal and has no use for it. */ pub fn read(self) -> Result<T, Miss> { T::read(Filled::of(self.0)).map_err(|e| Miss::Unknown(e.to_string())) } }
impl<T: Data> Answer<T> { pub fn of(t: T) -> Self { Self(t.write(), PhantomData) } }
pub enum Found<T> { Arrived(Answer<T>), NeverArrived, CannotTell }

/// One request as data, and how it is sent. Any crate can add one to any connection whose live type it can name.
#[diagnostic::on_unimplemented(message = "`{Self}` is no request", note = "`#[derive(Data)]` and `impl Operation`, or `#[derive(Write)] #[http(POST \"/path\", keyed)]`")]
pub trait Operation: Data {
    const KEY: &'static str;
    const VERSION: u32 = 1;
    const UPGRADES: &'static [Upgrade] = &[];                  // a stored request moves like everything that rests
    const KEY_LASTS_S: i64 = 86_400;                           // how long the service remembers a key
    type Live: ?Sized + Send + Sync + 'static;
    type Does: Does;
    type Out: Field;
    fn line(&self) -> String { format!("{} {}", Self::KEY, self.write()) }
    /// Something in it that must not leave the house: `..` where a value stands in a path. Asked before anything is stored or sent.
    fn wrong(&self) -> Option<String> { None }
    fn send(self, live: &Self::Live, pass: &Pass<Self::Does>) -> impl Future<Output = Result<Answer<Self::Out>, Miss>> + Send;
    /// After a lost answer to a `Never`, or a repeat that was refused: ask the service whether the first one arrived. Without it a person is asked.
    fn find(self, _: &Self::Live, _: &Pass<Claims>) -> impl Future<Output = Result<Found<Self::Out>, Miss>> + Send { async { Ok(Found::CannotTell) } }
}
/// What a component sends: an operation, or a named request that becomes one (`#[derive(Write)]`). `NAME` is its identity in a run.
#[diagnostic::on_unimplemented(message = "`{Self}` cannot be sent", note = "`#[derive(Write)] #[http(POST \"/path\", keyed)]` on it, or `impl Operation` for it")]
pub trait Write: Sync { const NAME: &'static str; const LINE: &'static str; /** its fields, for the lock */ const ASKS: Shape = Shape::Value("any"); /** nobody but its author says that `LINE` is true: the catalog says so, and `send` compares */ const BY_HAND: bool = true; type Op: Operation; type Out: Field; fn op(&self) -> Self::Op; }
impl<O: Operation> Write for O { const NAME: &'static str = O::KEY; const LINE: &'static str = O::KEY; const ASKS: Shape = O::SHAPE; const BY_HAND: bool = false; type Op = O; type Out = O::Out; fn op(&self) -> O { self.clone() } }
/// A form that is its own request: `#[derive(Form, Write)]` with `#[on]` on the connection. `cx.send_form(self)`.
pub trait Whole: Write + Form { type On: Reach<LiveFor<Self>>; fn on(&self) -> &Self::On; }
pub type LiveFor<W> = <<W as Write>::Op as Operation>::Live;
pub type DoesOf<W> = <<W as Write>::Op as Operation>::Does;

/// One write, as the catalog, the lock and the engine know it.
pub struct Sent { pub request: &'static str, pub line: &'static str, pub op: OpRow, pub asks: Shape, pub by_hand: bool }
impl Sent { pub const fn of<W: Write>() -> Self { Self { request: W::NAME, line: W::LINE, op: OpRow::of::<W::Op>(), asks: W::ASKS, by_hand: W::BY_HAND } }
    /// For a person: what it does, whether a secret goes with it, and whose word that is.
    pub fn told(&self) -> String { format!("{}{}{}", self.op.class.word(), if self.asks.holds_secret() { "; carries a secret" } else { "" }, if self.by_hand { "; its author's word" } else { "" }) } }
/// The right to send one `W`: a field of the form. The catalog shows it, the lock keeps its name, and `cx.send` takes it away, so a second send does not compile (the idea is A's `Step`).
#[must_use] pub struct May<W> { name: String, of: PhantomData<fn() -> W> }
/// Only the engine makes one.
pub struct Right(pub(crate) String);
impl<W: Write + 'static> Field for May<W> { const SHAPE: Shape = Shape::May(const { &Sent::of::<W>() });
    fn read(at: Filled) -> Result<Self, Fault> { match at { Filled::May(r) => Ok(Self { name: r.0, of: PhantomData }), _ => Err(Fault::bad("a right to send is not data")) } } }
impl<W> May<W> { /** For unit tests, like `Use::fake`. */ pub fn fake(name: &str) -> Self { Self { name: name.into(), of: PhantomData } } }
/// `GET /harmless` announced and `DELETE /all` made: only a request written by hand can do that, and it is stopped before it leaves.
fn announced(said: &str, line: &str) -> bool { let cut = |t: &str| t.split('?').next().unwrap_or("").to_string(); let (said, line) = (cut(said), cut(line)); let (a, b) = (said.split(['/', ' ']), line.split(['/', ' '])); said.contains("{+") || a.clone().count() == b.clone().count() && a.zip(b).all(|(a, b)| a == b || a.contains('{')) }

/// An operation without its types: enough to send a stored request again when the component, or its plugin, is gone.
#[derive(Clone, Copy)]
pub struct OpRow { pub key: &'static str, pub class: Class, pub version: u32, pub shape: Shape, upgrades: &'static [Upgrade], pub lasts_s: i64, pub(crate) live: fn(usize, fn(usize, &AnyArc) -> Option<Erased>, &AnyArc) -> Option<Erased>, pub(crate) send: fn(Erased, Json, String) -> Fut<'static, Result<Json, Miss>>, pub(crate) find: fn(Erased, Json, String) -> Fut<'static, Result<Found<Json>, Miss>> }
fn parts<O: Operation>(live: Erased, ask: Json) -> Result<(O, Arc<O::Live>), Miss> { let o = O::read(Filled::of(ask)).map_err(|e| Miss::NotSent(format!("this build cannot read the stored request: {e}")))?; Ok((o, live.get::<O::Live>().ok_or_else(|| Miss::NotSent("the connection gives something else now".into()))?)) }
impl OpRow {
    pub const fn of<O: Operation>() -> Self { Self { key: O::KEY, class: <O::Does as Does>::CLASS, version: O::VERSION, shape: O::SHAPE, upgrades: O::UPGRADES, lasts_s: O::KEY_LASTS_S, live: live_of::<O::Live>,
        send: |l, a, key| Box::pin(async move { let (o, l) = parts::<O>(l, a)?; o.send(&l, &Pass::new(key)).await.map(|a| a.0) }),
        find: |l, a, key| Box::pin(async move { let (o, l) = parts::<O>(l, a)?; Ok(match o.find(&l, &Pass::new(key)).await? { Found::Arrived(a) => Found::Arrived(Answer::raw(a.0)), Found::NeverArrived => Found::NeverArrived, Found::CannotTell => Found::CannotTell }) }) } }
    /// A stored request as this build writes it.
    pub(crate) fn lift(&self, v: u32, ask: Json) -> Result<Json, String> { let mut r = crate::record::Record::new(ask, vec![])?; for u in self.upgrades { if u.to > v { r = upgrade::apply(r, u.steps, &mut vec![])? } } Ok(r.into_parts().0) }
}
/// Requests that are made now and sent later, by the engine: how to end a job, to take a hook off, to abort an upload, to say that messages are safe.
#[derive(Clone, Default, Debug, PartialEq)]
pub struct Later(pub(crate) Vec<Order>);
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Order { pub on: String, pub name: String, pub line: String, pub op: String, pub v: u32, pub ask: Json }
impl Later {
    pub fn nothing() -> Self { Self::default() }
    pub fn then(mut self, more: Later) -> Self { self.0.extend(more.0); self }
    pub(crate) fn write(&self) -> Json { Json::List(self.0.iter().map(|o| Json::obj([("on", o.on.as_str().into()), ("name", o.name.as_str().into()), ("line", o.line.as_str().into()), ("op", o.op.as_str().into()), ("v", Json::Num(o.v.into())), ("ask", o.ask.clone())])).collect()) }
    pub(crate) fn read(j: &Json) -> Self { let t = |j: &Json, k| j.get(k).str().unwrap_or("").to_string(); Self(j.list().iter().map(|o| Order { on: t(o, "on"), name: t(o, "name"), line: t(o, "line"), op: t(o, "op"), v: o.get("v").num() as u32, ask: o.get("ask").clone() }).collect()) }
}

// ───────── a life ─────────
#[derive(Default)]
struct Book { names: BTreeSet<String>, owed: BTreeSet<String>, fresh: Vec<(String, Json)>, seen: BTreeMap<String, u32>, questions: u32, parked: Option<Fault> }
/// One attempt to run one phase of one step. It ends with the process; its rows do not. `closed`: nothing new may begin. `keeps`: what it reads is kept with its next write or question.
/// `whole`: it may wait for days, so what it reads is kept as it was, however long it is.
pub struct Life { pub(crate) space: Space, pub(crate) who: String, closed: bool, keeps: bool, whole: bool, book: Mutex<Book>, /** a hook has moved its cursor */ pub(crate) moved: Mutex<Option<Json>> }
/// `each`: one of many under a name, where the request itself is compared. `end`: may be sent as often as it takes.
#[derive(Clone, Copy)]
pub(crate) struct Rule { pub each: bool, pub end: bool, pub class: Class }
pub(crate) type CallFn<'a> = Box<dyn FnOnce(String) -> Fut<'a, Result<Json, Miss>> + Send + 'a>;
impl Life {
    pub(crate) fn new(space: Space, who: &str, closed: bool, keeps: bool) -> Arc<Self> { Self::of(space, who, closed, keeps, false) }
    pub(crate) fn of(space: Space, who: &str, closed: bool, keeps: bool, whole: bool) -> Arc<Self> { let owed = space.rows(&format!("{who}:")).into_iter().map(|(k, _)| k[who.len() + 1..].to_string()).collect(); Arc::new(Self { space, who: who.into(), closed, keeps, whole, book: Mutex::new(Book { owed, ..Book::default() }), moved: Mutex::default() }) }
    fn fix<T: Data>(&self, name: &str, make: impl FnOnce() -> T) -> Result<T, Fault> {
        let key = format!("{}<={name}", self.who); if let Some(v) = self.space.kept(&key) { return T::read(Filled::of(v)) }
        let mut b = self.book.lock().unwrap(); if let Some((_, v)) = b.fresh.iter().find(|(k, _)| *k == key) { return T::read(Filled::of(v.clone())) }
        let v = make(); b.fresh.push((key, v.write())); Ok(v)
    }
    /// The k-th question with this text in this life.
    fn asked(&self, id: &str, ask: &str) -> String { let q = digest(&format!("{id}\n{ask}")); let mut b = self.book.lock().unwrap(); let n = b.seen.entry(q.clone()).or_default(); *n += 1; format!("{}<{q}#{n}", self.who) }
    /// A question. The answer is kept as soon as the body sends something, so a second life takes the same way.
    async fn look(&self, home: &Cell, ask: String, shape: Shape, call: Fut<'_, Result<Json, Miss>>) -> Result<Json, Fault> {
        let key = (self.keeps && !home.scope).then(|| self.asked(&home.id, &ask)); let old = key.as_ref().and_then(|k| self.space.kept(k));
        if let Some(Json::Obj(o)) = &old { if let Some(v) = o.get("ok") { return Ok(v.clone()) } if let Some(w) = o.get("refused") { return Err(Fault::bad(w.str().unwrap_or(""))) } if let Some(w) = o.get("gone") { return Err(Fault::Gone(w.str().unwrap_or("").into())) } }
        let got = Cut { fut: call, cell: home }.await.map_err(Fault::Revoked)?;
        let (note, got) = match got {
            Ok(j) => { let j = shape.seal(&shape.answer(&j)); let t = j.to_string(); (Some(if t.len() > KEEP && !self.whole { Json::obj([("digest", digest(&t).into())]) } else { Json::obj([("ok", j.clone())]) }), Ok(j)) }
            Err(Miss::Refused(w)) => (Some(Json::obj([("refused", w.as_str().into())])), Err(Fault::Bad(w))), Err(Miss::Gone(w)) => (Some(Json::obj([("gone", w.as_str().into())])), Err(Fault::Gone(w))),
            Err(Miss::NotSent(w) | Miss::Unknown(w)) => (None, Err(Fault::bad(format!("no answer to {ask}: {w}")))),
        };
        if let (Some(old), Some(note)) = (&old, &note) && old != note { return Err(Fault::Unknown(format!("the answer to {ask} is not the one that an earlier life went on with"))) }
        if let (None, Some(k), Some(note)) = (old, key, note) { self.book.lock().unwrap().fresh.push((k, note)) } got
    }
    /// A question to a person, a service or a clock. It is one commit with everything that was read before it, so the next life comes to it by the same way.
    /// `None`: nobody has answered, and this life is parked. A new build that asks another text at this place asks anew; an old answer never goes to a new question.
    pub(crate) fn ask(&self, text: &str, until: Option<i64>) -> Result<Option<Json>, Fault> {
        let n = { let mut b = self.book.lock().unwrap(); b.questions += 1; b.questions - 1 }; let (w, a, s) = (format!("{}/wait/{n}", self.who), format!("{}/answer/{n}", self.who), &self.space); let old = s.kept(&w);
        let q = match old { Some(q) if q.get("text").str() == Some(text) => q, old => {
            s.fenced()?; if self.closed { return Err(Fault::Closed("nothing new is asked: this is being ended".into())) }
            let again = old.map_or(0, |q| q.get("again").num() + 1); if again > 0 { s.forget(&w); s.forget(&a) }
            let q = Json::obj([("text", text.into()), ("until", until.map_or(Json::Null, Json::Num)), ("again", again.into())]); let mut all = std::mem::take(&mut self.book.lock().unwrap().fresh); all.push((w, q.clone())); s.commit(all); q } };
        if let Some(a) = s.kept(&a) { return Ok(Some(a)) } if matches!(q.get("until"), Json::Num(t) if *t <= world::now()) { let late = Json::obj([("late", true.into())]); s.keep(&a, late.clone()); return Ok(Some(late)) }
        let (on, shown) = match (text, q.get("until")) { ("", Json::Num(t)) => ("clock", t.to_string()), ("", _) => ("callback", self.address().url), (t, _) => ("person", t.into()) };
        self.book.lock().unwrap().parked.get_or_insert(Fault::Waits(on, shown, match q.get("again").num() { 0 => format!("{}@{n}", self.who), k => format!("{}@{n}.{k}", self.who) })); Ok(None)
    }
    pub(crate) fn parked(&self) -> Option<Fault> { self.book.lock().unwrap().parked.clone() }
    /// The address of this step or this activation, and the secret that belongs to it.
    pub(crate) fn address(&self) -> crate::kind::Address { crate::kind::Address::of(&self.space, &self.who) }
    /// Something that changes the world. The row, with the request in it, stands before `call` begins.
    pub(crate) async fn write(&self, name: String, act: Act, rule: Rule, home: &Cell, call: CallFn<'_>) -> Result<Json, Fault> {
        { let mut b = self.book.lock().unwrap(); b.owed.remove(&name); if !b.names.insert(name.clone()) { return Err(Fault::bad(format!("`{name}` is sent twice: use `send_each` with something that tells them apart"))) } }
        if home.scope { return Ok(Cut { fut: call(String::new()), cell: home }.await.map_err(Fault::Revoked)??) } // inside a transaction nothing is real before the commit, and the commit has the row
        let key = format!("{}:{name}", self.who); let to = home.to(); let same = |a: &Act| a.op == act.op && (!rule.each || a.digest == act.digest);
        let again = match self.space.row(&key) {
            Some(LedgerRow::Done { act: a, reply }) if same(&a) => return reply.unsealed().map_err(Fault::Unknown), // the first filling counts: what was sent is what was stored
            Some(LedgerRow::Refused { act: a, why }) if same(&a) => return Err(why),
            Some(LedgerRow::Maybe { act: a, to: t, .. }) if t != to => return Err(Fault::Unknown(format!("{}: the connection was changed since it was sent; its key means nothing at another address", a.line))),
            Some(LedgerRow::Maybe { act: a, class, .. }) if a.digest == act.digest && a.ask.is_none() && (class == Class::Same || class == Class::Keyed) && class == rule.class => true, // its request could not be stored, but this is the same one
            Some(LedgerRow::Maybe { act: a, .. } | LedgerRow::Left { act: a }) => return Err(Fault::Unknown(a.line)),
            Some(r) => return Err(Fault::Unknown(format!("{key} was another act before: {}", r.act().line))),
            None => {
                // A write that a new build calls by another name: an earlier life did exactly this request, and this life has not asked for it.
                let known = self.book.lock().unwrap().owed.iter().find_map(|o| match self.space.row(&format!("{}:{o}", self.who)) { Some(LedgerRow::Done { act: a, reply }) if a.digest == act.digest => Some((o.clone(), a, reply)), _ => None });
                if let Some((o, a, reply)) = known { self.book.lock().unwrap().owed.remove(&o); self.space.set_row(&format!("{}:{o}", self.who), None); self.space.set_row(&key, Some(LedgerRow::Done { act: a, reply: reply.clone() })); return reply.unsealed().map_err(Fault::Unknown) }
                self.space.fenced()?; if self.closed { return Err(Fault::Closed(format!("`{name}` would be new, and this is being ended"))) }
                // Everything an earlier life began must be asked for again before something new begins. A neighbour in a `join` gets one turn to do so.
                let owed = || self.book.lock().unwrap().owed.iter().next().cloned();
                if owed().is_some() { Yield(false).await; if let Some(o) = owed() { return Err(Fault::Unknown(format!("{key} is new, but `{o}` was begun by an earlier life and has not been asked for"))) } }
                let reads = std::mem::take(&mut self.book.lock().unwrap().fresh); self.space.begin(&key, LedgerRow::Maybe { act: act.clone(), class: rule.class, on: home.id.clone(), to, at: world::now() }, reads); false
            }
        };
        let got = Cut { fut: call(self.space.outside(&key)), cell: home }.await; self.space.die("after the send")?;
        match got {
            Ok(Ok(v)) => { self.space.set_row(&key, Some(LedgerRow::done(act, &v))); Ok(v) }
            Ok(Err(Miss::Gone(_))) if rule.end => { self.space.set_row(&key, Some(LedgerRow::done(act, &Json::Null))); Ok(Json::Null) } // it is gone already
            Ok(Err(m @ (Miss::Refused(_) | Miss::Gone(_)))) if !again && !rule.end => { let why = Fault::from(m); self.space.set_row(&key, Some(LedgerRow::refused(act, why.clone()))); Err(why) }
            Ok(Err(Miss::NotSent(w))) if !again => { self.space.set_row(&key, None); Err(if rule.end { Fault::Unknown(format!("{}: {w}", act.line)) } else { Fault::Bad(w) }) } // known not to have left the house, or not to have been let in (401, 429)
            Ok(Err(Miss::Refused(w) | Miss::Gone(w) | Miss::NotSent(w))) => Err(Fault::Unknown(format!("{}: sent again, and refused: {w}", act.line))), // says nothing about the first attempt
            Ok(Err(Miss::Unknown(_))) => Err(Fault::Unknown(act.line)), Err(id) => Err(Fault::Unknown(format!("{}, cut because {id} was revoked", act.line))),
        }
    }
}
struct Yield(bool);
impl Future for Yield { type Output = (); fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> { if std::mem::replace(&mut self.0, true) { Poll::Ready(()) } else { cx.waker().wake_by_ref(); Poll::Pending } } }
pub(crate) struct Cut<'a, T> { pub fut: Fut<'a, T>, pub cell: &'a Cell } // the real one is also woken by the cell
impl<T> Future for Cut<'_, T> { type Output = Result<T, String>; fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> { if self.cell.revoked() { return Poll::Ready(Err(self.cell.id.clone())) } self.fut.as_mut().poll(cx).map(Ok) } }

// ───────── what a body holds ─────────
/// The hands of a component. `C` is its form; its `May` fields say what they can do.
pub struct Ops<C> { pub(crate) life: Arc<Life>, of: PhantomData<fn() -> C> }
fn open<T: Field>(raw: Json) -> Result<T, Fault> { let v = T::SHAPE.answer(&raw); if v == Json::Null && let Some(t) = T::absent() { return Ok(t) } T::read(Filled::of(v)) }
impl<C: Form> Ops<C> {
    /// `#[component]` calls it for an argument `create: May<W>`, which it has put into `SENDS`.
    #[doc(hidden)] pub fn may<W>(&self, name: &str) -> May<W> { May { name: name.into(), of: PhantomData } }
    pub(crate) fn new(life: Arc<Life>) -> Self { Self { life, of: PhantomData } }
    /// A question that cannot change anything. Fields of the answer that `Out` does not name are ignored.
    pub fn look<'a, O: Operation<Does = Looks>>(&'a self, on: &'a (impl Reach<O::Live> + ?Sized), ask: O) -> Fut<'a, Result<O::Out, Fault>> { Box::pin(async move {
        let Reached { live, cell, .. } = on.reach()?; let line = ask.line(); if let Some(w) = ask.wrong() { return Err(Fault::Bad(w)) } let pass = Pass::new(String::new());
        let raw = self.life.look(&cell, line.clone(), O::Out::SHAPE, Box::pin(async move { ask.send(&live, &pass).await.map(|a| a.0) })).await?; open(raw).map_err(|e| Fault::bad(format!("the answer to {line}: {e}"))) }) }
    /// One request that may change something. It takes the right away: a second send of the same write does not compile.
    pub fn send<'a, W: Write>(&'a self, may: May<W>, on: &'a (impl Reach<LiveFor<W>> + ?Sized), ask: &W) -> Fut<'a, Result<W::Out, Fault>> { self.go::<W>(may.name, false, on.reach(), ask.op()) }
    /// One of many; `key` tells them apart: the name of the row, the id of the item, never a position in a list that can change.
    pub fn send_each<'a, W: Write>(&'a self, may: &May<W>, key: impl std::fmt::Display, on: &'a (impl Reach<LiveFor<W>> + ?Sized), ask: &W) -> Fut<'a, Result<W::Out, Fault>> { self.go::<W>(format!("{}/{key}", may.name), true, on.reach(), ask.op()) }
    /// The form itself is the request. It is gone afterwards.
    pub fn send_form<W: Whole>(&self, form: W) -> Fut<'_, Result<W::Out, Fault>> { self.go::<W>(W::NAME.into(), false, form.on().reach(), form.op()) }
    fn go<'a, W: Write>(&'a self, name: String, each: bool, on: Result<Reached<LiveFor<W>>, Fault>, op: W::Op) -> Fut<'a, Result<W::Out, Fault>> {
        let (row, class) = (const { OpRow::of::<W::Op>() }, <DoesOf<W> as Does>::CLASS); Box::pin(async move {
        let Reached { live, cell, .. } = on?; let line = op.line(); if let Some(w) = op.wrong() { return Err(Fault::Bad(w)) }
        if W::BY_HAND && !announced(W::LINE, &line) { return Err(Fault::bad(format!("`{}` was announced, and `{line}` would be sent", W::LINE))) }
        if matches!(class, Class::Looks | Class::Claims) { let raw = self.life.look(&cell, line.clone(), W::Out::SHAPE, Box::pin(async move { op.send(&live, &Pass::new(String::new())).await.map(|a| a.0) })).await?; return open(raw).map_err(|e| Fault::bad(format!("the answer to {line}: {e}"))) }
        let rule = Rule { each, end: false, class };
        let raw = self.life.write(name, Act::of(line.clone(), &cell.id, row.key, row.version, op.write()), rule, &cell, Box::new(move |key| Box::pin(async move { op.send(&live, &Pass::new(key)).await.map(|a| a.0) }))).await?;
        open(raw).map_err(|e| Fault::Unknown(format!("{line}: it is done, but this build cannot read the answer: {e}"))) }) } // unread is not refused
    /// The same request, not sent now: it goes into a `Later`. It must bear a repeat and hold no secret, because it is stored. The right stays: an end may also be sent at once.
    pub fn later<W: Write>(&self, may: &May<W>, on: &(impl Reach<LiveFor<W>> + ?Sized), ask: &W) -> Result<Later, Fault> where DoesOf<W>: Repeats {
        let (op, id) = (ask.op(), on.reach()?.cell.id.clone()); if let Some(w) = op.wrong() { return Err(Fault::Bad(w)) } let a = op.write(); if a.has_secret() { return Err(Fault::bad(format!("{} holds a secret and cannot be kept for later", W::NAME))) }
        Ok(Later(vec![Order { on: id, name: may.name.clone(), line: op.line(), op: <W::Op as Operation>::KEY.into(), v: <W::Op as Operation>::VERSION, ask: a }])) }
    /// Something is open from now on. If this step fails or is cancelled, the engine sends `end`.
    pub fn hold(&self, end: Later) -> Held { let at: Vec<String> = end.0.iter().map(|o| { let k = format!("{}/hold/{}", self.life.who, o.name); self.life.space.keep(&k, Later(vec![o.clone()]).write()); k }).collect(); Held { life: self.life.clone(), at } }
    /// Puts bytes into the store of the tenant. No row in the ledger: the same bytes again are the same file.
    pub fn file(&self, name: impl Into<String>, media_type: impl Into<String>, bytes: Vec<u8>) -> crate::form::File { let f = crate::form::File { name: name.into(), media_type: media_type.into(), size: bytes.len() as i64, digest: digest(&format!("{bytes:?}")) }; self.life.space.keep_blob(&f.digest, bytes); f }
    pub fn bytes(&self, f: &crate::form::File) -> Result<Vec<u8>, Fault> { self.life.space.blob(&f.digest).ok_or_else(|| Fault::Gone(format!("the file {} is not there any more", f.name))) }
    /// A value that every life of this step must see alike: a clock, a random number.
    pub fn fix<T: Data>(&self, name: &str, make: impl FnOnce() -> T) -> Result<T, Fault> { self.life.fix(name, make) }
    /// For unit tests, together with `Use::fake`.
    pub fn test() -> Self { Self::new(Life::new(Space::of(Arc::default(), "test"), "test", false, true)) }
}

/// What a connection may give to others. A foreign client can never be `Gated` (the orphan rule forbids it), so it has to stand behind a `Gate`.
#[diagnostic::on_unimplemented(message = "`{Self}` may not leave a connection as it is", label = "a raw client, or something that holds one", note = "lock it in: `Gate::new(client)`; around it write `#[derive(Gated)]`", note = "then only an `Operation` gets at it, with `gate.raw(pass)`")]
pub trait Gated: Send + Sync + 'static { /** `derive(Gated)` has looked at every field. An impl by hand is its author's word, and the catalog says so. */ const CHECKED: bool = false; }
impl<R: Send + Sync + 'static> Gated for Gate<R> { const CHECKED: bool = true; }
macro_rules! plain { ($($t:ty)*) => { $(impl Gated for $t { const CHECKED: bool = true; })* } }
plain! { () bool i64 u64 u32 String Json Secret &'static str }
impl<T: Gated> Gated for Option<T> { const CHECKED: bool = T::CHECKED; }
impl<L: Gated> Gated for crate::ability::Pool<L> { const CHECKED: bool = L::CHECKED; }
impl<T: Gated> Gated for Vec<T> { const CHECKED: bool = T::CHECKED; }

/// Something is open while the body goes on. The engine ends it on failure or cancel, unless the body has said that it is closed. (`Kept::closed`, from A.)
pub struct Held { life: std::sync::Arc<Life>, at: Vec<String> }
impl Held { /** What was opened is meant to stay, or was ended by the body itself. */ pub fn closed(self) { for k in &self.at { self.life.space.drop_one(k) } } }
