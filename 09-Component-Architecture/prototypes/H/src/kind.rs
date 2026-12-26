//! One trait for everything. `run` is the first phase; the type it gives names the phases that follow, and they must exist. `nebula-component`.
use crate::{Fault, Result, ability::*, form::*, gate::{Gated, Later, Life, Looks, Miss, Ops, Opening, Pass, Sent}, json::Json, prelude::{Data, Form}, upgrade::Upgrade};
use std::{marker::PhantomData, ops::Deref, sync::Arc};

pub trait Component: Form {
    const KEY: &'static str;
    /// Keys it had before. A saved record with one of them is this component.
    const WAS: &'static [&'static str] = &[];
    const VERSION: u32 = 1;
    /// What `run` gives. It decides the kind.
    type Gives: Kind<Self>;
    const OFFERS: &'static [Offer<LiveOf<Self>>] = &[];
    const UPGRADES: &'static [Upgrade] = &[];
    /// The rights to send that `run` and the later phases ask for, by name. `#[component]` writes it from their arguments.
    const SENDS: &'static [Spot] = &[];
    /// Why a step holds a login itself, for a person to read. Empty: it may not. What it does with the login is then shown as "not known".
    const OPENS_LOGIN: &'static str = "";
    /// How often a poll looks, and how long a listener rests before it opens its line again.
    const PACE: Pace = Pace::every(60);
    fn run(self, cx: Cx<Self>) -> impl Future<Output = Result<Self::Gives>> + Send;
}
pub type LiveOf<C> = <<C as Component>::Gives as Kind<C>>::Live;
pub type FromOf<C> = <<C as Component>::Gives as Kind<C>>::From;

/// Sealed in the real crate: only a kind that the engine drives exists (canon 4.5). A kind of 2028 is one more impl here and one more driver.
#[diagnostic::on_unimplemented(message = "`{Self}` is nothing that `{C}` can give", note = "give plain data (`#[derive(Data)]`) or one of Page, Batch, Started, Wait, Pick, Stops, Turn, Streamed, Polled, Listening, Webhook, Open, Pooled, Grant, Consented, Scope", note = "some kinds need more functions beside `run`: Started -> `look`, Batch -> `one`, Listening -> `next`, Webhook -> `accept`, Consented -> `page`, `trade`, `renew` or the setting `oauth2 = ..`, Scope -> `close`", note = "what others use must be `Gated`: a raw client stands behind `Gate::new(client)`")]
pub trait Kind<C>: Sized + Send + 'static {
    type From: Clone + Send + Sync;        // what `cx.from()` is: nothing, or what the engine kept since the last time
    type Live: Send + Sync + 'static;      // what others may use; `Nothing` for a step and a trigger
    const NAME: &'static str;
    /// What comes out of it: a node's output, an event, the ports of a `Pick`. For the catalog, and for whoever calls it.
    const OUT: Shape = Shape::Value("nothing");
    /// What the engine keeps for it between two calls: its name in the journal and its shape. `Upgrade::kept` moves it.
    const KEPT: Shape = Shape::Group(&[]);
    const PHASES: Phases;
    /// A step or a trigger. The others are connections, and only they may ask for a login.
    const STEP: bool = true;
}
pub enum Nothing {}
/// What a signature promises, without its wrapping: `#[component]` reads the associated types off it.
pub trait Promised { type Of; }
impl<T> Promised for Result<T, Fault> { type Of = T; }
impl<O> Promised for Look<O> { type Of = O; }
impl<E> Promised for Heard<E> { type Of = E; }
/// What a poll or a listener brings: the event and the mark.
pub trait Brings { type Event; type Mark; }
impl<E, M> Brings for Polled<E, M> { type Event = E; type Mark = M; }
#[diagnostic::on_unimplemented(message = "a component that gives `{Self}` cannot fill a need", note = "only `Open`, `Pooled`, `Grant` and `Consented` live longer than one call")]
pub trait Lends<C>: Kind<C> { const HOLDS: Holds; }
const fn kept(name: &'static str, shape: Shape) -> Spot { Spot { name, about: "", shape, options: None, host: "", tuning: false } }

/// One life of the step: a restart makes a new one, and the new one gets the same answers.
pub type Seed = Arc<Life>;
/// What `run` gets besides its form: the hands of the component, and what the engine kept.
pub struct Cx<C: Component> { from: FromOf<C>, ops: Ops<C> }
impl<C: Component> Deref for Cx<C> { type Target = Ops<C>; fn deref(&self) -> &Ops<C> { &self.ops } }
impl<C: Component> Cx<C> {
    /// Opens a secret in the body of a step. Only a component that said why (`OPENS_LOGIN`).
    pub fn reveal<'s>(&self, secret: &'s Secret) -> &'s str { const { assert!(!C::OPENS_LOGIN.is_empty(), "this component did not say why it opens a login: `const OPENS_LOGIN: &str = \"...\"`") }; secret.open() }
    /// Nothing, the last mark, the answers, the address: see the kind.
    pub fn from(&self) -> FromOf<C> { self.from.clone() }
    /// For the first words to a client while a connection is being opened.
    pub fn opening(&self) -> Pass<Opening> where LiveOf<C>: Gated { Pass::new(String::new()) }
    pub fn test(from: FromOf<C>) -> Self { Self { from, ops: Ops::test() } }
}

pub type Out<T> = Fut<'static, Result<T>>;
/// The erased component: plain function pointers, so that the registry is a `const`.
#[derive(Clone, Copy)]
pub enum Phases {
    Once(fn(Filled, Seed) -> Out<Json>),
    Stream(fn(Filled, Arc<dyn Fn(Json) + Send + Sync>, Seed) -> Out<Json>),
    Page(fn(Filled, Option<Json>, Seed) -> Out<(Vec<Json>, Option<Json>)>),
    Batch { split: fn(Filled, Seed) -> Out<Vec<Json>>, one: fn(Filled, Json, Seed) -> Out<Json> },
    Pick(fn(Filled, Seed) -> Out<Vec<(&'static str, Json)>>),
    Stops(fn(Filled, Seed) -> Out<Stops<Json>>),
    Job { start: fn(Filled, Seed) -> Out<(Json, Later)>, look: fn(Filled, Json, Seed) -> Out<Look<Json>> },
    Wait { run: fn(Filled, Seed) -> Out<Json>, check: fn(Json) -> Result<Json> },
    Turn(fn(Filled, Option<Back<Json>>, Seed) -> Out<Turn<Json, Json>>),
    Poll(fn(Filled, Option<Json>, Seed) -> Out<Brought>),
    Listen { open: fn(Filled, Option<Json>, Seed) -> Out<Box<dyn std::any::Any + Send>>, next: fn(Filled, Line, Seed) -> Out<Brought>, stored: fn(Line, Json) -> Out<()> },
    Hook { attach: fn(Filled, Address, Seed) -> Out<Webhook<Json>>, proof: Proof, paste: &'static str, secret: fn(Filled) -> Result<Option<Secret>>, accept: fn(Filled, Json, Letter, Seed) -> Out<Heard<(String, Json)>> },
    Supply(fn(Filled, Seed) -> Out<(AnyArc, Option<i64>)>),
    Consent { open: fn(Filled, Json, Seed) -> Out<(AnyArc, Option<i64>)>, page: fn(Filled, &str) -> Result<String>, trade: fn(Filled, Secret, String, Seed) -> Out<Json>, renew: fn(Filled, Json, Seed) -> Out<Json> },
    Pool(fn(Arc<dyn Fn() -> Result<(Filled, Arc<Watch>, Seed)> + Send + Sync>, Option<ResetFn>) -> AnyArc), // a new connection opens in a life of its own
    Scope { open: fn(Filled, Seed) -> Out<AnyArc>, close: fn(AnyArc, bool) -> Out<()> },
    Flow,                                                                                    // a saved workflow, called like a component
}
/// The form with its rights in it. Every phase gets a fresh one, and may take it apart.
fn form<C: Form>(f: Filled) -> Result<C> { C::read(f.with_rights(&C::SHAPE)) }
fn run<C: Component>(f: Filled, from: FromOf<C>, s: Seed) -> impl Future<Output = Result<C::Gives>> + Send { async move { form::<C>(f)?.run(Cx { from, ops: Ops::new(s) }).await } }
fn back<T: Field>(j: Json) -> Result<T> { if j == Json::Null && let Some(t) = T::absent() { return Ok(t) } T::read(Filled::of(j)) }

// ── steps ──
impl<C: Component<Gives = T>, T: Data> Kind<C> for T {
    type From = (); type Live = Nothing; const NAME: &'static str = "value"; const OUT: Shape = T::SHAPE;
    const PHASES: Phases = Phases::Once(|f, s| Box::pin(async move { Ok(run::<C>(f, (), s).await?.write()) }));
}
/// Says things while it works: tokens for a screen. They are gone when nobody listens; only the value is durable.
pub struct Streamed<D, T> { pub out: T, of: PhantomData<fn() -> D> }
impl<D, T> Streamed<D, T> { pub fn done(out: T) -> Self { Self { out, of: PhantomData } } }
pub struct Voice<D> { say: Arc<dyn Fn(Json) + Send + Sync>, of: PhantomData<fn(D)> }
impl<D> Clone for Voice<D> { fn clone(&self) -> Self { Self { say: self.say.clone(), of: PhantomData } } }
impl<D: Data> Voice<D> { pub fn say(&self, d: &D) { (self.say)(d.write()) } }
impl<C: Component<Gives = Self>, D: Data, T: Data> Kind<C> for Streamed<D, T> {
    type From = Voice<D>; type Live = Nothing; const NAME: &'static str = "stream"; const OUT: Shape = T::SHAPE;
    const PHASES: Phases = Phases::Stream(|f, say, s| Box::pin(async move { Ok(run::<C>(f, Voice { say, of: PhantomData }, s).await?.out.write()) }));
}
/// One page and where the next begins. The engine commits every page with its mark.
pub struct Page<T, M> { pub items: Vec<T>, pub next: Option<M> }
impl<C: Component<Gives = Self>, T: Data, M: Data + Sync> Kind<C> for Page<T, M> {
    type From = Option<M>; type Live = Nothing; const NAME: &'static str = "page"; const OUT: Shape = Shape::List(&T::SHAPE); const KEPT: Shape = Shape::Group(&[kept("mark", M::SHAPE)]);
    const PHASES: Phases = Phases::Page(|f, m, s| Box::pin(async move { let p = run::<C>(f, m.map(back).transpose()?, s).await?; Ok((p.items.iter().map(Data::write).collect(), p.next.map(|m| m.write()))) }));
}
/// Items that succeed or fail one by one. The engine freezes the list, then calls `one` for each, `at_once` together.
pub struct Batch<I> { pub items: Vec<I>, pub at_once: usize }
#[diagnostic::on_unimplemented(message = "`{Self}` gives a `Batch` but does not say what to do with one item", note = "implement `PerItem` for it: `type Item`, `type Out`, `async fn one`")]
pub trait PerItem: Form { type Item: Data; type Out: Data; fn one(self, item: Self::Item, cx: &Ops<Self>) -> impl Future<Output = Result<Self::Out>> + Send; }
impl<C: Component<Gives = Self> + PerItem<Item = I>, I: Data> Kind<C> for Batch<I> {
    type From = (); type Live = Nothing; const NAME: &'static str = "batch"; const OUT: Shape = Shape::List(&Shape::Group(&[kept("ok", <<C as PerItem>::Out as Field>::SHAPE), kept("failed", Shape::Maybe(&String::SHAPE)), kept("unknown", Shape::Maybe(&String::SHAPE))])); const KEPT: Shape = Shape::Group(&[kept("item", I::SHAPE)]);
    const PHASES: Phases = Phases::Batch { split: |f, s| Box::pin(async move { Ok(run::<C>(f, (), s).await?.items.iter().map(Data::write).collect()) }),
        one: |f, i, s| Box::pin(async move { Ok(form::<C>(f)?.one(back(i)?, &Ops::new(s)).await?.write()) }) };
}
/// Which exits fire. `Ports` is derived: on an enum exactly one fires; on a struct of `Option`s every one that is `Some`, each with a value of its own, and with none of them the branch ends here (a filter). The catalog reads `NAMES`.
pub struct Pick<P>(pub P);
pub trait Ports: Send + 'static { const NAMES: &'static [&'static str]; fn out(self) -> Vec<(&'static str, Json)>; }
impl<C: Component<Gives = Self>, P: Ports> Kind<C> for Pick<P> {
    type From = (); type Live = Nothing; const NAME: &'static str = "pick"; const OUT: Shape = Shape::Ports(P::NAMES);
    const PHASES: Phases = Phases::Pick(|f, s| Box::pin(async move { Ok(run::<C>(f, (), s).await?.0.out()) }));
}
/// A step that may end the whole run, well or badly. Only a component that says so in `Gives` can do it, and the catalog shows it.
#[derive(Clone, Debug, PartialEq)] pub enum Stops<T> { GoOn(T), Finished(String), Failed { code: String, why: String } }
impl<C: Component<Gives = Self>, T: Data> Kind<C> for Stops<T> {
    type From = (); type Live = Nothing; const NAME: &'static str = "stops"; const OUT: Shape = T::SHAPE;
    const PHASES: Phases = Phases::Stops(|f, s| Box::pin(async move { Ok(match run::<C>(f, (), s).await? { Stops::GoOn(v) => Stops::GoOn(v.write()), Stops::Finished(t) => Stops::Finished(t), Stops::Failed { code, why } => Stops::Failed { code, why } }) }));
}
/// A job that runs somewhere else. `end` is a stored request, so a cancel needs neither this build nor this plugin.
pub struct Started<T> { pub ticket: T, pub end: Later }
pub enum Look<O> { Running { again_in_s: i64 }, Done(O), Failed(String) }
#[diagnostic::on_unimplemented(message = "`{Self}` starts a remote job but does not say how to look at it", note = "implement `Job` for it: `type Ticket`, `type Out`, `async fn look`")]
pub trait Job: Form { type Ticket: Data; type Out: Data; fn look(self, ticket: &Self::Ticket, cx: &Ops<Self>) -> impl Future<Output = Result<Look<Self::Out>>> + Send; }
impl<C: Component<Gives = Self> + Job<Ticket = T>, T: Data + Sync> Kind<C> for Started<T> {
    type From = (); type Live = Nothing; const NAME: &'static str = "job"; const OUT: Shape = <<C as Job>::Out as Field>::SHAPE; const KEPT: Shape = Shape::Group(&[kept("ticket", T::SHAPE)]);
    const PHASES: Phases = Phases::Job { start: |f, s| Box::pin(async move { let j = run::<C>(f, (), s).await?; Ok((j.ticket.write(), j.end)) }),
        look: |f, t, s| Box::pin(async move { Ok(match form::<C>(f)?.look(&back(t)?, &Ops::new(s)).await? { Look::Running { again_in_s } => Look::Running { again_in_s }, Look::Done(o) => Look::Done(o.write()), Look::Failed(e) => Look::Failed(e) }) }) };
}
/// Asks a person, a service or a clock, as often as it wants, and goes on in the same body: `cx.ask("Promote?").within(3600).await?`. `F` is the form of an answer; it is checked when it is sent.
/// The body reads from top to bottom, also over a wait of days. What stands above a question has happened: a later life gets the same answers from the ledger, and nothing goes out again.
pub struct Wait<F, T> { out: T, of: PhantomData<fn() -> F> }
impl<F, T> Wait<F, T> { pub fn done(out: T) -> Self { Self { out, of: PhantomData } } }
impl<C: Component<Gives = Self>, F: Data + Sync, T: Data> Kind<C> for Wait<F, T> {
    type From = (); type Live = Nothing; const NAME: &'static str = "wait"; const OUT: Shape = T::SHAPE; const KEPT: Shape = Shape::Group(&[kept("answer", F::SHAPE)]);
    const PHASES: Phases = Phases::Wait { check: |j| Ok(back::<F>(j)?.write()), run: |f, s| Box::pin(Parked { life: s.clone(), body: Box::pin(async move { Ok(run::<C>(f, (), s).await?.out.write()) }) }) };
}
/// A question that has no answer never comes back: the body stands still, and the engine puts it away. So no `match` and no `unwrap_or` can take "not yet" for an answer.
struct Parked { body: Out<Json>, life: Seed }
impl Future for Parked { type Output = Result<Json>; fn poll(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<Self::Output> { use std::task::Poll; match self.body.as_mut().poll(cx) { Poll::Pending => self.life.parked().map_or(Poll::Pending, |w| Poll::Ready(Err(w))), r => r } } }
/// `answer()` waits as long as it takes, `within(s)` at most so long: `None` is silence.
#[must_use = "it is asked when it is awaited: `.answer().await?` or `.within(3600).await?`"]
pub struct Question<F> { life: Seed, text: String, of: PhantomData<fn() -> F> }
impl<F: Data> Question<F> {
    pub async fn answer(self) -> Result<F> { self.until(None).await?.ok_or_else(|| Fault::bad("nobody answered")) }
    pub async fn within(self, seconds: i64) -> Result<Option<F>> { self.until(Some(crate::world::now() + seconds)).await } // the first life writes the time down, and it counts
    pub async fn until(self, at: Option<i64>) -> Result<Option<F>> { match self.life.ask(&self.text, at)? { Some(a) if *a.get("late") != Json::Null => Ok(None), Some(a) => back(a.get("answer").clone()).map(Some), None => std::future::pending().await } }
}
impl<C: Component<Gives = Wait<F, T>>, F: Data + Sync, T: Data> Cx<C> {
    /// Asks a person.
    pub fn ask(&self, text: impl Into<String>) -> Question<F> { Question { life: self.ops.life.clone(), text: text.into(), of: PhantomData } }
    /// Waits for a service that has been told `cx.address()`.
    pub fn callback(&self) -> Question<F> { self.ask("") }
    pub fn address(&self) -> Address { self.ops.life.address() }
    pub async fn sleep(&self, seconds: i64) -> Result<()> { self.callback().within(seconds).await.map(drop) }
    pub async fn sleep_until(&self, at: i64) -> Result<()> { self.callback().until(Some(at)).await.map(drop) }
    /// For unit tests: the next question gets this answer, or none.
    pub fn said(self, answer: Option<F>) -> Self { let (s, w) = (&self.ops.life.space, &self.ops.life.who); let n = s.keys(&format!("{w}/answer/")).len(); s.keep(&format!("{w}/answer/{n}"), answer.map_or(Json::obj([("late", true.into())]), |a| Json::obj([("answer", a.write())]))); self }
}
/// A loop with durable state: the engine makes the calls, commits, and enters again with `cx.from() = Some(Back)`.
pub enum Turn<S, T> { Calls { keep: S, wishes: Vec<Wish> }, Done(T) }
#[derive(Clone)]
pub struct Back<S> { pub keep: S, pub answers: Vec<(String, Json)> }
impl<C: Component<Gives = Self>, S: Data + Sync, T: Data> Kind<C> for Turn<S, T> {
    type From = Option<Back<S>>; type Live = Nothing; const NAME: &'static str = "turn"; const OUT: Shape = T::SHAPE; const KEPT: Shape = Shape::Group(&[kept("keep", S::SHAPE)]);
    const PHASES: Phases = Phases::Turn(|f, b, s| Box::pin(async move {
        let from = b.map(|b| Ok::<_, Fault>(Back { keep: back(b.keep)?, answers: b.answers })).transpose()?;
        Ok(match run::<C>(f, from, s).await? { Turn::Calls { keep, wishes } => Turn::Calls { keep: keep.write(), wishes }, Turn::Done(t) => Turn::Done(t.write()) })
    }));
}
/// A call that a model wants. Only a row of `Rows<Tool>` can make one, so it always means that row, with that row's connections.
pub struct Wish { pub(crate) place: String, pub(crate) row: Option<String>, pub(crate) args: Json }
impl<T> Call<T> { /// A loop calls its body.
    pub fn wish(&self, args: Json) -> Wish { Wish { place: self.at.clone(), row: None, args } }
    /// The places that were left open in it.
    pub fn asks(&self) -> Vec<String> { self.card.holes().into_iter().map(|h| h.0).collect() } }
/// One tool of an agent: any step, or a saved workflow, with places left open for the model.
#[derive(Form)] pub struct Tool { /** A person says yes to every call */ pub(crate) approve: Option<bool>, /** At most so many calls in one run */ pub(crate) times: Option<i64>, pub(crate) call: Call }
#[derive(Data)] pub struct Hole { pub name: String, pub about: String }
#[derive(Data)] pub struct Card { pub name: String, pub about: String, pub asks: Vec<Hole> }
impl Rows<Tool> {
    pub fn cards(&self) -> Vec<Card> { self.rows.iter().map(|r| Card { name: r.name.clone(), about: r.is.call.card.about(), asks: r.is.call.card.holes().into_iter().map(|(name, about)| Hole { name, about }).collect() }).collect() }
    pub fn wish(&self, name: &str, args: Json) -> Result<Wish> {
        self.rows.iter().find(|r| r.name == name).map(|r| Wish { place: self.at.clone(), row: Some(r.name.clone()), args }).ok_or_else(|| Fault::bad(format!("no tool `{name}`")))
    }
}

// ── triggers ──
/// An address that the engine made for this one wait or this one activation, and the secret that belongs to it.
#[derive(Clone)] pub struct Address { pub url: String, pub secret: Secret }
impl Address { pub(crate) fn of(s: &crate::store::Space, who: &str) -> Self { let k = format!("{who}/secret"); let secret = match s.kept(&k) { Some(Json::Secret(t)) => Secret::new(t), _ => { let t = Secret::new(crate::json::digest(&format!("random {} {who}", s.tenant))); s.keep(&k, t.seal()); t } }; Self { url: format!("https://nebula/hook/{}/{who}", s.tenant), secret } } }
impl Address { /** For a service that wants an id from us: one for each activation. */ pub fn id(&self) -> String { crate::json::digest(&self.url) } }
/// Something that starts a run. `id` makes it start only one.
pub trait Event: Data { fn id(&self) -> String; }
/// New events and the mark to go on from: one commit. `cx.from()` is the last mark; the first poll only sets it. `ack` is sent after the commit, until it is through.
pub struct Polled<E, M> { pub events: Vec<E>, pub mark: M, pub ack: Later, pub broke: Option<Fault> }
impl<E, M> Polled<E, M> { pub fn of(events: Vec<E>, mark: M) -> Self { Self { events, mark, ack: Later::nothing(), broke: None } }
    /// The service hears it once the runs are stored; it is repeated until it is through.
    pub fn ack(self, ack: Later) -> Self { Self { ack, ..self } }
    /// It went wrong half way: what came before starts its runs, `mark` stands behind the last of them, and the next look comes later.
    pub fn broke(self, why: Fault) -> Self { Self { broke: Some(why), ..self } } }
pub type Brought = (Vec<(String, Json)>, Json, Later, Option<Fault>);
impl<E: Event, M: Data> Polled<E, M> { fn write(self) -> Brought { (self.events.iter().map(|e| (e.id(), e.write())).collect(), self.mark.write(), self.ack, self.broke) } }
impl<C: Component<Gives = Self>, E: Event, M: Data + Sync> Kind<C> for Polled<E, M> {
    type From = Option<M>; type Live = Nothing; const NAME: &'static str = "poll"; const OUT: Shape = E::SHAPE; const KEPT: Shape = Shape::Group(&[kept("mark", M::SHAPE)]);
    const PHASES: Phases = Phases::Poll(|f, m, s| Box::pin(async move { Ok(run::<C>(f, m.map(back).transpose()?, s).await?.write()) }));
}
/// `Pace::every(300).idle_up_to(3600)`: every five minutes; while nothing new comes or it fails, twice as long each time, up to an hour.
#[derive(Clone, Copy, Debug, PartialEq)] pub struct Pace { every: i64, idle: i64 }
impl Pace {
    pub const fn every(seconds: i64) -> Self { assert!(seconds > 0, "a pace of nothing is a loop"); Self { every: seconds, idle: seconds } }
    pub const fn idle_up_to(self, seconds: i64) -> Self { assert!(seconds >= self.every, "the longest rest is shorter than the usual one"); Self { idle: seconds, ..self } }
    /// The rest after `quiet` looks that brought nothing. Up to a tenth is added by the name of the trigger, so a thousand of them do not all come at one second.
    pub(crate) fn rest(self, quiet: i64, who: &str) -> i64 {
        let long = self.every.saturating_mul(1 << quiet.clamp(0, 30)).min(self.idle); let spread = i64::from(crate::json::digest(&who).bytes().fold(0u8, u8::wrapping_add)); long + long * spread / 2560
    }
}
/// A line that stays open: a WebSocket, a queue. `run` opens it, with `cx.from()` = the last mark. One worker holds it and calls `next` until it breaks; then `run` again.
pub struct Listening<L>(pub L);
#[diagnostic::on_unimplemented(message = "`{Self}` opens a line and does not say how to read from it", note = "write `async fn next(self, line: &mut Line, cx) -> Result<Polled<Event, Mark>>` beside `run`")]
pub trait Listens: Form {
    type Line: Send + 'static; type Event: Event; type Mark: Data + Sync;
    fn next(self, line: &mut Self::Line, cx: &Ops<Self>) -> impl Future<Output = Result<Polled<Self::Event, Self::Mark>>> + Send;
    /// The runs are stored: say so on the line, for a service that would send them again.
    fn stored(_line: &mut Self::Line, _mark: &Self::Mark) -> impl Future<Output = Result<()>> + Send { async { Ok(()) } }
}
/// The open line, between two calls.
pub type Line = Arc<std::sync::Mutex<Option<Box<dyn std::any::Any + Send>>>>;
fn taken<L: 'static>(line: &Line) -> Result<Box<L>> { line.lock().unwrap_or_else(|e| e.into_inner()).take().and_then(|l| l.downcast().ok()).ok_or_else(|| Fault::bad("the line is not open")) }
fn put<L: Send + 'static>(line: &Line, l: Box<L>) { *line.lock().unwrap_or_else(|e| e.into_inner()) = Some(l) }
impl<C: Component<Gives = Self> + Listens<Line = L>, L: Send + 'static> Kind<C> for Listening<L> {
    type From = Option<C::Mark>; type Live = Nothing; const NAME: &'static str = "listener"; const OUT: Shape = <<C as Listens>::Event as Field>::SHAPE; const KEPT: Shape = Shape::Group(&[kept("mark", <C as Listens>::Mark::SHAPE)]);
    const PHASES: Phases = Phases::Listen { open: |f, m, s| Box::pin(async move { let l = run::<C>(f, m.map(back).transpose()?, s).await?.0; Ok(Box::new(l) as Box<dyn std::any::Any + Send>) }),
        next: |f, line, s| Box::pin(async move { let ops = Ops::new(s); let mut l = taken::<L>(&line)?; let got = form::<C>(f)?.next(&mut l, &ops).await; put(&line, l); Ok(got?.write()) }),
        stored: |line, mark| Box::pin(async move { let mark = back(mark)?; let mut l = taken::<L>(&line)?; let got = C::stored(&mut l, &mark).await; put(&line, l); got }) };
}
/// A subscription at another service. `run` makes it, with `cx.from()` = the address and the secret of this activation. `end` takes it off; `until`: the engine makes a new one before.
/// `secret`: the one that the service made and gave back; letters are proved with it, and it lies sealed beside `sub`.
pub struct Webhook<S> { pub sub: S, pub end: Later, pub until: Option<i64>, pub secret: Option<Secret> }
impl<S> Webhook<S> { pub fn to(sub: S, end: Later) -> Self { Self { sub, end, until: None, secret: None } } pub fn until(self, at: Option<i64>) -> Self { Self { until: at, ..self } } pub fn proved_by(self, secret: Secret) -> Self { Self { secret: Some(secret), ..self } }
    /// The person pastes the address there himself: nothing to register, nothing to take off.
    pub fn pasted(sub: S) -> Self { Self::to(sub, Later::nothing()) } }
#[derive(Debug, PartialEq)]
pub enum Heard<E> { Events(Vec<E>), Reply(String), Nothing }
/// How a letter shows that it is genuine. The engine checks it over the bytes that came; nobody sees a letter before.
#[derive(Clone, Copy)]
pub enum Proof { /** the secret itself stands in this header */ Token(&'static str), Hmac(Hmac), /** nothing proves it, and why that is no harm */ Nothing(&'static str) }
/// HMAC-SHA256 of `over(letter)`; the header says `prefix` and then the result. (`header`, `prefix`, `over` are judge 2's graft out of A.)
#[derive(Clone, Copy)] pub struct Hmac { header: &'static str, prefix: &'static str, over: Option<fn(&Letter) -> String>, key64: bool, sign64: bool, fresh: Option<(&'static str, i64)> }
impl Proof {
    /// Over the raw body, in hex: GitHub (`sha256=..`), Airtable (`hmac-sha256=..`), and a bare one.
    pub const fn hmac(header: &'static str) -> Self { Self::Hmac(Hmac { header, prefix: "", over: None, key64: false, sign64: false, fresh: None }) }
    /// `v0=` for Slack, `v1=` for Stripe: one of the parts of the header, cut at commas, is this and the result.
    pub const fn prefix(self, prefix: &'static str) -> Self { match self { Self::Hmac(h) => Self::Hmac(Hmac { prefix, ..h }), p => p } }
    /// What is signed, if it is not the body alone.
    pub const fn over(self, over: fn(&Letter) -> String) -> Self { match self { Self::Hmac(h) => Self::Hmac(Hmac { over: Some(over), ..h }), p => p } }
    /// This header holds the second of sending; an older letter is refused. (From A.)
    pub const fn fresh(self, header: &'static str, seconds: i64) -> Self { match self { Self::Hmac(h) => Self::Hmac(Hmac { fresh: Some((header, seconds)), ..h }), p => p } }
    /// The service writes the key in base64.
    pub const fn key64(self) -> Self { match self { Self::Hmac(h) => Self::Hmac(Hmac { key64: true, ..h }), p => p } }
    /// The result stands in base64 (Shopify).
    pub const fn sign64(self) -> Self { match self { Self::Hmac(h) => Self::Hmac(Hmac { sign64: true, ..h }), p => p } }
    pub fn told(&self) -> String { match self { Self::Token(h) => format!("a token in {h}"), Self::Hmac(h) => format!("HMAC-SHA256 in {}{}", h.header, if h.over.is_some() { ", over more than the body" } else { "" }), Self::Nothing(why) => format!("nothing: {why}") } }
    fn fits(&self, l: &Letter, secret: &Secret) -> bool { use crate::world::{base64, hex, hmac, unbase64}; let even = |a: &str, b: &str| a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0, |n, (a, b)| n | (a ^ b)) == 0; // in constant time
        match self { Self::Nothing(_) => true, Self::Token(h) => !secret.open().is_empty() && even(l.header(h), secret.open()),
            Self::Hmac(h) => { if let Some((at, most)) = h.fresh && !l.header(at).parse::<i64>().is_ok_and(|t| (crate::world::now() - t).abs() <= most) { return false } let key = if h.key64 { unbase64(secret.open()) } else { secret.open().as_bytes().to_vec() }; if key.is_empty() { return false } let sum = hmac(&key, h.over.map_or_else(|| l.raw.clone(), |f| f(l)).as_bytes()); let sum = if h.sign64 { base64(&sum) } else { hex(&sum) };
                l.header(h.header).split(',').any(|p| { let p = p.trim(); if h.prefix.is_empty() && !h.sign64 { even(p.rsplit('=').next().unwrap_or(""), &sum) } else { p.strip_prefix(h.prefix).is_some_and(|p| even(p, &sum)) } }) } } }
}
#[diagnostic::on_unimplemented(message = "`{Self}` subscribes at a service but does not say how a letter proves itself and what it means", note = "implement `Hook` for it: `const PROOF`, `type Sub`, `type Event`, `async fn accept`")]
pub trait Hook: Form {
    const PROOF: Proof; type Sub: Data; type Event: Event;
    /// Where a person pastes the address, for a service that takes no registration: `Slack app > Event Subscriptions > Request URL`. The address outlives every edit. Empty: `run` registers it.
    const PASTE: &'static str = "";
    /// For a secret that the person brings along, as from Slack. Otherwise it is the one in `Webhook`, or else the one that `run` got in `cx.from()`.
    fn secret(&self) -> Option<&Secret> { None }
    fn accept(self, sub: &Self::Sub, letter: Letter, cx: &Ops<Self>) -> impl Future<Output = Result<Heard<Self::Event>>> + Send;
}
impl<C: Component<Gives = Self> + Hook<Sub = S>, S: Data + Sync> Kind<C> for Webhook<S> {
    type From = Address; type Live = Nothing; const NAME: &'static str = "hook"; const OUT: Shape = <<C as Hook>::Event as Field>::SHAPE; const KEPT: Shape = Shape::Group(&[kept("sub", S::SHAPE)]);
    const PHASES: Phases = Phases::Hook { attach: |f, url, s| Box::pin(async move { let a = run::<C>(f, url, s).await?; Ok(Webhook { sub: a.sub.write(), end: a.end, until: a.until, secret: a.secret }) }), proof: C::PROOF, paste: C::PASTE, secret: |f| Ok(form::<C>(f)?.secret().cloned()),
        accept: |f, sub, l, s| Box::pin(async move { Ok(match form::<C>(f)?.accept(&back(sub)?, l, &Ops::new(s)).await? { Heard::Events(e) => Heard::Events(e.iter().map(|e| (e.id(), e.write())).collect()), Heard::Reply(t) => Heard::Reply(t), Heard::Nothing => Heard::Nothing }) }) };
}
/// While letters come in, a hook may move its own `Sub`: a cursor, for a service that only says "look". One commit with the runs.
impl<C: Hook> Ops<C> { pub fn keep(&self, sub: &C::Sub) { *self.life.moved.lock().unwrap() = Some(sub.write()) } }
/// A delivery that has proved itself. `raw`: the text as it came. `body`: the same as data, `Null` if it is no JSON.
pub struct Letter { headers: Vec<(String, String)>, pub raw: String, pub body: Json }
impl Letter {
    pub fn header(&self, k: &str) -> &str { self.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(k)).map_or("", |(_, v)| v) }
    /// `t` out of `t=12,v1=ab`.
    pub fn part(&self, header: &str, k: &str) -> &str { self.header(header).split(',').find_map(|p| p.trim().strip_prefix(k)?.strip_prefix('=')).unwrap_or("") }
    /// The body as data; fields that `T` does not name are left out.
    pub fn read<T: Field>(&self) -> Result<T> { T::read(Filled::of(T::SHAPE.answer(&self.body))) }
    pub(crate) fn open(headers: Vec<(String, String)>, raw: String, proof: Proof, secret: &Secret) -> Result<Self> {
        let l = Self { headers, body: Json::Null, raw }; if proof.fits(&l, secret) { Ok(Self { body: Json::parse(&l.raw).unwrap_or_default(), ..l }) } else { Err(Fault::bad("the letter does not prove where it comes from")) } // parsed only after the proof
    }
}

// ── things that others use ──
pub struct Open<L>(pub L);                                   // shared by all
pub struct Pooled<L>(pub L);                                 // `run` makes one connection; the engine owns the pool
pub struct Grant<S> { pub secret: S, pub until: Option<i64> } // runs again before `until`
impl<C: Component<Gives = Self>, L: Gated> Kind<C> for Open<L> {
    type From = (); type Live = L; const NAME: &'static str = "open"; const STEP: bool = false;
    const PHASES: Phases = Phases::Supply(|f, s| Box::pin(async move { Ok((Arc::new(Direct(Arc::new(run::<C>(f, (), s).await?.0))) as AnyArc, None)) }));
}
impl<C: Component<Gives = Self>, S: Gated> Kind<C> for Grant<S> {
    type From = (); type Live = S; const NAME: &'static str = "grant"; const STEP: bool = false;
    const PHASES: Phases = Phases::Supply(|f, s| Box::pin(async move { let g = run::<C>(f, (), s).await?; Ok((Arc::new(Direct(Arc::new(g.secret))) as AnyArc, g.until)) }));
}
impl<C: Component<Gives = Self>, L: Gated> Kind<C> for Pooled<L> {
    type From = (); type Live = Pool<L>; const NAME: &'static str = "pooled"; const STEP: bool = false;
    const PHASES: Phases = Phases::Pool(|form, reset| Arc::new(Direct(Arc::new(Pool::<L>::new(Box::new(move || { let made = form(); Box::pin(async move {
        let (f, watch, life) = made?; let one = run::<C>(f, (), life).await?.0; watch.close(); Ok((one, watch)) }) }), reset)))));
}
impl<C: Component<Gives = Self>, L: Gated> Lends<C> for Open<L> { const HOLDS: Holds = if L::CHECKED { Holds::Passes } else { Holds::Unknown }; }
impl<C: Component<Gives = Self>, S: Gated> Lends<C> for Grant<S> { const HOLDS: Holds = Holds::Login; }
impl<C: Component<Gives = Self>, L: Gated> Lends<C> for Pooled<L> { const HOLDS: Holds = if L::CHECKED { Holds::Passes } else { Holds::Unknown }; }
impl<C: Component<Gives = Self> + Consent, S: Gated> Lends<C> for Consented<S> { const HOLDS: Holds = Holds::Login; }
/// An account that a person opens on another page. The engine keeps the tokens sealed, beside the record; `run` makes the secret out of them.
pub struct Consented<S> { pub secret: S, pub until: Option<i64> }
#[diagnostic::on_unimplemented(message = "`{Self}` needs a consent page but does not say how the consent goes", note = "implement `Consent` for it: `type Tokens`, `fn page`, `async fn trade`, `async fn renew`")]
pub trait Consent: Form {
    type Tokens: Tokens;
    fn page(&self, back_to: &str) -> String;
    fn trade(self, code: Secret, back_to: &str, cx: &Ops<Self>) -> impl Future<Output = Result<Self::Tokens>> + Send;
    fn renew(self, old: Self::Tokens, cx: &Ops<Self>) -> impl Future<Output = Result<Self::Tokens>> + Send; // a refresh token is spent by it: a write
}
/// Written into the sealed column and nowhere else, so it is not `Data`.
pub trait Tokens: Field + Clone { fn seal(&self) -> Json; }
impl<C: Component<Gives = Self> + Consent, S: Gated> Kind<C> for Consented<S> {
    type From = <C as Consent>::Tokens; type Live = S; const NAME: &'static str = "consented"; const STEP: bool = false;
    const PHASES: Phases = Phases::Consent { open: |f, t, s| Box::pin(async move { let g = run::<C>(f, back(t)?, s).await?; Ok((Arc::new(Direct(Arc::new(g.secret))) as AnyArc, g.until)) }),
        page: |f, to| Ok(form::<C>(f)?.page(to)), trade: |f, code, to, s| Box::pin(async move { Ok(form::<C>(f)?.trade(code, &to, &Ops::new(s)).await?.seal()) }), renew: |f, t, s| Box::pin(async move { Ok(form::<C>(f)?.renew(back(t)?, &Ops::new(s)).await?.seal()) }) };
}
/// A live thing for the nodes inside a region; the engine closes it once, with how the region ended.
pub struct Scope<L>(pub L);
#[diagnostic::on_unimplemented(message = "`{Self}` opens a scope but does not say how it ends", note = "implement `Ends` for it: `async fn close(live, good)`")]
pub trait Ends<L>: Form { fn close(live: Arc<L>, good: bool, pass: &Pass<Opening>) -> impl Future<Output = Result<(), Fault>> + Send; }
impl<C: Component<Gives = Self> + Ends<L>, L: Gated> Kind<C> for Scope<L> {
    type From = (); type Live = L; const NAME: &'static str = "scope"; const STEP: bool = false;
    const PHASES: Phases = Phases::Scope { open: |f, s| Box::pin(async move { Ok(Arc::new(Direct(Arc::new(run::<C>(f, (), s).await?.0))) as AnyArc) }),
        close: |live, good| Box::pin(async move { let live = live.downcast_ref::<Direct<L>>().ok_or(Fault::NotData)?.0.clone(); C::close(live, good, &Pass::new(String::new())).await }) };
}
/// A login has no saved connection to its own service, so it opens the client here. A step has no such way.
impl<C: Consent> Ops<C> { pub fn service<L: Gated>(&self, client: L) -> Here<L> { Here::new(client) } }
// ── care of what lives: three traits, each optional ──
// Nobody declares that a component has one: `entries!` sees it. A method that is written and never called, or promised and not written, cannot happen.
/// Makes a pooled connection as good as new before the next run gets it. Without it a connection is used once.
pub trait Resets<L: Gated>: Component<Gives = Pooled<L>> { fn reset(one: &L, pass: &Pass<Opening>) -> impl Future<Output = Result<(), Miss>> + Send; }
/// The button "check". The text is for the person: whose account it is, the version of the server. It only looks.
pub trait Checks: Component { fn check(live: Arc<LiveOf<Self>>, pass: &Pass<Looks>) -> impl Future<Output = Result<String, Miss>> + Send; }
/// Takes the tokens back at the service.
pub trait Revokes: Consent { fn revoke(self, tokens: Self::Tokens, cx: &Ops<Self>) -> impl Future<Output = Result<()>> + Send; }
pub type ResetFn = for<'a> fn(&'a (dyn std::any::Any + Send + Sync)) -> Fut<'a, Result<(), Miss>>;
#[derive(Clone, Copy)] pub struct Care { pub reset: Option<ResetFn>, pub check: Option<fn(AnyArc) -> Out<String>>, pub revoke: Option<fn(Filled, Json, Seed) -> Out<()>> }
impl Care { pub const NONE: Self = Self { reset: None, check: None, revoke: None }; }
#[doc(hidden)] pub struct Probe<C, G>(PhantomData<(C, G)>);
/// A constant of the type itself goes before one of a trait, where its bounds hold: that is how `entries!` sees what is implemented.
#[doc(hidden)] pub trait Without { const RESET: Option<ResetFn> = None; const CHECK: Option<fn(AnyArc) -> Out<String>> = None; const REVOKE: Option<fn(Filled, Json, Seed) -> Out<()>> = None; }
impl<C, G> Without for Probe<C, G> {}
impl<C: Resets<L>, L: Gated> Probe<C, Pooled<L>> { pub const RESET: Option<ResetFn> = Some(|one| Box::pin(async move { C::reset(one.downcast_ref::<L>().ok_or_else(|| Miss::NotSent("another connection".into()))?, &Pass::new(String::new())).await })); }
impl<C: Checks, G> Probe<C, G> { pub const CHECK: Option<fn(AnyArc) -> Out<String>> = Some(|live| Box::pin(async move { Ok(C::check(live.downcast_ref::<Direct<LiveOf<C>>>().ok_or(Fault::NotData)?.0.clone(), &Pass::new(String::new())).await?) })); }
impl<C: Revokes, G> Probe<C, G> { pub const REVOKE: Option<fn(Filled, Json, Seed) -> Out<()>> = Some(|f, t, s| Box::pin(async move { form::<C>(f)?.revoke(back(t)?, &Ops::new(s)).await })); }
/// What the runtime admits: made by the compiler out of an `impl Component`, never by hand. The whole catalog is a constant. `kind: "old"`: it cannot say what it writes.
#[derive(Clone, Copy)]
pub struct ComponentDefinition { pub key: &'static str, pub was: &'static [&'static str], pub version: u32, pub kind: &'static str, pub metadata: ComponentMetadata, pub shape: Shape, pub sends: &'static [Spot], pub pace: Pace, pub out: Shape, pub kept: Shape, pub phases: Phases, pub upgrades: &'static [Upgrade], pub own: Option<&'static Sent>, pub opens_login: &'static str, pub care: Care, pub paste: &'static str,
    pub offers: fn() -> Vec<OfferInfo>, pub offered: fn(usize, &AnyArc) -> Option<Erased> }
pub const fn entry<C: Component>() -> ComponentDefinition {
    const { crate::upgrade::check(C::UPGRADES, C::VERSION, &C::SHAPE, &<C::Gives as Kind<C>>::KEPT);
        assert!(!<C::Gives as Kind<C>>::STEP || !C::SHAPE.holds(true) || !C::OPENS_LOGIN.is_empty(), "a step or a trigger asks for a login, and could give the password away. Ask for the connection (`Use<Api>`) and send through it; if the login has to be in its own hands, say why: `const OPENS_LOGIN: &str = \"...\"`") }
    ComponentDefinition { key: C::KEY, was: C::WAS, version: C::VERSION, kind: <C::Gives as Kind<C>>::NAME, metadata: C::METADATA, shape: C::SHAPE, sends: C::SENDS, pace: C::PACE, out: <C::Gives as Kind<C>>::OUT, kept: <C::Gives as Kind<C>>::KEPT, phases: <C::Gives as Kind<C>>::PHASES, upgrades: C::UPGRADES,
        own: C::OWN, opens_login: C::OPENS_LOGIN, care: Care::NONE, paste: match <C::Gives as Kind<C>>::PHASES { Phases::Hook { paste, .. } => paste, _ => "" }, offers: offers_of::<C>, offered: offered::<C> }
}
impl ComponentDefinition {
    /// `entries!` calls it, with what the component has.
    #[doc(hidden)] pub const fn with(self, care: Care) -> Self { Self { care, ..self } }
    pub fn is(&self, key: &str) -> bool { self.key == key || self.was.contains(&key) }
    /// Where a right can stand: in the form, or among the arguments.
    pub const fn rights(&self) -> [&'static [Spot]; 2] { [match self.shape { Shape::Group(f) => f, _ => &[] }, self.sends] }
    /// Every write, by the name of its right.
    pub fn all_sends(&self) -> Vec<(&'static str, &'static Sent)> { let mut all: Vec<_> = self.rights().into_iter().flatten().filter_map(|s| if let Shape::May(w) = s.shape { Some((s.name, w)) } else { None }).collect(); all.extend(self.own.map(|w| (w.request, w))); all }
    /// Abilities it asks for whose owner has not said what they do: address and key.
    pub fn unknown(&self) -> Vec<(String, &'static str)> { let mut out = vec![]; if !["open", "pooled", "grant", "consented", "scope"].contains(&self.kind) { self.shape.unknown("", &mut out) } out }
    /// What a person, an editor and a model read before anything runs.
    pub fn card(&self) -> Json { let sends = self.all_sends().into_iter().map(|(n, s)| Json::obj([("name", n.into()), ("call", s.line.into()), ("does", s.told().into())])).chain((!self.opens_login.is_empty()).then(|| Json::obj([("name", "login".into()), ("call", "holds a login itself".into()), ("does", format!("not known: {}", self.opens_login).into())]))).chain(self.unknown().into_iter().map(|(at, k)| Json::obj([("name", at[1..].into()), ("call", k.into()), ("does", "not known: the owner of this ability has not said what it does".into())]))).collect();
        Json::obj([("use", self.key.into()), ("name", self.metadata.name.into()), ("about", self.metadata.about.into()), ("kind", self.kind.into()), ("form", self.shape.told()), ("gives", self.out.told()), ("can be checked", self.care.check.is_some().into()), ("offers", Json::List((self.offers)().iter().map(|o| format!("{}@{}", o.0, o.1).into()).collect())),
        ("sends", if self.kind == "old" { "not known: an action of the old kind".into() } else { Json::List(sends) }), ("paste the address at", if self.paste.is_empty() { Json::Null } else { self.paste.into() }),
        ("proof", if let Phases::Hook { proof, .. } = self.phases { proof.told().into() } else { Json::Null })]) }
}
/// `entries![ListEvents, CreateEvent]` for `&[entry::<ListEvents>(), entry::<CreateEvent>()]`. With `lock "../contract.lock";` before it, rustc holds the published names (see `lock.rs`).
#[macro_export]
macro_rules! entries {
    (lock $lock:literal; $($C:ty),+ $(,)?) => { { const ALL: &[$crate::kind::ComponentDefinition] = $crate::entries![$($C),+]; #[allow(long_running_const_eval)] const _: () = { const SAID: $crate::lock::Said = $crate::lock::hold(include_str!($lock), ALL); if !SAID.fine() { panic!("{}", SAID.text()) } }; ALL } };
    ($($C:ty),+ $(,)?) => { &[$({ use $crate::kind::Without as _; $crate::kind::entry::<$C>().with($crate::kind::Care { reset: <$crate::kind::Probe<$C, <$C as $crate::kind::Component>::Gives>>::RESET, check: <$crate::kind::Probe<$C, <$C as $crate::kind::Component>::Gives>>::CHECK, revoke: <$crate::kind::Probe<$C, <$C as $crate::kind::Component>::Gives>>::REVOKE }) }),+] } }
