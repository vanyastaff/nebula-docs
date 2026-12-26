//! Roles over one form. The form (fields and needs), the key, the version and the journal are common to all;
//! what a component is responsible for is its role: a trait of its own, a method of its own, an answer of its own, rights of its own.
use std::{fmt::Debug, future::Future, marker::PhantomData, sync::{Arc, Mutex}};
pub use k_macros::component;

pub type Result<T> = std::result::Result<T, String>;
/// Plain data: what may leave a component.
#[diagnostic::on_unimplemented(message = "`{Self}` is no plain data and may not leave a component", note = "a connection, a login and a secret stay inside")]
pub trait Data: Clone + Debug + PartialEq + Send + Sync + 'static {}
impl Data for String {} impl Data for i64 {} impl Data for () {} impl<T: Data> Data for Vec<T> {}

// ── common to every role ──
#[diagnostic::on_unimplemented(message = "`{Self}` has no key and no role", note = "put `#[component(\"service.name\")]` on its `impl Step for ..`, `impl Poll for ..`")]
pub trait Component: Clone + Send + Sync + 'static {
    const KEY: &'static str;
    const VERSION: u32;
    /// Exactly one: a type has one value for it. The role demands its trait, and the trait demands the role.
    type Role: Role<Self>;
}
/// Sealed in the real crate. A new role is one trait, one answer, one line of rights, one driver.
#[diagnostic::on_unimplemented(message = "`{C}` says it is a {Self} but does not do what a {Self} does", note = "write the trait of that role for it")]
pub trait Role<C: Component>: 'static { const NAME: &'static str; fn drive(form: C, engine: &Engine) -> Result<Ended>; }
pub mod role { pub enum Step {} pub enum Choice {} pub enum Poll {} pub enum Webhook {} pub enum Connection {} }

// ── what a role may do: one table, read by rustc ──
/// Names the hands an author's function gets. A role with two functions may have two of them.
pub mod hands { pub enum Step {} pub enum Choice {} pub enum Poll {} pub enum Attach {} pub enum Accept {} pub enum Open {} }
#[diagnostic::on_unimplemented(message = "`Cx<{Self}>` cannot send a write", note = "only `Step::run` and `Webhook::attach` send; let the workflow put a Step behind this one")]
pub trait MaySend {}
#[diagnostic::on_unimplemented(message = "`Cx<{Self}>` cannot open a secret", note = "only `Connection::open` does; everybody else gets the opened client through `Use<..>`")]
pub trait MayReveal {}
#[diagnostic::on_unimplemented(message = "`Cx<{Self}>` cannot read a service")]
pub trait MayLook {}
macro_rules! may { ($($right:ident: $($hands:ident)*;)*) => { $($(impl $right for hands::$hands {})*)* } }
may! {
    MayLook:   Step Choice Poll Attach Accept;
    MaySend:   Step Attach;
    MayReveal: Open;
}

/// The hands of a component. Which of them exist is decided by the function they are given to.
pub struct Cx<H> { who: &'static str, log: Arc<Mutex<Vec<String>>>, of: PhantomData<fn(H)> }
impl<H> Cx<H> {
    pub async fn look<A: Client>(&self, on: &Use<A>, path: &str) -> Result<String> where H: MayLook { on.0.get(path) }
    /// Journaled before it leaves.
    pub async fn send<A: Client>(&self, on: &Use<A>, request: &str) -> Result<String> where H: MaySend {
        self.log.lock().unwrap().push(format!("open {} {request}", self.who));
        let answer = on.0.post(request)?;
        self.log.lock().unwrap().push(format!("done {} {request}", self.who));
        Ok(answer)
    }
    pub fn reveal<'s>(&self, secret: &'s Secret) -> &'s str where H: MayReveal { &secret.0 }
}
pub trait Client: Send + Sync + 'static { fn get(&self, path: &str) -> Result<String>; fn post(&self, request: &str) -> Result<String>; }
/// A need: a field like any other, at any depth.
pub struct Use<A>(pub Arc<A>);
impl<A> Clone for Use<A> { fn clone(&self) -> Self { Self(self.0.clone()) } }
#[derive(Clone)] pub struct Secret(String);
impl Secret { pub fn new(s: &str) -> Self { Self(s.into()) } }

// ── the roles ──
/// Does one thing outside or inside and gives an answer.
#[diagnostic::on_unimplemented(message = "`{Self}` is a Step but does not say how it runs", note = "write `impl Step for {Self}` with `async fn run`")]
pub trait Step: Component<Role = role::Step> { type Gives: StepAnswer<Self>; fn run(self, cx: Cx<hands::Step>) -> impl Future<Output = Result<Self::Gives>> + Send; }
/// Decides where the run goes on. Changes nothing outside.
#[diagnostic::on_unimplemented(message = "`{Self}` is a Choice but does not say how it chooses", note = "write `impl Choice for {Self}` with `async fn choose`")]
pub trait Choice: Component<Role = role::Choice> { type Exits: Exits; fn choose(self, cx: Cx<hands::Choice>) -> impl Future<Output = Result<Chosen<Self::Exits>>> + Send; }
/// Asks a service what is new since the cursor.
#[diagnostic::on_unimplemented(message = "`{Self}` is a Poll but does not say how it asks", note = "write `impl Poll for {Self}` with `async fn poll`")]
pub trait Poll: Component<Role = role::Poll> { type Event: Data; type Cursor: Data; fn poll(self, after: Option<Self::Cursor>, cx: Cx<hands::Poll>) -> impl Future<Output = Result<Polled<Self::Event, Self::Cursor>>> + Send; }
/// Is called by a service. No letter reaches `accept` unproved.
#[diagnostic::on_unimplemented(message = "`{Self}` is a Webhook but does not say how it registers and what it accepts", note = "write `impl Webhook for {Self}` with `PROOF`, `async fn attach` and `async fn accept`")]
pub trait Webhook: Component<Role = role::Webhook> {
    type Event: Data;
    const PROOF: Proof;
    /// Registers the address at the service: a write like any other, and in the same book.
    fn attach(self, url: String, cx: Cx<hands::Attach>) -> impl Future<Output = Result<()>> + Send;
    fn accept(self, letter: Letter, cx: Cx<hands::Accept>) -> impl Future<Output = Result<Vec<Self::Event>>> + Send;
}
/// Opens a client that others use. The only role that sees a secret.
#[diagnostic::on_unimplemented(message = "`{Self}` is a Connection but does not say how it opens", note = "write `impl Connection for {Self}` with `async fn open`")]
pub trait Connection: Component<Role = role::Connection> { type Client: Client; fn open(self, cx: Cx<hands::Open>) -> impl Future<Output = Result<Self::Client>> + Send; }

// ── the answers of a step ──
/// The role says who is responsible; the type of the answer says how the engine goes on. Answers are made of each other, roles are not.
#[diagnostic::on_unimplemented(message = "a Step may not give `{Self}`", note = "a Step gives plain data, a `Page`, a `Batch` of steps or a `Started` job; exits and stops belong to a Choice, events to a Poll or a Webhook")]
pub trait StepAnswer<C>: Send { fn finish(self, form: C, e: &Engine) -> Result<Ended>; }
impl<C, T: Data> StepAnswer<C> for T { fn finish(self, _: C, _: &Engine) -> Result<Ended> { Ok(Ended::Value(format!("{self:?}"))) } }
pub struct Page<T> { pub items: Vec<T>, pub more: bool }
impl<C, T: Data> StepAnswer<C> for Page<T> { fn finish(self, _: C, _: &Engine) -> Result<Ended> { Ok(Ended::Page(self.items.len(), self.more)) } }
/// Steps that succeed or fail one by one. Each has an answer of its own, so a batch of jobs or of pages needs no trait of its own.
pub struct Batch<S>(pub Vec<S>);
impl<C, S: Step> StepAnswer<C> for Batch<S> { fn finish(self, _: C, e: &Engine) -> Result<Ended> { Ok(Ended::Batch(self.0.into_iter().map(|s| e.drive(s)).collect())) } }
/// A job that runs somewhere else; `Job::look` asks for it until it is over.
pub struct Started<T>(pub T);
pub enum Look<T> { Running, Done(T) }
#[diagnostic::on_unimplemented(message = "`{Self}` starts a job but does not say how to look at it", note = "write `impl Job for {Self}` with `async fn look`")]
pub trait Job: Step<Gives = Started<Self::Ticket>> { type Ticket: Data; type Out: Data; fn look(self, ticket: Self::Ticket, cx: Cx<hands::Poll>) -> impl Future<Output = Result<Look<Self::Out>>> + Send; }
impl<C: Job<Ticket = T>, T: Data> StepAnswer<C> for Started<T> { fn finish(self, form: C, e: &Engine) -> Result<Ended> {
    for _ in 0..100 { if let Look::Done(out) = wait(form.clone().look(self.0.clone(), e.cx::<C, _>()))? { return Ok(Ended::Value(format!("{out:?}"))) } }
    Err("the job does not end".into()) } }

// ── the answers of the other roles ──
pub trait Exits: Send { fn name(&self) -> &'static str; }
pub enum Chosen<E> { Go(E), Stop(String) }
pub struct Polled<E, C> { pub events: Vec<E>, pub cursor: C }
pub struct Letter { pub token: String, pub body: String }
pub enum Proof { Token(&'static str), Nothing(&'static str) }

// ── the engine: one driver for a role, one book for all ──
#[derive(Debug, PartialEq)] pub enum Ended { Value(String), Page(usize, bool), Batch(Vec<Result<Ended>>), Exit(&'static str), Stopped(String), Starts(Vec<String>), Opened }
#[derive(Default)] pub struct Engine { pub log: Arc<Mutex<Vec<String>>>, pub letter: Option<(String, String)>, pub cursor: Mutex<Option<String>> }
impl Engine {
    pub fn drive<C: Component>(&self, form: C) -> Result<Ended> { <C::Role as Role<C>>::drive(form, self) }
    fn cx<C: Component, H>(&self) -> Cx<H> { Cx { who: C::KEY, log: self.log.clone(), of: PhantomData } }
}
fn wait<T>(f: impl Future<Output = T>) -> T {
    let mut f = std::pin::pin!(f);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    loop { if let std::task::Poll::Ready(t) = f.as_mut().poll(&mut cx) { return t } }
}
impl<C: Step> Role<C> for role::Step { const NAME: &'static str = "step"; fn drive(f: C, e: &Engine) -> Result<Ended> { wait(f.clone().run(e.cx::<C, _>()))?.finish(f, e) } }
impl<C: Choice> Role<C> for role::Choice { const NAME: &'static str = "choice"; fn drive(f: C, e: &Engine) -> Result<Ended> { Ok(match wait(f.choose(e.cx::<C, _>()))? { Chosen::Go(x) => Ended::Exit(x.name()), Chosen::Stop(why) => Ended::Stopped(why) }) } }
impl<C: Poll> Role<C> for role::Poll { const NAME: &'static str = "poll"; fn drive(f: C, e: &Engine) -> Result<Ended> {
    let polled = wait(f.poll(None, e.cx::<C, _>()))?; *e.cursor.lock().unwrap() = Some(format!("{:?}", polled.cursor)); Ok(Ended::Starts(polled.events.iter().map(|x| format!("{x:?}")).collect())) } }
impl<C: Webhook> Role<C> for role::Webhook { const NAME: &'static str = "webhook"; fn drive(f: C, e: &Engine) -> Result<Ended> {
    let Some((token, body)) = e.letter.clone() else { wait(f.attach(format!("https://nebula.test/{}", C::KEY), e.cx::<C, _>()))?; return Ok(Ended::Opened) };
    if let Proof::Token(t) = C::PROOF && t != token { return Err("a letter without proof".into()) }
    Ok(Ended::Starts(wait(f.accept(Letter { token, body }, e.cx::<C, _>()))?.iter().map(|x| format!("{x:?}")).collect())) } }
impl<C: Connection> Role<C> for role::Connection { const NAME: &'static str = "connection"; fn drive(f: C, e: &Engine) -> Result<Ended> { wait(f.open(e.cx::<C, _>())).map(|_| Ended::Opened) } }

/// One row of the catalog: the common half and the name of the role.
#[derive(Debug, PartialEq)] pub struct Row { pub key: &'static str, pub version: u32, pub role: &'static str }
pub const fn row<C: Component>() -> Row { Row { key: C::KEY, version: C::VERSION, role: <C::Role as Role<C>>::NAME } }
