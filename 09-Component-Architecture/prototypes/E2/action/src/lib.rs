//! Business. One author trait per kind of node and trigger, and the one step protocol all node kinds reduce to.
use component::{BoxFut, Bound, Component, Fault, Form, Json, Kind, Needs, Only, Shape, bad, form, stored::Entry};
use resource::{Callable, Inside, Operation, Resource, Run};
use std::{collections::BTreeMap, future::Future, marker::PhantomData, sync::Arc};

pub mod kind { /** The operation is the node. */ pub struct Operation; pub struct Call; pub struct Paged; pub struct Batch; pub struct Job; pub struct Wait; pub struct Choose; pub struct Agent; pub struct Scope; pub struct Poll; pub struct Hook; pub struct Repeat; pub struct Schedule; pub struct Listen; }
macro_rules! names { ($($t:ident $n:literal),*) => { $(impl Kind for kind::$t { const NAME: &'static str = $n; })* } }
names!(Operation "operation", Call "call", Paged "paged", Batch "batch", Job "job", Wait "wait", Choose "choose", Agent "agent", Scope "scope", Poll "poll", Hook "hook", Repeat "repeat", Schedule "schedule", Listen "listen");

/// What the engine tells a step besides its form and its needs.
#[derive(Default)] pub struct Cx { pub callback_url: String, pub tools: Vec<ToolCard> }
impl Cx { #[doc(hidden)] pub fn new(callback_url: String, tools: Vec<ToolCard>) -> Self { Self { callback_url, tools } } }

// ── author traits: nodes ────────────────────────────────────────────────────
#[diagnostic::on_unimplemented(message = "`{Self}` says `type Kind = kind::Call`, but does not implement `Call`", note = "write `impl Call for {Self}` with `Output` and `run`")]
pub trait Call: Component<Kind = kind::Call> { type Output: Form;
    fn run(form: Self::Config, needs: &Self::Needs, cx: &Cx) -> impl Future<Output = Result<Self::Output, Fault>> + Send; }
pub struct Page<I, C> { pub items: Vec<I>, pub next: Option<C> }
#[diagnostic::on_unimplemented(message = "`{Self}` says `type Kind = kind::Paged`, but does not implement `Paged`")]
pub trait Paged: Component<Kind = kind::Paged> { type Item: Form; type Cursor: Form; /** Then the node ends with what it has and the place to go on from. */ const MAX_PAGES: i64 = 100;
    fn page(form: &Self::Config, needs: &Self::Needs, from: Option<Self::Cursor>, cx: &Cx) -> impl Future<Output = Result<Page<Self::Item, Self::Cursor>, Fault>> + Send; }
/// Any node: an operation, a call, a job, a question, another batch.
#[diagnostic::on_unimplemented(message = "`{Self}` is not a node", note = "a batch runs nodes: something that implements `Component` and the trait of a node kind")]
pub trait AnyNode: Component { #[doc(hidden)] fn node() -> Arc<dyn Node>; }
impl<C: Component<Kind: NodeKind<C>>> AnyNode for C { fn node() -> Arc<dyn Node> { Arc::new(Of::<C>::default()) } }
/// Many of one node. Two kinds meet here and nowhere else: each item is a node of its own, with its own rows, its own wait and its own end.
#[diagnostic::on_unimplemented(message = "`{Self}` says `type Kind = kind::Batch`, but does not implement `Batch`")]
pub trait Batch: Component<Kind = kind::Batch> { type One: AnyNode + Component<Needs = Self::Needs>;
    /// Pure. Each item under a name; two of one name are refused before anything is sent.
    fn items(form: &Self::Config) -> Vec<(String, <Self::One as Component>::Config)>;
    /// How many are open at a time, the sleeping ones included.
    fn at_once(form: &Self::Config) -> usize { let _ = form; 10 } }
pub enum Progress<T, O> { Running { again_in: u64 }, /** It got further: the new ticket is stored before the next look. */ Moved(T), Done(O), Failed(String) }
#[diagnostic::on_unimplemented(message = "`{Self}` says `type Kind = kind::Job`, but does not implement `Job`")]
pub trait Job: Component<Kind = kind::Job> { type Ticket: Form; type Output: Form;
    fn submit(form: Self::Config, needs: &Self::Needs, cx: &Cx) -> impl Future<Output = Result<Self::Ticket, Fault>> + Send;
    fn poll(ticket: &Self::Ticket, needs: &Self::Needs, cx: &Cx) -> impl Future<Output = Result<Progress<Self::Ticket, Self::Output>, Fault>> + Send;
    /// Called when a person cancels and when `poll` fails for good. `Progress::Failed` and `Done` ended by themselves.
    fn cancel(ticket: &Self::Ticket, needs: &Self::Needs) -> impl Future<Output = Result<(), Fault>> + Send; }
#[derive(Clone, Debug, PartialEq)] pub enum Until { /** Seconds from now. */ In(u64), /** A person fills in `Event`. */ Answer { who: String, title: String }, /** A POST to `cx.callback_url` with an `Event`. */ Post, /** The end of a child run; `Event` is its result. */ Child { workflow: String, input: Json } }
pub enum Woken<E> { Event(E), TimedOut }
/// A call that sometimes must wait is a `Wait` that sometimes does not.
pub enum Asked<O> { Done(O), Wait(Until) }
#[diagnostic::on_unimplemented(message = "`{Self}` says `type Kind = kind::Wait`, but does not implement `Wait`")]
pub trait Wait: Component<Kind = kind::Wait> { type Event: Form; type Output: Form;
    fn ask(form: &Self::Config, needs: &Self::Needs, cx: &Cx) -> impl Future<Output = Result<Asked<Self::Output>, Fault>> + Send;
    fn woke(form: Self::Config, needs: &Self::Needs, how: Woken<Self::Event>, cx: &Cx) -> impl Future<Output = Result<Self::Output, Fault>> + Send; }
pub trait Ports: Sized { const ALL: &'static [&'static str]; fn name(&self) -> &'static str; }
#[macro_export] macro_rules! ports { ($v:vis enum $n:ident { $($c:ident = $k:literal),* $(,)? }) => { $v enum $n { $($c),* } impl $crate::Ports for $n { const ALL: &'static [&'static str] = &[$($k),*]; fn name(&self) -> &'static str { match self { $(Self::$c => $k),* } } } } }
#[diagnostic::on_unimplemented(message = "`{Self}` says `type Kind = kind::Choose`, but does not implement `Choose`")]
pub trait Choose: Component<Kind = kind::Choose, Needs = ()> { type Port: Ports; fn choose(form: Self::Config) -> Result<Vec<(Self::Port, Json)>, Fault>; }
// How one member ended. `Unknown` is not a failure: a workflow that tries the failed ones again must not try this one.
form! { pub enum Fate { Done = "done" { out: Json }, Failed = "failed" { why: String, did: Vec<String> }, Unknown = "unknown" { key: String }, Cancelled = "cancelled" { why: String } } }
pub enum Round<S, O> { /** Run the body once per item, `at_once` of them open, then call again. */ Body { state: S, items: Vec<Json>, at_once: usize }, End(O) }
#[diagnostic::on_unimplemented(message = "`{Self}` says `type Kind = kind::Repeat`, but does not implement `Repeat`")]
pub trait Repeat: Component<Kind = kind::Repeat, Needs = ()> { type State: Form; type Output: Form; fn round(form: Self::Config, state: Option<Self::State>, last: Vec<Fate>) -> Result<Round<Self::State, Self::Output>, Fault>; }
form! { pub struct ToolCall { tool: String, args: Json } }
form! { pub struct ToolResult { tool: String, ok: Option<Json>, error: Option<String> } }
#[derive(Clone, Debug, PartialEq)] pub struct ToolCard { pub name: String, pub about: String, /** Places the model may fill, and nothing else about the node. */ pub fills: Vec<(String, String)> }
pub enum Thought<O> { Answer(O), Use(Vec<ToolCall>) }
#[diagnostic::on_unimplemented(message = "`{Self}` says `type Kind = kind::Agent`, but does not implement `Agent`")]
pub trait Agent: Component<Kind = kind::Agent> { type Turn: Form; type Output: Form; const MAX_TURNS: i64 = 16;
    fn begin(form: &Self::Config) -> Self::Turn;
    /// One question to the model. Tools are asked for, not called: the engine stores the wish, then runs it.
    fn think(form: &Self::Config, needs: &Self::Needs, turn: &mut Self::Turn, cx: &Cx) -> impl Future<Output = Result<Thought<Self::Output>, Fault>> + Send;
    fn learn(turn: &mut Self::Turn, results: Vec<ToolResult>); }
pub enum End { Commit, Undo }
#[diagnostic::on_unimplemented(message = "`{Self}` says `type Kind = kind::Scope`, but does not implement `Scope`")]
pub trait Scope: Component<Kind = kind::Scope> { type Held: Send + Sync + 'static; /** Members bind a slot of this resource to the scope node. */ type Lends: Resource;
    fn enter(form: &Self::Config, needs: &Self::Needs) -> impl Future<Output = Result<Self::Held, Fault>> + Send;
    fn lend(held: &Self::Held) -> Arc<<Self::Lends as Resource>::Live>;
    fn leave(held: &Self::Held, end: End) -> impl Future<Output = Result<(), Fault>> + Send; }

// ── author traits: triggers ─────────────────────────────────────────────────
pub struct Found<E, C> { pub events: Vec<E>, pub next: C }
#[diagnostic::on_unimplemented(message = "`{Self}` says `type Kind = kind::Poll`, but does not implement `Poll`")]
pub trait Poll: Component<Kind = kind::Poll> { type Event: Form; type Cursor: Form; const EVERY: u64 = 60;
    fn id(event: &Self::Event) -> String;
    fn poll(form: &Self::Config, needs: &Self::Needs, after: Option<Self::Cursor>) -> impl Future<Output = Result<Found<Self::Event, Self::Cursor>, Fault>> + Send; }
#[diagnostic::on_unimplemented(message = "`{Self}` says `type Kind = kind::Schedule`, but does not implement `Schedule`")]
pub trait Schedule: Component<Kind = kind::Schedule, Needs = ()> { /** The next moment after `after`, in seconds. */ fn next(form: &Self::Config, after: u64) -> Option<u64>; }
#[diagnostic::on_unimplemented(message = "`{Self}` says `type Kind = kind::Listen`, but does not implement `Listen`")]
pub trait Listen: Component<Kind = kind::Listen> { type Event: Form; type Conn: Send; type Mark: Send;
    fn id(event: &Self::Event) -> String;
    fn open(form: &Self::Config, needs: &Self::Needs, cx: &Inside) -> impl Future<Output = Result<Self::Conn, Fault>> + Send;
    fn next(conn: &mut Self::Conn) -> impl Future<Output = Result<Option<(Self::Event, Self::Mark)>, Fault>> + Send;
    /// Called after the run is stored, never before.
    fn ack(conn: &mut Self::Conn, mark: Self::Mark) -> impl Future<Output = Result<(), Fault>> + Send; }
pub struct Request { pub head: Vec<(String, String)>, pub body: String }
pub struct Hooked { pub url: String, pub secret: String }
/// Proof that somebody looked at the signature. There is no other way to make one.
pub struct Verified(());
impl Verified {
    /// (The digest is a stand-in; the real one is HMAC-SHA256 in constant time.)
    pub fn signature(r: &Request, header: &str, at: &Hooked) -> Result<Self, Fault> { let want = format!("{}:{}", at.secret, r.body.len()); if r.head.iter().any(|(k, v)| k == header && *v == want) { Ok(Self(())) } else { bad("bad signature") } }
    pub fn unsigned(_why: &'static str) -> Self { Self(()) }
}
pub enum Received<E> { Events(Vec<E>), Reply(String) }
#[diagnostic::on_unimplemented(message = "`{Self}` says `type Kind = kind::Hook`, but does not implement `Hook`")]
pub trait Hook: Component<Kind = kind::Hook> { type Event: Form; type Registration: Form;
    fn register(form: &Self::Config, needs: &Self::Needs, at: &Hooked) -> impl Future<Output = Result<Self::Registration, Fault>> + Send;
    fn verify(request: &Request, at: &Hooked) -> Result<Verified, Fault>;
    fn receive(form: &Self::Config, request: &Request) -> Result<Received<Self::Event>, Fault>;
    fn unregister(registration: &Self::Registration, needs: &Self::Needs) -> impl Future<Output = Result<(), Fault>> + Send; }

// ── the one protocol of the engine ──────────────────────────────────────────
#[derive(Clone, Debug, PartialEq)] pub enum Who { /** The type named in the batch. */ One, /** The member called `body`. */ Body, Tool(String) }
#[derive(Clone, Debug, PartialEq)] pub struct Ask { pub name: String, pub who: Who, pub args: Json }
#[derive(Clone, Debug, PartialEq)] pub struct Ended { pub name: String, pub who: Who, pub fate: Fate }
/// What a step of any node ends in. `state` is stored before anything else happens.
#[derive(Clone, Debug, PartialEq)] pub enum Step { Done(Json), /** It ended by itself, badly. */ Failed(String), Ports(Vec<(&'static str, Json)>), Again(Json), Sleep { state: Json, until: Until },
    /** Run nodes. `unknown`: may an unknown end be handed to this node as data? A batch reports it; a model must never see it. */ Members { state: Json, asks: Vec<Ask>, at_once: usize, unknown: bool } }
#[derive(Clone, Debug, PartialEq, Default)] pub enum Wake { #[default] First, Again, Time, Event(Json), Members(Vec<Ended>) }
/// Reduces one kind to the protocol. A new kind is a marker, an author trait and this impl; nothing in the engine changes.
/// Not re-exported by the sdk: plugins use kinds, they do not make them.
#[diagnostic::on_unimplemented(message = "`{Self}` is not a kind of node")]
pub trait NodeKind<C: Component>: Kind {
    /// Has something on the other side that must be ended.
    const ENDS: bool = false;
    fn output() -> Shape;
    fn event() -> Shape { Shape::Nothing }
    fn ports() -> &'static [&'static str] { &["out"] }
    fn one() -> Option<Arc<dyn Node>> { None }
    /// Can this build read what an older one stored? Asked before traffic.
    fn reads(state: &Json) -> Result<(), Fault> { let _ = state; Ok(()) }
    fn step<'a>(form: C::Config, bound: &'a Bound, state: Json, wake: Wake, cx: &'a Cx) -> BoxFut<'a, Result<Step, Fault>>;
    fn cancel<'a>(bound: &'a Bound, state: Json) -> BoxFut<'a, Result<(), Fault>> { let _ = (bound, state); Box::pin(async { Ok(()) }) }
}
fn needs<C: Component>(b: &Bound) -> Result<C::Needs, Fault> { C::Needs::take(b) }
impl<C: Call> NodeKind<C> for kind::Call {
    fn output() -> Shape { C::Output::shape() }
    fn step<'a>(form: C::Config, b: &'a Bound, _: Json, _: Wake, cx: &'a Cx) -> BoxFut<'a, Result<Step, Fault>> { Box::pin(async move { Ok(Step::Done(C::run(form, &needs::<C>(b)?, cx).await?.write())) }) }
}
/// One connection, one request, one answer: the request type is the form and the component.
impl<C, T> NodeKind<C> for kind::Operation where T: ?Sized + Callable, C: Component<Kind = kind::Operation, Config = C, Needs = Only<T>> + Operation<T> {
    fn output() -> Shape { <C as Operation<T>>::Output::shape() }
    fn step<'a>(form: C, b: &'a Bound, _: Json, _: Wake, _: &'a Cx) -> BoxFut<'a, Result<Step, Fault>> { Box::pin(async move { Ok(Step::Done(needs::<C>(b)?.on.run(form).await?.write())) }) }
}
form! { struct PagedState { items: Vec<Json>, next: Option<Json>, pages: i64 } }
impl<C: Paged> NodeKind<C> for kind::Paged {
    fn output() -> Shape { Shape::Record(vec![("items", Vec::<C::Item>::shape()), ("next", Option::<C::Cursor>::shape())]) }
    fn reads(s: &Json) -> Result<(), Fault> { PagedState::read(s)?.next.map_or(Ok(()), |c| C::Cursor::read(&c).map(drop)) }
    fn step<'a>(form: C::Config, b: &'a Bound, state: Json, wake: Wake, cx: &'a Cx) -> BoxFut<'a, Result<Step, Fault>> { Box::pin(async move {
        let mut s = if wake == Wake::First { PagedState { items: vec![], next: None, pages: 0 } } else { PagedState::read(&state)? };
        let from = s.next.as_ref().map(C::Cursor::read).transpose()?;
        let page = C::page(&form, &needs::<C>(b)?, from, cx).await?;
        s.items.extend(page.items.iter().map(Form::write)); s.pages += 1; s.next = page.next.map(|c| c.write());
        let go_on = s.next.is_some() && s.pages < C::MAX_PAGES;
        Ok(if go_on { Step::Again(s.write()) } else { Step::Done(Json::Map([("items".to_string(), Json::List(s.items)), ("next".to_string(), s.next.unwrap_or_default())].into())) })
    }) }
}
form! { pub struct Report { done: BTreeMap<String, Json>, failed: BTreeMap<String, String>, unknown: BTreeMap<String, String> } }
impl<C: Batch> NodeKind<C> for kind::Batch {
    fn output() -> Shape { Report::shape() }
    fn one() -> Option<Arc<dyn Node>> { Some(C::One::node()) }
    fn step<'a>(form: C::Config, _: &'a Bound, _: Json, wake: Wake, _: &'a Cx) -> BoxFut<'a, Result<Step, Fault>> { Box::pin(async move {
        let Wake::Members(ends) = wake else { return Ok(Step::Members { state: Json::Null, asks: C::items(&form).into_iter().map(|(name, f)| Ask { name, who: Who::One, args: f.write() }).collect(), at_once: C::at_once(&form), unknown: true }) };
        let mut r = Report { done: BTreeMap::new(), failed: BTreeMap::new(), unknown: BTreeMap::new() };
        for e in ends { match e.fate { Fate::Done { out } => { r.done.insert(e.name, out); } Fate::Failed { why, .. } | Fate::Cancelled { why } => { r.failed.insert(e.name, why); } Fate::Unknown { key } => { r.unknown.insert(e.name, key); } } }
        Ok(Step::Done(r.write()))
    }) }
}
impl<C: Job> NodeKind<C> for kind::Job {
    const ENDS: bool = true;
    fn reads(s: &Json) -> Result<(), Fault> { C::Ticket::read(s).map(drop) }
    fn output() -> Shape { C::Output::shape() }
    fn step<'a>(form: C::Config, b: &'a Bound, state: Json, wake: Wake, cx: &'a Cx) -> BoxFut<'a, Result<Step, Fault>> { Box::pin(async move {
        let n = needs::<C>(b)?;
        if wake == Wake::First { return Ok(Step::Sleep { state: C::submit(form, &n, cx).await?.write(), until: Until::In(1) }) }
        match C::poll(&C::Ticket::read(&state)?, &n, cx).await? { Progress::Running { again_in } => Ok(Step::Sleep { state, until: Until::In(again_in) }), Progress::Moved(t) => Ok(Step::Again(t.write())), Progress::Done(o) => Ok(Step::Done(o.write())), Progress::Failed(m) => Ok(Step::Failed(m)) }
    }) }
    fn cancel<'a>(b: &'a Bound, state: Json) -> BoxFut<'a, Result<(), Fault>> { Box::pin(async move { C::cancel(&C::Ticket::read(&state)?, &needs::<C>(b)?).await }) }
}
impl<C: Wait> NodeKind<C> for kind::Wait {
    fn output() -> Shape { C::Output::shape() }
    fn event() -> Shape { C::Event::shape() }
    fn step<'a>(form: C::Config, b: &'a Bound, _: Json, wake: Wake, cx: &'a Cx) -> BoxFut<'a, Result<Step, Fault>> { Box::pin(async move {
        let n = needs::<C>(b)?;
        let how = match wake { Wake::First => return Ok(match C::ask(&form, &n, cx).await? { Asked::Done(o) => Step::Done(o.write()), Asked::Wait(until) => Step::Sleep { state: Json::Null, until } }), Wake::Event(j) => Woken::Event(C::Event::read(&j)?), _ => Woken::TimedOut };
        Ok(Step::Done(C::woke(form, &n, how, cx).await?.write()))
    }) }
}
impl<C: Choose> NodeKind<C> for kind::Choose {
    fn output() -> Shape { Shape::Any }
    fn ports() -> &'static [&'static str] { C::Port::ALL }
    fn step<'a>(form: C::Config, _: &'a Bound, _: Json, _: Wake, _: &'a Cx) -> BoxFut<'a, Result<Step, Fault>> { Box::pin(async move { Ok(Step::Ports(C::choose(form)?.into_iter().map(|(p, j)| (p.name(), j)).collect())) }) }
}
impl<C: Repeat> NodeKind<C> for kind::Repeat {
    fn output() -> Shape { C::Output::shape() }
    fn reads(s: &Json) -> Result<(), Fault> { C::State::read(s).map(drop) }
    fn step<'a>(form: C::Config, _: &'a Bound, state: Json, wake: Wake, _: &'a Cx) -> BoxFut<'a, Result<Step, Fault>> { Box::pin(async move {
        let (old, last) = match wake { Wake::Members(r) => (Some(C::State::read(&state)?), r.into_iter().map(|e| e.fate).collect()), _ => (None, vec![]) };
        Ok(match C::round(form, old, last)? { Round::End(o) => Step::Done(o.write()), Round::Body { state, items, at_once } => Step::Members { state: state.write(), asks: items.into_iter().enumerate().map(|(i, args)| Ask { name: i.to_string(), who: Who::Body, args }).collect(), at_once, unknown: true } })
    }) }
}
form! { struct AgentState { turn: Json, turns: i64 } }
impl<C: Agent> NodeKind<C> for kind::Agent {
    fn output() -> Shape { C::Output::shape() }
    fn reads(s: &Json) -> Result<(), Fault> { C::Turn::read(&AgentState::read(s)?.turn).map(drop) }
    fn step<'a>(form: C::Config, b: &'a Bound, state: Json, wake: Wake, cx: &'a Cx) -> BoxFut<'a, Result<Step, Fault>> { Box::pin(async move {
        let (mut turn, turns) = match wake { Wake::First => (C::begin(&form), 0), _ => { let s = AgentState::read(&state)?; (C::Turn::read(&s.turn)?, s.turns) } };
        if let Wake::Members(r) = wake { C::learn(&mut turn, r.into_iter().map(|e| { let tool = if let Who::Tool(t) = e.who { t } else { e.name };
            match e.fate { Fate::Done { out } => ToolResult { tool, ok: Some(out), error: None }, Fate::Failed { why, did } if did.is_empty() => ToolResult { tool, ok: None, error: Some(why) }, Fate::Failed { why, did } => ToolResult { tool, ok: None, error: Some(format!("{why} (already done: {})", did.join(", "))) }, _ => ToolResult { tool, ok: None, error: Some("cancelled".into()) } } }).collect()) }
        if turns >= C::MAX_TURNS { return bad(format!("no answer after {} turns", C::MAX_TURNS)) }
        Ok(match C::think(&form, &needs::<C>(b)?, &mut turn, cx).await? { Thought::Answer(o) => Step::Done(o.write()), Thought::Use(calls) => Step::Members { state: AgentState { turn: turn.write(), turns: turns + 1 }.write(), asks: calls.into_iter().enumerate().map(|(i, c)| Ask { name: format!("{i}.{}", c.tool), who: Who::Tool(c.tool), args: c.args }).collect(), at_once: 8, unknown: false } })
    }) }
}

// ── erased drivers; the kind picks the driver, nobody names a factory ───────
pub trait Node: Send + Sync {
    fn entry(&self) -> Entry; fn output(&self) -> Shape; fn event(&self) -> Shape; fn ports(&self) -> &'static [&'static str];
    fn step<'a>(&'a self, data: &'a Json, bound: &'a Bound, state: Json, wake: Wake, cx: &'a Cx) -> BoxFut<'a, Result<Step, Fault>>;
    fn cancel<'a>(&'a self, bound: &'a Bound, state: Json) -> BoxFut<'a, Result<(), Fault>>;
    fn ends(&self) -> bool; fn one(&self) -> Option<Arc<dyn Node>>; fn reads(&self, data: &Json, state: Option<&Json>) -> Result<(), Fault>;
}
pub struct Of<C>(PhantomData<fn() -> C>);
impl<C> Default for Of<C> { fn default() -> Self { Self(PhantomData) } }
fn entry<C: Component>() -> Entry { component::stored::admit::<C>().unwrap_or_else(|e| unreachable!("admitted at registration: {e:?}")) }
impl<C: Component<Kind: NodeKind<C>>> Node for Of<C> {
    fn entry(&self) -> Entry { entry::<C>() } fn output(&self) -> Shape { C::Kind::output() } fn event(&self) -> Shape { C::Kind::event() } fn ports(&self) -> &'static [&'static str] { C::Kind::ports() }
    fn step<'a>(&'a self, data: &'a Json, bound: &'a Bound, state: Json, wake: Wake, cx: &'a Cx) -> BoxFut<'a, Result<Step, Fault>> { match C::Config::read(data) { Ok(f) => C::Kind::step(f, bound, state, wake, cx), Err(e) => Box::pin(async { Err(e) }) } }
    fn cancel<'a>(&'a self, bound: &'a Bound, state: Json) -> BoxFut<'a, Result<(), Fault>> { C::Kind::cancel(bound, state) }
    fn ends(&self) -> bool { C::Kind::ENDS } fn one(&self) -> Option<Arc<dyn Node>> { C::Kind::one() }
    fn reads(&self, data: &Json, state: Option<&Json>) -> Result<(), Fault> { C::Config::read(data)?; state.map_or(Ok(()), C::Kind::reads) }
}
/// A scope holds something that cannot be stored, so it is the one node outside the step protocol.
pub trait Holder: Send + Sync { fn entry(&self) -> Entry; fn lends(&self) -> &'static str;
    fn enter<'a>(&'a self, data: &'a Json, bound: &'a Bound) -> BoxFut<'a, Result<(HeldAny, HeldAny), Fault>>;
    fn leave<'a>(&'a self, held: HeldAny, end: End) -> BoxFut<'a, Result<(), Fault>>; }
type HeldAny = Arc<dyn std::any::Any + Send + Sync>;
impl<C: Scope> Holder for Of<C> {
    fn entry(&self) -> Entry { entry::<C>() } fn lends(&self) -> &'static str { <C::Lends as Component>::KEY }
    fn enter<'a>(&'a self, data: &'a Json, b: &'a Bound) -> BoxFut<'a, Result<(HeldAny, HeldAny), Fault>> { Box::pin(async move { let h = C::enter(&C::Config::read(data)?, &needs::<C>(b)?).await?; let lent = C::lend(&h); Ok((Arc::new(h) as HeldAny, Arc::new(lent) as HeldAny)) }) }
    fn leave<'a>(&'a self, held: HeldAny, end: End) -> BoxFut<'a, Result<(), Fault>> { Box::pin(async move { match held.downcast_ref::<C::Held>() { Some(h) => C::leave(h, end).await, None => bad("engine error: another scope") } }) }
}
pub trait Poller: Send + Sync { fn entry(&self) -> Entry; #[allow(clippy::type_complexity)] fn poll<'a>(&'a self, data: &'a Json, bound: &'a Bound, after: Option<Json>) -> BoxFut<'a, Result<(Vec<(String, Json)>, Json), Fault>>; }
impl<C: Poll> Poller for Of<C> { fn entry(&self) -> Entry { entry::<C>() }
    fn poll<'a>(&'a self, data: &'a Json, b: &'a Bound, after: Option<Json>) -> BoxFut<'a, Result<(Vec<(String, Json)>, Json), Fault>> { Box::pin(async move {
        let f = C::poll(&C::Config::read(data)?, &needs::<C>(b)?, after.as_ref().map(C::Cursor::read).transpose()?).await?;
        Ok((f.events.iter().map(|e| (C::id(e), e.write())).collect(), f.next.write())) }) } }
pub trait Listener: Send + Sync { fn entry(&self) -> Entry;
    /// One event: read, `store` (the run is durable when it returns), then ack.
    fn one<'a>(&'a self, data: &'a Json, bound: &'a Bound, store: &'a (dyn Fn(String, Json) -> Result<(), Fault> + Send + Sync)) -> BoxFut<'a, Result<bool, Fault>>; }
impl<C: Listen> Listener for Of<C> { fn entry(&self) -> Entry { entry::<C>() }
    fn one<'a>(&'a self, data: &'a Json, b: &'a Bound, store: &'a (dyn Fn(String, Json) -> Result<(), Fault> + Send + Sync)) -> BoxFut<'a, Result<bool, Fault>> { Box::pin(async move {
        let mut conn = C::open(&C::Config::read(data)?, &needs::<C>(b)?, &Inside::engine_only(&component::Grip::engine_crates_only())).await?;
        let Some((e, mark)) = C::next(&mut conn).await? else { return Ok(false) };
        store(C::id(&e), e.write())?; C::ack(&mut conn, mark).await?; Ok(true) }) } }
pub trait Hooker: Send + Sync { fn entry(&self) -> Entry;
    fn register<'a>(&'a self, data: &'a Json, bound: &'a Bound, at: &'a Hooked) -> BoxFut<'a, Result<Json, Fault>>;
    /// Looks at the signature first; the author's `receive` never sees an unchecked request.
    fn receive(&self, data: &Json, r: &Request, at: &Hooked) -> Result<Received<Json>, Fault>;
    fn unregister<'a>(&'a self, registration: &'a Json, bound: &'a Bound) -> BoxFut<'a, Result<(), Fault>>; fn reads(&self, registration: &Json) -> Result<(), Fault>; }
impl<C: Hook> Hooker for Of<C> { fn entry(&self) -> Entry { entry::<C>() } fn reads(&self, r: &Json) -> Result<(), Fault> { C::Registration::read(r).map(drop) }
    fn register<'a>(&'a self, data: &'a Json, b: &'a Bound, at: &'a Hooked) -> BoxFut<'a, Result<Json, Fault>> { Box::pin(async move { Ok(C::register(&C::Config::read(data)?, &needs::<C>(b)?, at).await?.write()) }) }
    fn receive(&self, data: &Json, r: &Request, at: &Hooked) -> Result<Received<Json>, Fault> { C::verify(r, at)?; Ok(match C::receive(&C::Config::read(data)?, r)? { Received::Events(e) => Received::Events(e.iter().map(Form::write).collect()), Received::Reply(s) => Received::Reply(s) }) }
    fn unregister<'a>(&'a self, reg: &'a Json, b: &'a Bound) -> BoxFut<'a, Result<(), Fault>> { Box::pin(async move { C::unregister(&C::Registration::read(reg)?, &needs::<C>(b)?).await }) } }
