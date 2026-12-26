//! The contract. `Operation` lives in nebula-resource (it is there today), the rest of the node side in nebula-action,
//! `Component` in nebula-component, `Signs` in nebula-credential; authors see all of it through nebula-sdk.
pub use crate::data::{Data, Fault, Form, Named, Shape, What};
use crate::data::{field, wrong};
pub use crate::json::{Json, Link};
use std::{collections::BTreeMap, fmt, future::Future, marker::PhantomData};

pub struct Metadata(pub &'static str, pub &'static str);
impl Metadata { pub fn new(name: &'static str, about: &'static str) -> Self { Self(name, about) } }
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Effect { Read, Keyed, Write }
/// The key of one request. The engine makes it from (run, node, move, item); it is the same after a crash.
#[derive(Clone, Debug)]
pub struct Once(pub String);
impl Once { pub fn item(&self, i: usize) -> Once { Once(format!("{}#{i}", self.0)) } pub fn key(&self) -> &str { &self.0 } }

// ───────── connections: resource, credential, wire ─────────
/// One wire language: http, sql, smtp, chat .. Its owner writes the only `async` code there is.
pub trait Wire: Send + Sync + Sized + 'static {
    const KEY: &'static str;
    type Request: Data + Send;                                    // stored, shown and sent as it is; holds no secret
    type Reply: Data + Send;
    type Opening: Send;                                           // the part only a credential writes
    type Live: Send + Sync;
    /// How this wire usually reads a reply: HTTP refuses a status of 300 and more and reads the body as JSON.
    fn decode<T: Data>(got: Self::Reply) -> Result<T, Fault>;
    fn send(live: &Self::Live, sign: &(dyn Fn(&mut Self::Opening) -> Result<(), Fault> + Send + Sync), request: Self::Request, once: &Once)
        -> impl Future<Output = Result<Self::Reply, Fault>> + Send;
}
pub enum IsResource {}
pub enum IsCredential {}
pub trait Component: Form { type Kind; const KEY: &'static str; fn metadata() -> Metadata; }      // as today
pub trait Resource: Component<Kind = IsResource> { type Wire: Wire; fn address(&self) -> Address<Self::Wire>; }
pub trait Credential: Component<Kind = IsCredential> { type Secret: Send + Sync; }
/// A credential that can open a wire. `HOSTS`: where its secret may go (from Solved Warrants); empty = the user confirms the host.
pub trait Signs<W: Wire>: Credential { const HOSTS: &'static [&'static str] = &[]; fn sign(secret: &Self::Secret, opening: &mut W::Opening) -> Result<(), Fault>; }

pub struct Any<W>(PhantomData<fn() -> W>);                        // any connection that speaks W
pub struct Signer<W>(PhantomData<fn() -> W>);                     // any credential that signs W
#[diagnostic::on_unimplemented(message = "`{Self}` is not something a node can need", note = "a need is a resource, a credential, `Any<Wire>` or `Signer<Wire>`")]
pub trait Needed: 'static { const WHAT: What; }
impl<C: Component> Needed for C { const WHAT: What = What::Component(C::KEY); }
impl<W: Wire> Needed for Any<W> { const WHAT: What = What::Speaks(W::KEY); }
impl<W: Wire> Needed for Signer<W> { const WHAT: What = What::Signs(W::KEY); }
/// A need that can be called.
pub trait Target: Needed { type Wire: Wire; }
impl<R: Resource> Target for R { type Wire = R::Wire; }
impl<W: Wire> Target for Any<W> { type Wire = W; }

/// A need: an ordinary field, at any depth of a form. It has no way out of plain text.
pub struct Use<T> { link: Link, _t: PhantomData<fn() -> T> }
impl<T> Clone for Use<T> { fn clone(&self) -> Self { Self { link: self.link.clone(), _t: PhantomData } } }
impl<T> fmt::Debug for Use<T> { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self.link.id()) } }
impl<T> PartialEq for Use<T> { fn eq(&self, o: &Self) -> bool { self.link == o.link } }
impl<T: Needed> Form for Use<T> {
    fn shape() -> Shape { Shape::Need(T::WHAT) }
    fn to_json(&self) -> Json { Json::Link(self.link.clone()) }
    fn from_json(j: &Json) -> Result<Self, Fault> { if let Json::Link(l) = j { Ok(Self { link: l.clone(), _t: PhantomData }) } else { wrong("a chosen connection", j) } }
}
impl<T: Target> Use<T> { pub fn call<O: Operation<On = T>>(&self, op: O) -> Call<O> { Call { on: self.link.clone(), op, after: 0 } } }

/// Where a connection leads and who signs. Pure, so it can be shown before the run.
pub struct Address<W> { pub to: String, pub signer: Option<(String, Option<String>)>, pub through: Option<String>, _w: PhantomData<W> }
impl<W: Wire> Address<W> {
    pub fn to(to: impl Into<String>) -> Self { Self { to: to.into(), signer: None, through: None, _w: PhantomData } }
    pub fn signed<C: CanSign<W>>(mut self, by: &Use<C>) -> Self { self.signer = Some((by.link.id().into(), None)); self }
    pub fn signed_in<C: CanSign<W>>(mut self, place: &str, by: &Use<C>) -> Self { self.signer = Some((by.link.id().into(), Some(place.into()))); self }
    pub fn through<T: Target>(mut self, by: Option<&Use<T>>) -> Self { self.through = by.map(|u| u.link.id().into()); self }
}
pub trait CanSign<W: Wire>: Needed {}
impl<W: Wire, C: Credential + Signs<W>> CanSign<W> for C {}
impl<W: Wire> CanSign<W> for Signer<W> {}

/// C2: a credential made by a call on a connection that another credential signs. The answer goes to the vault, never to the ledger.
pub trait Minted: Credential { type By: Operation; fn mint(&self) -> Call<Self::By>; fn secret(got: <Self::By as Operation>::Output) -> (Self::Secret, u64); }
/// S6: an option list is an operation on the connection chosen in the same form. `None`: something above is not filled in yet.
pub trait Choices: Operation<Output = Vec<Choice>> { fn ask(form: &Partial) -> Option<Self>; }
data! { pub struct Choice { value: String, label: String } }
pub struct Partial(pub Json);
impl Partial { pub fn text(&self, at: &str) -> Option<String> { self.0.at(at).map(|j| j.str().to_owned()).filter(|s| !s.is_empty()) } }

// ───────── rung 1: one request ─────────
/// Two pure functions. Registered with `Plugin::operation` this *is* a node and an agent tool; it can also be awaited by a longer node.
pub trait Operation: Data {
    const KEY: &'static str;
    const VERSION: u32 = 1;                                       // of the reply; `request` may change freely
    const EFFECT: Effect;
    type On: Target;
    type Output: Data;
    fn metadata() -> Metadata;
    fn request(&self, once: &Once) -> Result<<<Self::On as Target>::Wire as Wire>::Request, Fault>;
    fn reply(got: <<Self::On as Target>::Wire as Wire>::Reply) -> Result<Self::Output, Fault> { <Self::On as Target>::Wire::decode(got) }
}
/// A read that has a mark. `Plugin::list` makes the paged node of it, `Plugin::watch` the poll trigger (adjectives: from Rows and Facets).
pub trait Listing: Data {
    const KEY: &'static str;
    type On: Target;
    type Item: Data;
    type Mark: Data;
    type Page: Data;                                              // the reply as the provider writes it
    fn metadata() -> Metadata;
    fn request(&self, since: Option<&Self::Mark>) -> Result<<<Self::On as Target>::Wire as Wire>::Request, Fault>;
    fn found(page: Self::Page) -> Found<Self::Item, Self::Mark>;
}
#[derive(Clone, Debug, PartialEq)]
pub struct Found<T, M> { pub items: Vec<(String, T)>, pub mark: M, pub more: bool }     // (once-key, item)
impl<T, M> Found<T, M> { pub fn by(items: Vec<T>, key: impl Fn(&T) -> String, mark: M) -> Self { Self { items: items.into_iter().map(|i| (key(&i), i)).collect(), mark, more: false } } }
impl<T: Data, M: Data> Form for Found<T, M> {
    fn shape() -> Shape { Shape::Fields(vec![("items", Shape::List(Box::new(T::shape()))), ("mark", M::shape()), ("more", Shape::Bool)]) }
    fn to_json(&self) -> Json { Json::map([("items", Json::List(self.items.iter().map(|(k, t)| Json::map([("key", Json::text(k)), ("item", t.to_json())])).collect())), ("mark", self.mark.to_json()), ("more", Json::Bool(self.more))]) }
    fn from_json(j: &Json) -> Result<Self, Fault> {
        let items = if let Some(Json::List(l)) = j.get("items") { l.iter().map(|i| Ok((i.get("key").map_or("", Json::str).to_owned(), T::from_json(i.get("item").unwrap_or(i))?))).collect::<Result<_, Fault>>()? } else { vec![] };
        Ok(Self { items, mark: field(j, "mark")?, more: field(j, "more")? })
    }
}
impl<T: Data, M: Data> Data for Found<T, M> {}
/// No request at all.
pub trait Transform: Data { const KEY: &'static str; type Output: Data; fn metadata() -> Metadata; fn make(self) -> Result<Self::Output, Fault>; }

// ───────── what a stop can wait for ─────────
/// What is committed before anything is sent.
#[derive(Clone, Debug, PartialEq)]
pub enum Open {
    Call { op: String, version: u32, effect: String, on: String, at: String, request: Json, after: u64 },
    Ask { who: String, hours: u64, deliver: Box<Open> },
    Run { tool: String, component: String, form: Json, approver: Option<String> },
    Listen { event: String, verify: Json },
    Sleep { until: u64 },
    Each { at_most: usize, items: Vec<Open> },
    Known(Json),
}
/// One line of a node's card, known without an instance.
#[derive(Clone)]
pub struct Card { pub stop: String, pub does: String, pub version: u32, pub effect: Option<Effect>, pub on: Option<What>, pub many: bool, pub undo: bool, pub read: Option<fn(&Json) -> Result<Json, Fault>> }
impl Card { pub fn wait(does: &str) -> Self { Self { stop: String::new(), does: does.into(), version: 1, effect: None, on: None, many: false, undo: false, read: None } } }
#[diagnostic::on_unimplemented(message = "a stop cannot wait for `{Self}`", note = "it can wait for Call, Each, Ask, Timer, Tool, Deliveries")]
pub trait Wait: 'static { type Got: Data; fn cards() -> Vec<Card>; fn open(self, once: &Once) -> Result<Open, Fault>; }

pub struct Call<O> { on: Link, op: O, after: u64 }
impl<O> Call<O> { pub fn after(mut self, seconds: u64) -> Self { self.after = seconds; self } }
pub(crate) fn effect_name(e: Effect) -> &'static str { match e { Effect::Read => "read", Effect::Keyed => "keyed", Effect::Write => "write" } }
pub(crate) fn call_open<T: Target>(op: &str, version: u32, effect: Effect, on: &Use<T>, request: Json, after: u64) -> Open {
    Open::Call { op: op.into(), version, effect: effect_name(effect).into(), on: on.link.id().into(), at: on.link.at().into(), request, after }
}
impl<O: Operation> Wait for Call<O> {
    type Got = Result<O::Output, Fault>;
    fn cards() -> Vec<Card> {
        vec![Card { stop: String::new(), does: O::KEY.into(), version: O::VERSION, effect: Some(O::EFFECT), on: Some(<O::On as Needed>::WHAT), many: false, undo: false,
            read: Some(|j| O::reply(Form::from_json(j)?).map(|o| o.to_json())) }]
    }
    fn open(self, once: &Once) -> Result<Open, Fault> {
        call_open::<O::On>(O::KEY, O::VERSION, O::EFFECT, &Use { link: self.on, _t: PhantomData }, self.op.request(once)?.to_json(), self.after).into_ok()
    }
}
impl Open { fn into_ok(self) -> Result<Open, Fault> { Ok(self) } }

/// Many at once: the number and the width are data, every item has its own result.
pub struct Each<W> { items: Vec<W>, at_most: usize }
impl<W: Wait> Each<W> { pub fn of(items: impl IntoIterator<Item = W>) -> Self { Self { items: items.into_iter().collect(), at_most: 1 } } pub fn at_most(mut self, n: usize) -> Self { self.at_most = n.max(1); self } }
impl<W: Wait> Wait for Each<W> {
    type Got = Vec<W::Got>;
    fn cards() -> Vec<Card> { W::cards().into_iter().map(|c| Card { many: true, ..c }).collect() }
    fn open(self, once: &Once) -> Result<Open, Fault> { Ok(Open::Each { at_most: self.at_most, items: self.items.into_iter().enumerate().map(|(i, w)| w.open(&once.item(i))).collect::<Result<_, _>>()? }) }
}
/// A question to a person. `D` is how it is delivered, so that call is on the card too.
pub struct Ask<F, D> { who: String, hours: u64, deliver: D, _f: PhantomData<fn() -> F> }
/// Stands for the secret answer address, which is put in when the request is sent and never stored.
pub const REPLY_HERE: &str = "{reply-address}";
impl<F: Data, D: Wait> Ask<F, D> { pub fn of(who: &str, hours: u64, deliver: impl FnOnce(&'static str) -> D) -> Self { Self { who: who.into(), hours, deliver: deliver(REPLY_HERE), _f: PhantomData } } }
#[derive(Clone, Debug, PartialEq)]
pub enum Answered<F> { Said { by: String, form: F }, Nobody }
impl<F: Data> Form for Answered<F> {
    fn shape() -> Shape { Shape::Cases(vec![("said".into(), Shape::Fields(vec![("by", Shape::Text), ("form", F::shape())])), ("nobody".into(), Shape::Null)]) }
    fn to_json(&self) -> Json { match self { Self::Said { by, form } => Json::map([("said", Json::map([("by", Json::text(by)), ("form", form.to_json())]))]), Self::Nobody => Json::map([("nobody", Json::Null)]) } }
    fn from_json(j: &Json) -> Result<Self, Fault> { match j.get("said") { Some(s) => Ok(Self::Said { by: field(s, "by")?, form: field(s, "form")? }), None => Ok(Self::Nobody) } }
}
impl<F: Data> Data for Answered<F> {}
impl<F: Data, D: Wait> Wait for Ask<F, D> {
    type Got = Answered<F>;
    fn cards() -> Vec<Card> { let mut c = D::cards(); c.push(Card::wait("wait for a person")); c }
    fn open(self, once: &Once) -> Result<Open, Fault> { Ok(Open::Ask { who: self.who, hours: self.hours, deliver: Box::new(self.deliver.open(once)?) }) }
}
/// Posts to an address of ours. The rule how to check the sender is data, the engine applies it.
pub struct Deliveries<E> { verify: Json, _e: PhantomData<fn() -> E> }
impl<E: Data> Deliveries<E> { pub fn signed(header: &str, prefix: &str) -> Self { Self { verify: Json::map([("hmac_sha256", Json::map([("header", Json::text(header)), ("prefix", Json::text(prefix))]))]), _e: PhantomData } } }
impl<E: Data> Wait for Deliveries<E> {
    type Got = Found<E, ()>;
    fn cards() -> Vec<Card> { vec![Card::wait("listen for posts")] }
    fn open(self, _: &Once) -> Result<Open, Fault> { Ok(Open::Listen { event: format!("{:?}", E::shape()), verify: self.verify }) }
}
pub struct Timer(pub u64);
/// The answer is the moment it woke: a clock is an answer, never something a pure function reads.
impl Wait for Timer { type Got = u64; fn cards() -> Vec<Card> { vec![Card::wait("sleep")] } fn open(self, _: &Once) -> Result<Open, Fault> { Ok(Open::Sleep { until: self.0 }) } }

/// A component inside a form (a tool, a body): any node, its own form, the fields left open and who must agree.
#[derive(Clone, Debug, PartialEq)]
pub struct Tool { pub component: String, pub form: Json, pub open: Vec<String>, pub approver: Option<String> }
impl Form for Tool {
    fn shape() -> Shape { Shape::Node }
    fn to_json(&self) -> Json { Json::map([("component", Json::text(&self.component)), ("form", self.form.clone()), ("open", self.open.to_json()), ("approver", self.approver.to_json())]) }
    fn from_json(j: &Json) -> Result<Self, Fault> { Ok(Self { component: field(j, "component")?, form: field(j, "form")?, open: field(j, "open")?, approver: field(j, "approver")? }) }
}
data! { pub struct Wish { name: String, args: Json }
        pub enum ToolGot { Ran { out: Json }, Denied { by: String }, Failed { why: String }, NoSuchTool { name: String } } }
pub struct RunTool(Open);
impl Named<Tool> {
    /// The model fills only what is open. Whatever else it sends is an answer to the model, not a value in the form.
    pub fn run(&self, wish: &Wish) -> RunTool {
        let say = |g: ToolGot| RunTool(Open::Known(g.to_json()));
        let Some(tool) = self.get(&wish.name) else { return say(ToolGot::NoSuchTool { name: wish.name.clone() }) };
        let mut form = tool.form.clone();
        if let Json::Map(args) = &wish.args { for (k, v) in args {
            if !tool.open.contains(&format!("/{k}")) { return say(ToolGot::Failed { why: format!("/{k} is not yours to fill") }) }
            form.put(&format!("/{k}"), v.clone());
        } }
        RunTool(Open::Run { tool: wish.name.clone(), component: tool.component.clone(), form, approver: tool.approver.clone() })
    }
}
impl Wait for RunTool { type Got = ToolGot; fn cards() -> Vec<Card> { vec![Card::wait("run a tool of the form")] } fn open(self, _: &Once) -> Result<Open, Fault> { Ok(self.0) } }

// ───────── rung 3: stops ─────────
/// One named place to rest. `N` is the node it belongs to.
pub trait Stop<N>: Data { type Awaits: Wait; type Undo: Wait; fn name() -> String; }   // Undo: what a cancel here has to send
/// Emitted by `stops!`: the closed set of places. `At` is the same set with the answers in.
pub trait Stops<N>: Data {
    type At;
    const UNDOES: bool = false;
    fn begin() -> Self::At;
    fn answered(self, got: &Json) -> Result<Self::At, Fault>;
    fn cards() -> Vec<Card>;
    fn got(stop: &Json) -> Option<Shape>;
}
/// Pure and synchronous: from a place and an answer to the next place and one request.
pub trait Node: Form {
    const KEY: &'static str;
    type Stops: Stops<Self>;
    type Output: Data;
    fn metadata() -> Metadata;
    fn next(&self, at: <Self::Stops as Stops<Self>>::At) -> Next<Self>;
    fn cancel(&self, _at: Self::Stops) -> Option<Cleanup<Self>> { None }
}
pub type Next<N> = Result<Step<N>, Fault>;
type Later = Box<dyn FnOnce(&Once) -> Result<Open, Fault>>;
pub enum Step<N: Node> { Wait { stop: N::Stops, open: Later, rows: Vec<(String, Json)> }, Done { out: N::Output, rows: Vec<(String, Json)> } }
pub fn wait<N: Node, S: Stop<N>>(on: S::Awaits, stop: S) -> Next<N> where N::Stops: From<S> { Ok(Step::Wait { stop: stop.into(), open: Box::new(|once| on.open(once)), rows: vec![] }) }
pub fn done<N: Node>(out: N::Output) -> Next<N> { Ok(Step::Done { out, rows: vec![] }) }
pub struct Cleanup<N>(pub(crate) Later, PhantomData<N>);
/// Only the call that the stop declares, so the card stays complete.
pub fn undo<N: Node, S: Stop<N>>(_at: &S, call: S::Undo) -> Option<Cleanup<N>> where N::Stops: From<S> { Some(Cleanup(Box::new(|once| call.open(once)), PhantomData)) }
/// Nothing to undo at this stop.
pub enum NoUndo {}
impl Wait for NoUndo { type Got = (); fn cards() -> Vec<Card> { vec![] } fn open(self, _: &Once) -> Result<Open, Fault> { match self {} } }

/// An output that comes in rows, committed together with the step: `Runs` start runs, `Items` go to the output list of the node.
pub trait InRows { type Row: Data; }
#[derive(Clone, Debug, PartialEq)] pub struct Runs<E>(std::convert::Infallible, PhantomData<E>);
#[derive(Clone, Debug, PartialEq)] pub struct Items<E> { pub count: u64, pub(crate) _e: PhantomData<E> }
impl<E: Data> InRows for Runs<E> { type Row = E; }
impl<E: Data> InRows for Items<E> { type Row = E; }
impl<E: Data> Form for Runs<E> { fn shape() -> Shape { E::shape() } fn to_json(&self) -> Json { match self.0 {} } fn from_json(j: &Json) -> Result<Self, Fault> { wrong("nothing: a trigger does not end", j) } }
impl<E: Data> Data for Runs<E> {}
impl<E: Data> Form for Items<E> { fn shape() -> Shape { Shape::List(Box::new(E::shape())) } fn to_json(&self) -> Json { Json::map([("count", self.count.to_json())]) } fn from_json(j: &Json) -> Result<Self, Fault> { Ok(Self { count: field(j, "count")?, _e: PhantomData }) } }
impl<E: Data> Data for Items<E> {}
impl<N: Node> Step<N> where N::Output: InRows {
    pub fn rows(self, new: Vec<(String, <N::Output as InRows>::Row)>) -> Self {
        let new = new.into_iter().map(|(k, e)| (k, e.to_json()));
        match self {
            Self::Wait { stop, open, rows } => Self::Wait { stop, open, rows: rows.into_iter().chain(new).collect() },
            Self::Done { out, rows } => Self::Done { out, rows: rows.into_iter().chain(new).collect() },
        }
    }
}

/// `pub enum RunJobStops / RunJobAt for RunJob { Submitted => Call<Submit>, Watching { run: String } => Call<GetRun> | Call<Kill> }`: waits for | is undone by
#[macro_export]
macro_rules! stops {
    (pub enum $S:ident / $At:ident for $N:ty { $($v:ident $({ $($f:ident : $t:ty),* $(,)? })? => $w:ty $(| $u:ty)?),* $(,)? }) => {
        $($crate::data! { pub struct $v { $($($f: $t),*)? } }
          impl $crate::contract::Stop<$N> for $v { type Awaits = $w; type Undo = $crate::undo_of!($($u)?); fn name() -> String { $crate::data::snake(stringify!($v)) } }
          impl From<$v> for $S { fn from(s: $v) -> Self { Self::$v(s) } })*
        #[derive(Clone, Debug, PartialEq)] pub enum $S { $($v($v)),* }
        pub enum $At { Begin, $($v($v, <$w as $crate::contract::Wait>::Got)),* }
        impl $crate::data::Form for $S {
            fn shape() -> $crate::data::Shape { $crate::data::Shape::Cases(vec![$(($crate::data::snake(stringify!($v)), <$v as $crate::data::Form>::shape())),*]) }
            fn to_json(&self) -> $crate::json::Json { match self { $(Self::$v(s) => $crate::json::Json::Map(vec![($crate::data::snake(stringify!($v)), $crate::data::Form::to_json(s))])),* } }
            fn from_json(j: &$crate::json::Json) -> Result<Self, $crate::data::Fault> {
                $(if let Some(j) = j.get(&$crate::data::snake(stringify!($v))) { return Ok(Self::$v($crate::data::Form::from_json(j)?)) })*
                $crate::data::wrong(concat!("a stop:", $(" ", stringify!($v)),*), j)
            }
        }
        impl $crate::data::Data for $S {}
        impl $crate::contract::Stops<$N> for $S {
            type At = $At;
            const UNDOES: bool = false $($(|| { let _ = stringify!($u); true })?)*;
            fn begin() -> $At { $At::Begin }
            fn answered(self, got: &$crate::json::Json) -> Result<$At, $crate::data::Fault> { Ok(match self { $(Self::$v(s) => $At::$v(s, $crate::data::Form::from_json(got)?)),* }) }
            fn cards() -> Vec<$crate::contract::Card> { let mut all = vec![]; $(
                all.extend(<$w as $crate::contract::Wait>::cards().into_iter().map(|c| $crate::contract::Card { stop: $crate::data::snake(stringify!($v)), ..c }));
                all.extend(<$crate::undo_of!($($u)?) as $crate::contract::Wait>::cards().into_iter().map(|c| $crate::contract::Card { stop: $crate::data::snake(stringify!($v)), undo: true, ..c }));)* all }
            fn got(stop: &$crate::json::Json) -> Option<$crate::data::Shape> { $(if stop.get(&$crate::data::snake(stringify!($v))).is_some() { return Some(<<$w as $crate::contract::Wait>::Got as $crate::data::Form>::shape()) })* None }
        }
    };
}

#[macro_export]
macro_rules! undo_of { () => { $crate::contract::NoUndo }; ($u:ty) => { $u }; }

// ───────── rung 2: several requests in a row ─────────
/// A straight line. The stops are names without state: the engine keeps the answers, so there is nothing for the author to store.
pub trait Steps: Form {
    const KEY: &'static str;
    type Stops: Stops<Self>;
    type Output: Data;
    fn metadata() -> Metadata;
    fn run(&self, past: &mut Past<Self>) -> Result<Self::Output, Halt>;
}
pub(crate) const UNREADABLE: &str = "this build cannot read the stored answer of";
pub(crate) const INSERTED: &str = "this build has a new step";
pub enum Halt { Parked, Failed(Fault) }
impl From<Fault> for Halt { fn from(f: Fault) -> Self { Self::Failed(f) } }
/// The answers so far, by name.
pub struct Past<L> { pub(crate) done: BTreeMap<String, Json>, pub(crate) asked: Vec<String>, pub(crate) parked: Option<(String, Later)>, pub(crate) _l: PhantomData<L> }
impl<L: Steps> Past<L> {
    /// Known: its answer. Not yet: `ask` is committed and sent, and the node rests here.
    pub fn step<S: Stop<L>>(&mut self, ask: impl FnOnce() -> S::Awaits) -> Result<<S::Awaits as Wait>::Got, Halt> where L::Stops: From<S> { self.named::<S>(S::name(), ask) }
    /// The same place for the rows of a short loop: `labelled/3`.
    pub fn step_for<S: Stop<L>>(&mut self, row: impl fmt::Display, ask: impl FnOnce() -> S::Awaits) -> Result<<S::Awaits as Wait>::Got, Halt> where L::Stops: From<S> { self.named::<S>(format!("{}/{row}", S::name()), ask) }
    fn named<S: Stop<L>>(&mut self, name: String, ask: impl FnOnce() -> S::Awaits) -> Result<<S::Awaits as Wait>::Got, Halt> where L::Stops: From<S> {
        if self.asked.contains(&name) { return Err(Fault::new(format!("`{name}` is asked twice: give the second one its own name")).into()) }
        self.asked.push(name.clone());
        if let Some(got) = self.done.get(&name) { return Form::from_json(got).map_err(|f| Fault::new(format!("{UNREADABLE} `{name}`: {}", f.text)).into()) }
        // a pure line reads every answer it has before it asks for something new; otherwise this build put a step into the past
        if let Some(later) = self.done.keys().find(|k| !self.asked.contains(k)) { return Err(Fault::new(format!("{INSERTED} `{name}` before `{later}`, which is already answered")).into()) }
        let on = ask();
        self.parked = Some((name, Box::new(|once| on.open(once))));
        Err(Halt::Parked)
    }
}

// ───────── erased: all the engine knows ─────────
pub enum Moved { Wait { stop: Json, open: Open, rows: Vec<(String, Json)> }, Done { out: Json, rows: Vec<(String, Json)> } }
pub trait AnyNode: Send + Sync {
    fn key(&self) -> &'static str;
    fn shape(&self) -> Shape;
    fn cards(&self) -> Vec<Card>;
    fn got(&self, stop: &Json) -> Option<Shape>;
    fn step(&self, form: &Json, was: Option<(&Json, &Json)>, once: &Once) -> Result<Moved, Fault>;
    fn cancel(&self, form: &Json, stop: &Json, once: &Once) -> Result<Option<Open>, Fault>;
    /// Can this build read the stop of a sleeping run?
    fn reads(&self, form: &Json, stop: &Json) -> Result<(), Fault>;
}
pub(crate) struct Of<N>(pub PhantomData<fn() -> N>);
impl<N: Node> AnyNode for Of<N> {
    fn key(&self) -> &'static str { N::KEY }
    fn shape(&self) -> Shape { N::shape() }
    fn cards(&self) -> Vec<Card> { N::Stops::cards() }
    fn got(&self, stop: &Json) -> Option<Shape> { N::Stops::got(stop) }
    fn step(&self, form: &Json, was: Option<(&Json, &Json)>, once: &Once) -> Result<Moved, Fault> {
        let at = match was { None => N::Stops::begin(), Some((stop, got)) => N::Stops::from_json(stop)?.answered(got)? };
        Ok(match N::from_json(form)?.next(at)? {
            Step::Done { out, rows } => Moved::Done { out: out.to_json(), rows },
            Step::Wait { stop, open, rows } => Moved::Wait { stop: stop.to_json(), open: open(once)?, rows },
        })
    }
    fn cancel(&self, form: &Json, stop: &Json, once: &Once) -> Result<Option<Open>, Fault> { N::from_json(form)?.cancel(N::Stops::from_json(stop)?).map(|c| (c.0)(once)).transpose() }
    fn reads(&self, form: &Json, stop: &Json) -> Result<(), Fault> { N::from_json(form)?; N::Stops::from_json(stop).map(drop) }
}
