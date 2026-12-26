//! What a verb hands back is its kind. The engine has one driver per kind.
use crate::*;
use std::{marker::PhantomData, sync::Arc};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerbId { pub key: &'static str, pub on: &'static str }
/// The kind trait of everything that runs as a node, a trigger or a tool. What it hands back is its kind. `#[verb]` on a function writes this impl; a person can write it too, and nothing else is different.
pub trait Action: Component { type Gives: Reply; fn run(self) -> impl Future<Output = Result<Self::Gives>> + Send; }
#[derive(Clone, Copy)] pub struct Entry { pub def: Definition, pub call: fn(Args) -> BoxFut<'static, Result<Settled>> }
/// Read from the type `A`; there is no factory to choose.
pub const fn verb<A: Action>() -> Entry { const { lawful(id_of::<A>(), A::INPUTS); assert!(!secret(&<<A::Gives as Reply>::Gives as Form>::SHAPE), "a component cannot hand back a secret: `Sealed` in its result") };
    Entry { def: Definition { key: A::KEY, metadata: A::METADATA, inputs: A::INPUTS, gives: &<<A::Gives as Reply>::Gives as Form>::SHAPE, kind: <A::Gives as Reply>::KIND },
        call: |mut args| Box::pin(async move { let me = <A as Inputs>::take(&mut args)?; drop(args); Ok(me.run().await?.settle()) }) } }
/// A verb of a connection is asked on that connection: its first input is called `on`.
pub const fn id_of<A: Action>() -> VerbId { let on = match A::INPUTS { [Named { name, spec: Spec::On(on), .. }, ..] if same(name, "on") => on, _ => "" }; VerbId { key: A::KEY, on } }
const fn secret(s: &Shape) -> bool { match s { Shape::Sealed => true, Shape::List(s) | Shape::Maybe(s) => secret(s), Shape::Fields(f) => any_secret(f), Shape::OneOf(c) => { let mut i = 0; while i < c.len() { if any_secret(c[i].1) { return true } i += 1 } false } _ => false } }
const fn any_secret(f: &[Field]) -> bool { let mut i = 0; while i < f.len() { if secret(f[i].shape) { return true } i += 1 } false }

const fn same(a: &str, b: &str) -> bool { let (a, b) = (a.as_bytes(), b.as_bytes()); if a.len() != b.len() { return false } let mut i = 0; while i < a.len() { if a[i] != b[i] { return false } i += 1 } true }
/// Checked while compiling, for every verb.
pub const fn lawful(id: VerbId, args: &[Named]) {
    let (mut i, mut left) = (0, 0);
    while i < args.len() {
        if let Spec::Left(_) = args[i].spec { left += 1 }
        if let Some(from) = args[i].options {
            let (mut k, mut found) = (0, from.on.is_empty() || same(from.on, id.on));
            while k < args.len() { if let Spec::On(on) = args[k].spec && same(on, from.on) { found = true } k += 1 }
            assert!(found, "a dropdown asks a connection that this verb does not have");
        }
        known(args[i].rules, args);
        i += 1;
    }
    assert!(left <= 1, "a verb has one `Since`");
}
const fn known(rules: &[Rule], args: &[Named]) { let mut r = 0; while r < rules.len() { let (mut k, mut found) = (0, false); while k < args.len() { if same(args[k].name, rules[r].other) { found = true } k += 1 } assert!(found, "`#[when(..)]` or `#[must(..)]` names something that is not on this card"); r += 1 } }
pub const fn repeatable(args: &[Named]) { let mut i = 0; while i < args.len() { assert!(matches!(args[i].spec, Spec::Data(_) | Spec::On(_) | Spec::Maybe(_) | Spec::Among(_) | Spec::OneOf(_) | Spec::All(_) | Spec::Left(_) | Spec::Back | Spec::Look | Spec::Step(Class::Again | Class::Once)), "a secret is asked for again and again: no `Step<Write>`, no tools, no questions"); i += 1 } }
pub const fn plain(fields: &[(&str, &[Named])]) { let mut i = 0; while i < fields.len() { let mut k = 0; while k < fields[i].1.len() { known(fields[i].1[k].rules, fields[i].1);
    assert!(matches!(fields[i].1[k].spec, Spec::Data(_) | Spec::On(_) | Spec::Among(_) | Spec::Maybe(_) | Spec::OneOf(_) | Spec::All(_)), "a choice holds data and needs; steps and answers are arguments of the verb itself"); k += 1 } i += 1 } }

/// `ticket` and `thing` are the shapes of what rests between two builds: a new build compares them before any traffic.
#[derive(Clone, Copy)]
pub enum Kind { Value, Sleep, Page, Feed, Question, /** asks, and the same body goes on with the answer */ Asks(&'static Shape), /** an action of the contract before this one, run whole */ Old { input: &'static Shape, repeats: bool }, Turn, Open, Pick(&'static [&'static str]), Job { ticket: &'static Shape, tidy: bool, check: Check }, /** a target for others, with the shapes of its stored requests */ Connection { write: &'static Shape, keyed: &'static Shape, said: &'static Shape }, Credential,
    Hook { thing: &'static Shape, proof: Proof, mark: Option<&'static Shape>, look: Option<Reads>, until: fn(&Json) -> Result<Option<u64>>, hear: fn(&Json, &Letter) -> Result<Heard<Json>> } }
pub type Reads = fn(Arc<CallCx>, Opened, Json) -> BoxFut<'static, Result<Settled>>;
pub type Check = fn(Arc<CallCx>, Opened) -> BoxFut<'static, Result<Progress<Json>>>;
#[derive(Debug, Clone, PartialEq)]
pub enum Settled { Value(Json), Sleep(u64), Page { items: Vec<Json>, next: Json }, Feed { events: Vec<(String, Json)>, mark: Json, ack: Option<Opened> }, Asked, Until(Option<u64>), Ticket(Opened), Hook(Opened), Port(&'static str, Json), Open(Pinned), Ask { state: Json, wishes: Vec<Wish>, at_once: u32, until: Option<u64> }, /** it was opened, and the request that ends it is none */ Broken(Fault) }

#[diagnostic::on_unimplemented(message = "a verb cannot hand back `{Self}`", label = "not a kind of result",
    note = "a value derives `Form`; the kinds are Page, Feed, Ticket<Job>, Question, Hook, Turn, Open, Pick, Sleep")]
pub trait Reply: Send + 'static { type Gives: Form; const KIND: Kind; fn settle(self) -> Settled; }
impl<T: Form> Reply for T { type Gives = T; const KIND: Kind = Kind::Value; fn settle(self) -> Settled { Settled::Value(self.write()) } }

/// Go on at this second.
pub struct Sleep(pub u64);
impl Reply for Sleep { type Gives = (); const KIND: Kind = Kind::Sleep; fn settle(self) -> Settled { Settled::Sleep(self.0) } }
pub struct Page<T, M> { pub(crate) items: Vec<T>, pub(crate) next: Option<M> }
impl<T: Form, M: Form> Reply for Page<T, M> { type Gives = Vec<T>; const KIND: Kind = Kind::Page;
    fn settle(self) -> Settled { Settled::Page { items: self.items.iter().map(T::write).collect(), next: self.next.write() } } }
pub trait Event: Form { /// two deliveries with the same text are one event
    fn once(&self) -> String; }
pub struct Feed<T, M> { pub(crate) events: Vec<T>, pub(crate) mark: M, pub(crate) ack: Option<Opened> }
impl<T: Event, M: Form> Feed<T, M> {
    /// Sent only after the runs and the mark are committed (Kafka, SQS). It is written down in that same commit, so a crash in between does not lose it.
    pub fn ack<C: Connection>(mut self, on: &On<C>, ask: <C::Wire as Wire>::Write) -> Self { self.ack = Some(Opened { on: on.id().into(), end: ask.write(), thing: Json::Null, by: Json::Null }); self }
}
impl<T: Event, M: Form> Reply for Feed<T, M> { type Gives = T; const KIND: Kind = Kind::Feed;
    fn settle(self) -> Settled { Settled::Feed { events: self.events.iter().map(|e| (e.once(), e.write())).collect(), mark: self.mark.write(), ack: self.ack } } }
pub struct Question<F>(pub(crate) PhantomData<fn() -> F>);
impl<F: Form> Reply for Question<F> { type Gives = F; const KIND: Kind = Kind::Question; fn settle(self) -> Settled { Settled::Asked } }
/// Asks a person, and the same body goes on with the answer (or with `late`): ask, then delete, in one component.
pub enum Asks<F, T> { Open(Option<u64>, PhantomData<fn() -> F>), Done(T) }
impl<F: Form, T: Form> Reply for Asks<F, T> { type Gives = T; const KIND: Kind = Kind::Asks(&F::SHAPE); fn settle(self) -> Settled { match self { Asks::Open(until, _) => Settled::Until(until), Asks::Done(t) => Settled::Value(t.write()) } } }
/// "Do these, then call me again with the results": agents, fan-out, and every node of more than one phase.
pub enum Turn<S, T> { Ask { state: S, wishes: Vec<Wish>, at_once: u32, until: Option<u64> }, Done(T) }
impl<S: Form, T: Form> Reply for Turn<S, T> { type Gives = T; const KIND: Kind = Kind::Turn;
    fn settle(self) -> Settled { match self { Turn::Ask { state, wishes, at_once, until } => Settled::Ask { state: state.write(), wishes, at_once, until }, Turn::Done(t) => Settled::Value(t.write()) } } }
pub trait Ports: Send + 'static { const PORTS: &'static [&'static str]; type Gives: Form; fn port(self) -> (&'static str, Self::Gives); }
pub struct Pick<P>(pub P);
impl<P: Ports> Reply for Pick<P> { type Gives = P::Gives; const KIND: Kind = Kind::Pick(P::PORTS); fn settle(self) -> Settled { let (port, v) = self.0.port(); Settled::Port(port, v.write()) } }

/// Something that stays open outside (graft from D). `end` is **data**: the engine prints it at the moment the thing is opened and keeps it in the book,
/// so a cancel needs neither this code nor this build. It has to be a request that may be sent twice.
#[diagnostic::on_unimplemented(message = "nobody can end `{Self}`", note = "write `impl Ends`: the engine sends that request on cancel, failure and crash")]
pub trait Ends: Form { type On: Connection; fn end(&self) -> <<Self::On as Connection>::Wire as Wire>::Write; }
pub enum Progress<T> { Going { again_in: u32 }, Ended(T), Died(String) }
#[diagnostic::on_unimplemented(message = "nobody can look after `{Self}`", note = "write `impl Job`: the engine calls `check` until it ends")]
pub trait Job: Ends { type Gives: Form;
    /// Does it still stand there when it is done or has died? Then the engine sends `end` also after its own end, once the result is stored.
    const TIDY: bool = false;
    fn check(&self, on: &On<Self::On>) -> impl Future<Output = Result<Progress<Self::Gives>>> + Send; }
/// Made by `line.ticket(job)`, so it always knows its connection.
pub struct Ticket<J>(pub(crate) Result<Opened>, pub(crate) PhantomData<fn() -> J>);
impl<J: Job> Reply for Ticket<J> { type Gives = <J as Job>::Gives;
    const KIND: Kind = Kind::Job { ticket: &J::SHAPE, tidy: J::TIDY, check: |cx, o| Box::pin(async move { let on = line_of::<J::On>(&cx, &o.on)?;
        Ok(match J::read(&o.thing)?.check(&on).await? { Progress::Going { again_in } => Progress::Going { again_in }, Progress::Ended(t) => Progress::Ended(t.write()), Progress::Died(w) => Progress::Died(w) }) }) };
    fn settle(self) -> Settled { self.0.map_or_else(Settled::Broken, Settled::Ticket) } }
/// A request that came to a `Door`. The body is the **bytes** that came: a signature is over them and not over a text that was read and printed again.
pub struct Letter { pub headers: Vec<(String, String)>, pub body: Vec<u8> }
impl Letter { pub fn header(&self, name: &str) -> &str { self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map_or("", |(_, v)| v.as_str()) }
    pub fn json(&self) -> Result<Json> { Json::parse(std::str::from_utf8(&self.body).map_err(|_| Fault::wrong("the letter is no text"))?) } }
/// How a letter shows that it is from the service. The engine checks it before `hear` runs. There is no default: a hook without a proof does not compile.
/// With whose secret: that of the door, unless the body said `proved_by` or `listen`.
#[derive(Clone, Copy)] pub enum Proof { /** the secret itself stands in this header */ Token(&'static str),
    /** HMAC-SHA256 in hex over `over(letter)` */ Hmac { header: &'static str, prefix: &'static str, over: fn(&Letter) -> Vec<u8>, /** the secret is given as base64 */ base64: bool, /** a header with the second of sending, and how far off it may be */ fresh: Option<(&'static str, u64)> }, /** nobody can check it, and why that is all right */ Nobody(&'static str) }
impl Proof {
    /// Over the body, as GitHub does.
    pub const fn hmac(header: &'static str, prefix: &'static str) -> Proof { Proof::Hmac { header, prefix, over: |l| l.body.clone(), base64: false, fresh: None } }
    pub const fn over(self, f: fn(&Letter) -> Vec<u8>) -> Proof { match self { Proof::Hmac { header, prefix, base64, fresh, .. } => Proof::Hmac { header, prefix, over: f, base64, fresh }, p => p } }
    pub const fn base64_key(self) -> Proof { match self { Proof::Hmac { header, prefix, over, fresh, .. } => Proof::Hmac { header, prefix, over, base64: true, fresh }, p => p } }
    pub const fn fresh(self, header: &'static str, seconds: u64) -> Proof { match self { Proof::Hmac { prefix, over, base64, header: h, .. } => Proof::Hmac { header: h, prefix, over, base64, fresh: Some((header, seconds)) }, p => p } }
    /// engine only
    pub fn holds(&self, secret: &str, l: &Letter, now: u64) -> bool { match self { Proof::Token(h) => same_text(l.header(h), secret), Proof::Nobody(_) => true,
        Proof::Hmac { header, prefix, over, base64, fresh } => { let key = if *base64 { unbase64(secret) } else { secret.as_bytes().to_vec() };
            !secret.is_empty() && fresh.is_none_or(|(h, off)| l.header(h).parse::<u64>().is_ok_and(|t| t.abs_diff(now) <= off)) && same_text(l.header(header), &format!("{prefix}{}", hex(&hmac(&key, &over(l))))) } } } }
pub enum Heard<E> { Events(Vec<E>), /** the answer to a challenge */ Say(String), Nothing, /** the letter only says that something is new: `Looks::look` reads it */ Look }
pub trait Hears: Form { type Event: Event; const PROOF: Proof;
    /// When the service forgets this hook by itself (Google: 7 days). The engine registers it anew before that second and ends the old one afterwards.
    fn until(&self) -> Option<u64> { None }
    /// pure: answer a challenge, read the events
    fn hear(&self, letter: &Letter) -> Result<Heard<Self::Event>>; }
/// For letters that only say "look". What is new is read through the connection, from the mark of the last time: a poll that the service wakes. Mark and runs are one commit; if the read fails, the engine looks again at its next tick.
#[diagnostic::on_unimplemented(message = "nobody reads what `{Self}` only hints at", note = "write `impl Looks`: the engine calls `look` after each letter that says `Heard::Look`")]
pub trait Looks: Hears + Ends { type Mark: Form; fn look(&self, on: &On<Self::On>, since: Since<Self::Mark>) -> impl Future<Output = Result<Feed<Self::Event, Self::Mark>>> + Send; }
pub struct Hook<H>(pub(crate) Result<Opened>, pub(crate) PhantomData<fn() -> H>);
/// A `Hook` whose letters may say `Look`.
pub struct Watch<H>(Hook<H>);
impl<H> Hook<H> { /// The service has made the secret and told it once, at registration. It rests sealed with the hook.
    pub fn proved_by(mut self, secret: impl Into<Json>) -> Self { if let Ok(o) = &mut self.0 { o.by = secret.into() } self }
    pub fn looks(self) -> Watch<H> where H: Looks { Watch(self) }
    fn settled(self) -> Settled { self.0.map_or_else(Settled::Broken, Settled::Hook) } }
const fn heard<H: Hears>(mark: Option<&'static Shape>, look: Option<Reads>) -> Kind { Kind::Hook { thing: &H::SHAPE, proof: H::PROOF, mark, look, until: |h| Ok(H::read(h)?.until()),
    hear: |h, l| Ok(match H::read(h)?.hear(l)? { Heard::Events(e) => Heard::Events(e.iter().map(|e| Json::map([("once", Json::text(e.once())), ("event", e.write())])).collect()), Heard::Say(s) => Heard::Say(s), Heard::Nothing => Heard::Nothing, Heard::Look => Heard::Look }) } }
impl<H: Hears> Reply for Hook<H> { type Gives = H::Event; const KIND: Kind = heard::<H>(None, None); fn settle(self) -> Settled { self.settled() } }
impl<H: Looks> Reply for Watch<H> { type Gives = H::Event; const KIND: Kind = heard::<H>(Some(&<H::Mark as Form>::SHAPE), Some(|cx, o, left| Box::pin(async move { let on = line_of::<H::On>(&cx, &o.on)?; Ok(H::read(&o.thing)?.look(&on, Since { mark: Option::<H::Mark>::read(&left)? }).await?.settle()) })));
    fn settle(self) -> Settled { self.0.settled() } }

// ── the old action as one more kind (graft from E) ─────────────────────────────────────────────
/// Stand-in for `Action` of 0.47.0. It holds its client as before, so nobody can say what it writes: the engine books the whole call as one step.
pub trait OldAction: 'static { const KEY: &'static str; const METADATA: Metadata; type Input: Form; type Output: Form; const SLOTS: &'static [Named]; /** what `Effect::Idempotent` says today */ const REPEATS: bool; fn run(input: Self::Input, cx: OldCx) -> BoxFut<'static, Result<OldResult<Self::Output>>>; }
pub enum OldResult<T> { Success(T), Branch(&'static str, T), Wait { until: u64 } }
pub struct OldCx(pub(crate) Args);
impl OldCx { pub fn slot<T: Reach + ?Sized>(&mut self, name: &'static str) -> Result<On<T>> { <On<T> as Arg<AsNeed>>::take(&mut self.0, name) } }
pub const fn old<A: OldAction>() -> Entry { Entry { def: Definition { key: A::KEY, metadata: A::METADATA, inputs: A::SLOTS, gives: &A::Output::SHAPE, kind: Kind::Old { input: &A::Input::SHAPE, repeats: A::REPEATS } },
    call: |args| Box::pin(async move { let input = args.whole()?; Ok(match A::run(input, OldCx(args)).await? { OldResult::Success(t) => Settled::Value(t.write()), OldResult::Branch(p, t) => Settled::Port(p, t.write()), OldResult::Wait { until } => Settled::Sleep(until) }) }) } }
