//! One rule for every component: it is a function, and each argument has a type that says what it is.
use crate::*;
use std::{any::Any, collections::{BTreeSet, HashMap}, marker::PhantomData, sync::{Arc, Mutex}};

#[derive(Debug, Clone, Copy)]
pub enum Spec {
    Data(&'static Shape), On(&'static str), Among(&'static str), Step(Class), Steps(Class), /** a read that a stranger vouches for */ Look, Hold(&'static Shape), Left(&'static Shape), Answer(&'static Shape), Door, Back, Now,
    Act { takes: &'static Shape, gives: &'static Shape }, Tools,
    OneOf(&'static [(&'static str, &'static [Named])]), All(&'static [Named]), Maybe(&'static Spec),
}
/// `doc` is the comment above the argument, `show` what `#[show(label = "..", widget = "..")]` says.
#[derive(Debug, Clone, Copy)]
pub struct Named { pub name: &'static str, pub spec: Spec, /** a request of a foreign crate that this step sends */ pub brings: Option<Brought>, pub options: Option<VerbId>, pub doc: &'static str, pub show: &'static [(&'static str, &'static str)], pub rules: &'static [Rule] }
#[derive(Debug, Clone, Copy)] pub struct Brought { pub key: &'static str, pub ask: &'static Shape, pub answer: &'static Shape }
/// `#[when(other)]`: has a use only together with `other`. `#[must(other)]`: is needed together with it. `other` may be a field, a connection or a choice (`sign_in = "key"`);
/// both live in one document, so one rule can speak of both. rustc refuses a name that is not on the card.
#[derive(Debug, Clone, Copy)] pub struct Rule { pub must: bool, pub other: &'static str, pub is: Option<&'static str> }
/// The source that fills one address of a document, or null.
pub fn source<'a>(doc: &'a Json, path: &str) -> &'a Json { doc.get("sources").items().iter().find(|s| s.get("path").as_str() == Some(path)).unwrap_or(&Json::Null) }

/// Which half of the record an argument lives in. The marker keeps the two families of impls apart across crates: without it
/// `impl<T: Form> Arg for T` and `impl Arg for Option<On<T>>` are E0119 as soon as `Form` lives one crate below. Nobody writes it: the macros say `Arg<_>`.
pub enum AsData {}
pub enum AsNeed {}
#[diagnostic::on_unimplemented(message = "`{Self}` cannot be an argument of a component", label = "neither plain data nor something the engine can give",
    note = "plain data derives `Form`; a connection or login is `On<_>`; the right to write is `Step<_>`; a choice between needs derives `Uses`")]
pub trait Arg<Half>: Sized + Send { const SPEC: Spec; const BRINGS: Option<Brought> = None; fn take(from: &mut Args, name: &'static str) -> Result<Self>; }

impl<T: Form> Arg<AsData> for T { const SPEC: Spec = Spec::Data(&T::SHAPE);
    fn take(from: &mut Args, name: &'static str) -> Result<Self> { T::read(from.record.get("data").at(&from.here(name))).map_err(|f| Fault::wrong(format!("`{name}`: {}", f.text))) } }
impl<T: Reach + ?Sized> Arg<AsNeed> for On<T> { const SPEC: Spec = Spec::On(T::KEY);
    fn take(from: &mut Args, name: &'static str) -> Result<Self> { On::of(&from.cx, from.need(name), name) } }
impl<T: Reach + ?Sized> Arg<AsNeed> for Option<On<T>> { const SPEC: Spec = Spec::Maybe(&<On<T> as Arg<AsNeed>>::SPEC);
    fn take(from: &mut Args, name: &'static str) -> Result<Self> { if *from.need(name) == Json::Null { Ok(None) } else { <On<T> as Arg<AsNeed>>::take(from, name).map(Some) } } }

/// Several connections of one kind, each under a name that a person gave it. Data chooses by that name and never by an id.
pub struct Among<T: Reach + ?Sized>(Vec<(String, On<T>)>);
impl<T: Reach + ?Sized> Among<T> {
    /// A row without a name takes the only member there is.
    pub fn get(&self, name: Option<&str>) -> Result<&On<T>> {
        let all = || self.0.iter().map(|x| x.0.as_str()).collect::<Vec<_>>().join(", ");
        match (name, &self.0[..]) { (None, [one]) => Ok(&one.1), (None, _) => Err(Fault::new(Why::Refused, format!("say which one of {}", all()))),
            (Some(n), l) => l.iter().find(|x| x.0 == n).map(|x| &x.1).ok_or_else(|| Fault::new(Why::Refused, format!("`{n}` is none of {}", all()))) }
    }
}
impl<T: Reach + ?Sized> Arg<AsNeed> for Among<T> { const SPEC: Spec = Spec::Among(T::KEY);
    fn take(from: &mut Args, name: &'static str) -> Result<Self> { from.need(name).get("rows").items().iter().map(|m| Ok((String::read(m.get("name"))?, On::of(&from.cx, m, name)?))).collect::<Result<_>>().map(Among) } }

/// Everything one call was given. Made by the engine; a plugin sees it only inside code that a macro wrote.
pub struct Args { pub(crate) record: Json, at: String, pub(crate) cx: Arc<CallCx>, rights: Vec<&'static str>, pub(crate) given: Given }
/// engine only: what the engine adds to the record for this one run of the body
#[derive(Default)] pub struct Given { pub left: Json, pub got: Vec<Got>, pub door: Option<String>, /** the answer of a person, or that it did not come in time */ pub said: Json, pub late: bool, pub now: u64 }
impl Args {
    /// engine only
    pub fn new(record: Json, cx: Arc<CallCx>, args: &'static [Named], given: Given) -> Args {
        let rights = args.iter().filter(|a| matches!(a.spec, Spec::Step(_) | Spec::Steps(_) | Spec::Hold(_))).map(|a| a.name).collect();
        Args { record, at: String::new(), cx, rights, given }
    }
    fn here(&self, name: &str) -> String { format!("{}/{name}", self.at) }
    fn need(&self, name: &str) -> &Json { source(&self.record, &self.here(name)) }
    /// The whole form of an old action, and its slots.
    pub(crate) fn whole<T: Form>(&self) -> Result<T> { T::read(self.record.get("data")) }
    /// A step exists only if the card shows it, and only once.
    pub(crate) fn right(&mut self, name: &'static str) -> Result<Row> {
        let at = self.rights.iter().position(|r| *r == name).ok_or_else(|| Fault::wrong(format!("no step `{name}` on the card, or it was taken already")))?;
        self.rights.remove(at);
        Ok(Row { call: self.cx.id.clone(), step: name.into() })
    }
    /// A choice is one key in the data: `"sign_in": {"key": {"header": "X-Acme"}}`. What belongs to the variant has addresses below it.
    pub fn choice(&self, name: &str) -> (String, Args) { let is = if let Json::Map(m) = self.record.get("data").at(&self.here(name)) && m.len() == 1 { m.keys().next().cloned().unwrap_or_default() } else { String::new() }; let below = self.below(&format!("{name}/{is}")); (is, below) }
    pub fn group(&self, name: &str) -> (String, Args) { (String::new(), self.below(name)) }
    fn below(&self, name: &str) -> Args { Args { record: self.record.clone(), at: self.here(name), cx: Arc::clone(&self.cx), rights: vec![], given: Given::default() } }
}

/// engine only: what the engine keeps for one call
pub struct CallCx { pub id: String, pub host: Arc<dyn Host>, keep_reads: bool, asked: Mutex<HashMap<String, u32>>, opening: Mutex<Option<BTreeSet<(String, bool)>>> }
impl CallCx {
    pub fn new(id: impl Into<String>, host: Arc<dyn Host>, args: &'static [Named]) -> Arc<CallCx> {
        let keep_reads = args.iter().any(|a| matches!(a.spec, Spec::Step(_) | Spec::Steps(_) | Spec::Act { .. } | Spec::Tools));
        Arc::new(CallCx { id: id.into(), host, keep_reads, asked: Mutex::default(), opening: Mutex::new(None) })
    }
    /// For `open` and `issue`: whatever they look at is written down, until `opened` is called.
    pub fn opening(id: impl Into<String>, host: Arc<dyn Host>) -> Arc<CallCx> { Arc::new(CallCx { id: id.into(), host, keep_reads: false, asked: Mutex::default(), opening: Mutex::new(Some(BTreeSet::new())) }) }
    /// `(id, true)` if it was spoken to (then what stands below it counts too), `(id, false)` if only its secret was read.
    pub fn opened(&self) -> BTreeSet<(String, bool)> { lock(&self.opening).take().unwrap_or_default() }
    pub(crate) fn touch(&self, id: &str, spoke: bool) { if let Some(l) = lock(&self.opening).as_mut() { l.insert((id.to_owned(), spoke)); } }
    pub(crate) fn reading(&self, on: &str, ask: &Json) -> Option<String> {
        if !self.keep_reads { return None }
        let what = format!("{}|{on}|{ask}", self.id);
        let mut asked = lock(&self.asked);
        let n = asked.entry(what.clone()).and_modify(|n| *n += 1).or_insert(0);
        Some(format!("{what}#{n}"))
    }
}
pub(crate) fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> { m.lock().unwrap_or_else(std::sync::PoisonError::into_inner) }
/// `place`: where the wire says it leads. `good_for`: seconds in which the other side knows the once-key.
#[derive(Debug, Clone, PartialEq)] pub struct Intent { pub on: String, pub wire: &'static str, pub class: Class, pub ask: Json, pub place: String, pub good_for: Option<u64> }
/// `stored`: the request that was committed under this name in an earlier life. It is sent; the one just built is thrown away (graft from C).
pub enum Opening { Go { key: String, stored: Option<Json> }, Known(Json),
    /// It may have happened and must not simply be sent again: ask the service first (graft from B, first tried in A by judge 1 of the final). `cancelled`: look, and never send.
    Find { key: String, ask: Json, cancelled: bool, why: String } }
#[derive(Debug, Clone, PartialEq)] pub enum Ended { Done(Json), NotSent, Refused(Fault) }
/// Something open outside, with the connection it is on and the request that ends it, **printed when it was opened**.
#[derive(Debug, Clone, PartialEq)] pub struct Opened { pub on: String, /** null: there is nothing to end */ pub end: Json, pub thing: Json, /** what proves letters: null is the secret of the door, else the name of a login's secret, or the secret that the service gave, sealed */ pub by: Json }
/// engine only: the port to the ledger, the registry and the nested calls. One `Host` belongs to one tenant: no function takes one.
pub trait Host: Send + Sync {
    fn open(&self, row: &Row, intent: &Intent) -> Result<Opening>;
    fn settle(&self, row: &Row, end: Ended) -> Result<()>;
    fn seen(&self, label: &str) -> Option<Json>;
    fn see(&self, label: &str, answer: Json) -> Result<()>;
    fn live(&self, id: &str, reach: &'static str) -> Result<Arc<dyn Any + Send + Sync>>;
    /// May this be used now (revoked?), and may it go to this host?
    fn may(&self, id: &str, to: Option<&str>) -> Result<()>;
    fn keep(&self, call: &str, name: &str, open: Option<Opened>) -> Result<()>;
    fn tool_card(&self, call: &Json) -> Result<(String, Vec<(String, String)>)>;
    fn run(&self, id: String, call: Json, holes: Json) -> BoxFut<'static, Result<Json>>;
    fn bytes(&self, file: &str, at: u64, into: &mut [u8]) -> Result<usize>;
    fn ink(&self, file: Option<&str>, bytes: &[u8]) -> Result<String>;
    fn show(&self, call: &str, part: &str);
    /// The secret behind a name, for one call that was given it and one host that its owner has named.
    fn hidden(&self, call: &str, name: &str, to: &str) -> Result<String>;
}

/// What this component left behind the last time: a page cursor, a trigger's mark, the state of a turn. `None` the first time.
pub struct Since<M> { pub(crate) mark: Option<M> }
impl<M: Form> Since<M> {
    pub fn mark(&self) -> Option<&M> { self.mark.as_ref() }
    pub fn into_mark(self) -> (Option<M>, Mint<M>) { (self.mark, Mint(PhantomData)) }
    pub fn page<T: Form>(self, items: Vec<T>, next: Option<M>) -> Page<T, M> { Page { items, next } }
    pub fn feed<T: Event>(self, events: Vec<T>, mark: M) -> Feed<T, M> { Feed { events, mark, ack: None } }
}
/// `Since` without the mark: the only way to ask for another turn.
pub struct Mint<M>(PhantomData<M>);
impl<M: Form> Mint<M> {
    /// The next round at this second, with this state and with steps of its own: a loop that writes in every round.
    pub fn sleep<T: Form>(self, state: M, until: u64) -> Turn<M, T> { Turn::Ask { state, wishes: vec![], at_once: 1, until: Some(until) } }
    pub fn ask<T: Form>(self, state: M, wishes: Vec<Wish>, at_once: u32) -> Turn<M, T> { Turn::Ask { state, wishes, at_once, until: None } } }
impl<M: Form> Arg<AsNeed> for Since<M> { const SPEC: Spec = Spec::Left(&M::SHAPE); fn take(from: &mut Args, _: &'static str) -> Result<Self> { Ok(Since { mark: Option::<M>::read(&from.given.left)? }) } }

/// The address where an answer of type `F` is expected; it cannot be guessed. Committed before the body runs. The only way to make a `Question<F>` or an open `Asks<F, _>`.
/// (`said` and `Asks` were built by judge 1 of round 2; `late` is new.)
pub struct AnswerAt<F> { pub(crate) url: String, pub(crate) said: Option<F>, pub(crate) late: bool }
impl<F: Form> AnswerAt<F> { pub fn url(&self) -> &str { &self.url } pub fn asked(self) -> Question<F> { Question(PhantomData) }
    /// The answer, once it is there. The same body runs again; its steps are not sent a second time.
    pub fn said(&self) -> Option<&F> { self.said.as_ref() }
    pub fn late(&self) -> bool { self.late }
    pub fn wait<T>(self) -> Asks<F, T> { Asks::Open(None, PhantomData) }
    pub fn wait_until<T>(self, at: u64) -> Asks<F, T> { Asks::Open(Some(at), PhantomData) } }
impl<F: Form> Arg<AsNeed> for AnswerAt<F> { const SPEC: Spec = Spec::Answer(&F::SHAPE);
    fn take(from: &mut Args, _: &'static str) -> Result<Self> { Ok(AnswerAt { url: from.given.door.clone().ok_or_else(|| Fault::wrong("no address"))?, said: Option::<F>::read(&from.given.said)?, late: from.given.late }) } }
/// The time of the engine for this tick, as data: a body that reads no clock says the same thing twice.
pub struct Now(pub u64);
impl Now { /// Sleep, and run this body again. What it sent has rows. What it read **before a write** stays as it was; what it read after its last write is read anew. So "wait, look, clean up" is one body, woken as often as it asks.
    pub fn wake_in<F, T>(&self, seconds: u64) -> Asks<F, T> { Asks::Open(Some(self.0 + seconds), PhantomData) } }
impl Arg<AsNeed> for Now { const SPEC: Spec = Spec::Now; fn take(from: &mut Args, _: &'static str) -> Result<Self> { Ok(Now(from.given.now)) } }
/// The public address of a webhook and the secret the engine made for it.
pub struct Door { pub(crate) url: String, pub(crate) call: String }
impl Door { pub fn url(&self) -> &str { &self.url }
    /// A name for this one registration, for services that want one. Another registration gets another.
    pub fn id(&self) -> String { base32hex(&sha256(self.call.as_bytes()))[..32].to_owned() }
    /// Nobody is told: a person pastes the address at the service, and the letters are proved with a secret he got there. Off ends nothing. (Judge 1 of the final built the first one.)
    pub fn listen<H: Hears>(self, key: Json, h: H) -> Hook<H> { Hook(Ok(Opened { on: String::new(), end: Json::Null, thing: h.write(), by: key }), PhantomData) }
    /// Goes into a request as a name; the wire puts the secret there when it sends. The ledger holds the name.
    pub fn secret(&self) -> Json { Json::Hidden(format!("door:{}", self.call)) } }
impl Arg<AsNeed> for Door { const SPEC: Spec = Spec::Door; fn take(from: &mut Args, _: &'static str) -> Result<Self> { Ok(Door { url: from.given.door.clone().ok_or_else(|| Fault::wrong("no address"))?, call: from.cx.id.clone() }) } }

/// A call that somebody else filled in, with holes shaped like `I`, giving an `O`: any verb of any plugin that fits.
pub struct Act<I, O> { pub(crate) id: String, pub(crate) call: Json, pub(crate) host: Arc<dyn Host>, pub(crate) kind: PhantomData<fn(I) -> O> }
impl<I: Form, O: Form> Act<I, O> { pub async fn run(self, input: I) -> Result<O> { let out = self.host.run(self.id, self.call, input.write()).await?; O::read(&out) } }
impl<I: Form, O: Form> Arg<AsNeed> for Act<I, O> { const SPEC: Spec = Spec::Act { takes: &I::SHAPE, gives: &O::SHAPE };
    fn take(from: &mut Args, name: &'static str) -> Result<Self> {
        let call = from.need(name).get("call").clone();
        if call == Json::Null { return Err(Fault::wrong(format!("`{name}` needs a call"))) }
        Ok(Act { id: format!("{}/{name}", from.cx.id), call, host: Arc::clone(&from.cx.host), kind: PhantomData })
    } }
/// Named calls with holes. The body can show them and wish for them; only the engine runs them.
pub struct Tools { rows: Json, host: Arc<dyn Host>, got: Vec<Got> }
impl Tools {
    /// Names and holes only: what is pinned, and on which connection, is not in here.
    pub fn cards(&self) -> Result<Vec<ToolCard>> {
        self.rows.items().iter().map(|r| { let (doc, holes) = self.host.tool_card(r.get("call"))?;
            Ok(ToolCard { name: r.get("name").as_str().unwrap_or("").into(), doc, holes: holes.into_iter().map(|(n, s)| format!("{n}: {s}")).collect() }) }).collect()
    }
    pub fn got(&self) -> &[Got] { &self.got }
}
impl Arg<AsNeed> for Tools { const SPEC: Spec = Spec::Tools; fn take(from: &mut Args, name: &'static str) -> Result<Self> { Ok(Tools { rows: from.need(name).get("rows").clone(), host: Arc::clone(&from.cx.host), got: std::mem::take(&mut from.given.got) }) } }

macro_rules! form { ($(#[$m:meta])* $n:ident { $($f:ident: $t:ty),* }) => { $(#[$m])* #[derive(Debug, Clone, PartialEq)] pub struct $n { $(pub $f: $t),* }
    impl Form for $n { const SHAPE: Shape = Shape::Fields(&[$(Field { name: stringify!($f), shape: &<$t as Form>::SHAPE }),*]);
        fn read(j: &Json) -> Result<Self> { Ok($n { $($f: <$t as Form>::read(j.get(stringify!($f)))?),* }) }
        fn write(&self) -> Json { Json::map([$((stringify!($f), self.$f.write())),*]) } } } }
form!(ToolCard { name: String, doc: String, holes: Vec<String> });
form!(#[doc = "One thing a body wants done: which tool, and what goes into its holes. `id` is a label for the model; the engine counts by itself."] Wish { id: String, tool: String, input: Json });
form!(#[doc = "`did`: writes that were finished before it failed."] Got { id: String, tool: String, ok: Option<Json>, failed: Option<String>, did: Vec<String> });
