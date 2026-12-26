//! Written once, in the SDK: rungs 1 and 2 as nodes. The engine sees `dyn AnyNode` and nothing else.
use crate::{contract::*, data::{field, wrong}};
use std::{collections::BTreeMap, marker::PhantomData};

fn with_connection<T: Needed>(extra: &[(&'static str, Shape)], of: Shape) -> Shape {
    let mut all = vec![("connection", Shape::Need(T::WHAT))];
    all.extend_from_slice(extra);
    if let Shape::Fields(f) = of { all.extend(f) }
    Shape::Fields(all)
}
macro_rules! stop_named { ($S:ident, $name:literal) => {
    /// The only stop of a one-request node. The engine owns it, no author ever stores it.
    #[derive(Clone, Debug, PartialEq)] pub struct $S;
    impl Form for $S { fn shape() -> Shape { Shape::Cases(vec![($name.into(), Shape::Null)]) } fn to_json(&self) -> Json { Json::map([($name, Json::Null)]) }
        fn from_json(j: &Json) -> Result<Self, Fault> { if j.get($name).is_some() { Ok(Self) } else { wrong(concat!("the stop ", $name), j) } } }
    impl Data for $S {}
} }

// ── one request ──
pub struct Just<O: Operation> { connection: Use<O::On>, op: O }
impl<O: Operation> Clone for Just<O> { fn clone(&self) -> Self { Self { connection: self.connection.clone(), op: self.op.clone() } } }
impl<O: Operation> Form for Just<O> {
    fn shape() -> Shape { with_connection::<O::On>(&[], O::shape()) }
    fn to_json(&self) -> Json { let mut j = self.op.to_json(); j.put("/connection", self.connection.to_json()); j }
    fn from_json(j: &Json) -> Result<Self, Fault> { Ok(Self { connection: field(j, "connection")?, op: O::from_json(j)? }) }
}
stop_named!(Called, "called");
pub enum CalledAt<O: Operation> { Begin, Called(Result<O::Output, Fault>) }
impl<O: Operation> Stop<Just<O>> for Called { type Awaits = Call<O>; type Undo = NoUndo; fn name() -> String { "called".into() } }
impl<O: Operation> Stops<Just<O>> for Called {
    type At = CalledAt<O>;
    fn begin() -> CalledAt<O> { CalledAt::Begin }
    fn answered(self, got: &Json) -> Result<CalledAt<O>, Fault> { Ok(CalledAt::Called(Form::from_json(got)?)) }
    fn cards() -> Vec<Card> { Call::<O>::cards().into_iter().map(|c| Card { stop: "called".into(), ..c }).collect() }
    fn got(_: &Json) -> Option<Shape> { Some(<Result<O::Output, Fault>>::shape()) }
}
impl<O: Operation> Node for Just<O> {
    const KEY: &'static str = O::KEY;
    type Stops = Called;
    type Output = O::Output;
    fn metadata() -> Metadata { O::metadata() }
    fn next(&self, at: CalledAt<O>) -> Next<Self> { match at { CalledAt::Begin => wait(self.connection.call(self.op.clone()), Called), CalledAt::Called(out) => done(out?) } }
}

// ── no request ──
#[derive(Clone)] pub struct Pure<T>(T);
impl<T: Transform> Form for Pure<T> { fn shape() -> Shape { T::shape() } fn to_json(&self) -> Json { self.0.to_json() } fn from_json(j: &Json) -> Result<Self, Fault> { T::from_json(j).map(Self) } }
#[derive(Clone)] pub enum Nowhere {}
impl Form for Nowhere { fn shape() -> Shape { Shape::Cases(vec![]) } fn to_json(&self) -> Json { match *self {} } fn from_json(j: &Json) -> Result<Self, Fault> { wrong("nothing: this node never rests", j) } }
impl Data for Nowhere {}
impl<T: Transform> Stops<Pure<T>> for Nowhere {
    type At = ();
    fn begin() {}
    fn answered(self, _: &Json) -> Result<(), Fault> { match self {} }
    fn cards() -> Vec<Card> { vec![] }
    fn got(_: &Json) -> Option<Shape> { None }
}
impl<T: Transform> Node for Pure<T> { const KEY: &'static str = T::KEY; type Stops = Nowhere; type Output = T::Output; fn metadata() -> Metadata { T::metadata() } fn next(&self, _: ()) -> Next<Self> { done(self.0.clone().make()?) } }

// ── requests in a row ──
#[derive(Clone)] pub struct InOrder<L>(L);
impl<L: Steps> Form for InOrder<L> { fn shape() -> Shape { L::shape() } fn to_json(&self) -> Json { self.0.to_json() } fn from_json(j: &Json) -> Result<Self, Fault> { L::from_json(j).map(Self) } }
/// `{"at": "labelled", "done": {"created": {..}}}`. Stubbed: in Nebula `done` stays in the ledger rows, the stop holds only the name.
#[derive(Clone, Debug, PartialEq)] pub struct StepAt<L> { at: String, done: BTreeMap<String, Json>, _l: PhantomData<fn() -> L> }
impl<L: Steps> Form for StepAt<L> {
    fn shape() -> Shape { Shape::Free }
    fn to_json(&self) -> Json { Json::map([("at", Json::text(&self.at)), ("done", Json::Map(self.done.clone().into_iter().collect()))]) }
    fn from_json(j: &Json) -> Result<Self, Fault> {
        let done: BTreeMap<String, Json> = if let Some(Json::Map(m)) = j.get("done") { m.iter().cloned().collect() } else { BTreeMap::new() };
        Ok(Self { at: field(j, "at")?, done, _l: PhantomData })
    }
}
impl<L: Steps> Data for StepAt<L> {}
fn stop_of(step: &str) -> Json { Json::Map(vec![(step.split('/').next().unwrap_or(step).to_owned(), Json::Null)]) }
impl<L: Steps> Stops<InOrder<L>> for StepAt<L> {
    type At = BTreeMap<String, Json>;
    fn begin() -> Self::At { BTreeMap::new() }
    fn answered(mut self, got: &Json) -> Result<Self::At, Fault> { self.done.insert(self.at, got.clone()); Ok(self.done) }
    fn cards() -> Vec<Card> { L::Stops::cards() }
    fn got(stop: &Json) -> Option<Shape> { L::Stops::got(&stop_of(stop.get("at")?.str())) }
}
impl<L: Steps> Node for InOrder<L> {
    const KEY: &'static str = L::KEY;
    type Stops = StepAt<L>;
    type Output = L::Output;
    fn metadata() -> Metadata { L::metadata() }
    fn next(&self, so_far: BTreeMap<String, Json>) -> Next<Self> {
        let mut past = Past { done: so_far, asked: vec![], parked: None, _l: PhantomData };
        match (self.0.run(&mut past), past.parked) {
            (Ok(out), None) => done(out),
            (Err(Halt::Failed(f)), None) => Err(f),
            (_, Some((at, open))) => Ok(Step::Wait { stop: StepAt { at, done: past.done, _l: PhantomData }, open, rows: vec![] }),   // a swallowed `Parked` still parks
            (Err(Halt::Parked), None) => Err(Fault::new("parked without a request")),
        }
    }
}

// ── a listing, twice ──
/// The request of a `Listing` as a wait.
pub struct Fetch<L: Listing> { on: Use<L::On>, of: L, since: Option<L::Mark>, after: u64 }
impl<L: Listing> Wait for Fetch<L> {
    type Got = Result<Found<L::Item, L::Mark>, Fault>;
    fn cards() -> Vec<Card> { vec![Card { does: L::KEY.into(), effect: Some(Effect::Read), on: Some(<L::On as Needed>::WHAT), read: Some(|j| <L::On as Target>::Wire::decode::<L::Page>(Form::from_json(j)?).map(|p| L::found(p).to_json())), ..Card::wait("") }] }
    fn open(self, _: &Once) -> Result<Open, Fault> { Ok(call_open(L::KEY, 1, Effect::Read, &self.on, self.of.request(self.since.as_ref())?.to_json(), self.after)) }
}
macro_rules! listing_node { ($T:ident, $S:ident, $at:ident, $out:ident, [$($extra:tt)*], $every:expr, |$me:ident, $s:ident, $got:ident| $next:expr) => {
    pub struct $T<L: Listing> { connection: Use<L::On>, every: u32, of: L }
    impl<L: Listing> Clone for $T<L> { fn clone(&self) -> Self { Self { connection: self.connection.clone(), every: self.every, of: self.of.clone() } } }
    impl<L: Listing> Form for $T<L> {
        fn shape() -> Shape { with_connection::<L::On>(&[$($extra)*], L::shape()) }
        fn to_json(&self) -> Json { let mut j = self.of.to_json(); j.put("/connection", self.connection.to_json()); j }
        fn from_json(j: &Json) -> Result<Self, Fault> { let every: fn(&Json) -> Result<u32, Fault> = $every; Ok(Self { connection: field(j, "connection")?, every: every(j)?, of: L::from_json(j)? }) }
    }
    /// `None`: the first request, which only asks where we are now.
    #[derive(Clone, Debug, PartialEq)] pub struct $S<L: Listing> { mark: Option<L::Mark>, count: u64 }
    impl<L: Listing> Form for $S<L> {
        fn shape() -> Shape { Shape::Free }
        fn to_json(&self) -> Json { Json::map([(stringify!($at), Json::map([("mark", self.mark.to_json()), ("count", self.count.to_json())]))]) }
        fn from_json(j: &Json) -> Result<Self, Fault> { let j = j.get(stringify!($at)).unwrap_or(&Json::Null); Ok(Self { mark: field(j, "mark")?, count: field(j, "count")? }) }
    }
    impl<L: Listing> Data for $S<L> {}
    impl<L: Listing> Stop<$T<L>> for $S<L> { type Awaits = Fetch<L>; type Undo = NoUndo; fn name() -> String { stringify!($at).into() } }
    impl<L: Listing> Stops<$T<L>> for $S<L> {
        type At = Option<($S<L>, Result<Found<L::Item, L::Mark>, Fault>)>;
        fn begin() -> Self::At { None }
        fn answered(self, got: &Json) -> Result<Self::At, Fault> { Ok(Some((self, Form::from_json(got)?))) }
        fn cards() -> Vec<Card> { Fetch::<L>::cards().into_iter().map(|c| Card { stop: stringify!($at).into(), ..c }).collect() }
        fn got(_: &Json) -> Option<Shape> { Some(<Result<Found<L::Item, L::Mark>, Fault>>::shape()) }
    }
    impl<L: Listing> $T<L> { fn look(&self, s: $S<L>, after: u64) -> Next<Self> { wait(Fetch { on: self.connection.clone(), of: self.of.clone(), since: s.mark.clone(), after }, s) } }
    impl<L: Listing> Node for $T<L> {
        const KEY: &'static str = L::KEY;
        type Stops = $S<L>;
        type Output = $out<L::Item>;
        fn metadata() -> Metadata { L::metadata() }
        fn next(&self, at: <$S<L> as Stops<Self>>::At) -> Next<Self> { let $me = self; match at { None => self.look($S { mark: None, count: 0 }, 0), Some(($s, $got)) => $next } }
    }
} }
listing_node!(Watched, Watching, watching, Runs, [("every", Shape::Num)], |j| field(j, "every"), |me, s, got| match got {
    // the new mark and the new runs are one commit; a failed poll keeps the mark; the first poll starts nothing
    Ok(f) => { let new = if s.mark.is_some() { f.items } else { vec![] }; Ok(me.look(Watching { count: s.count + new.len() as u64, mark: Some(f.mark) }, me.every.into())?.rows(new)) }
    Err(_) => me.look(s, me.every.into()),
});
listing_node!(AllPages, Paging, paging, Items, [], |_| Ok(0), |me, s, got| {
    let f = got?;
    let count = s.count + f.items.len() as u64;
    let next = if f.more { me.look(Paging { count, mark: Some(f.mark) }, 0)? } else { done(Items { count, _e: PhantomData })? };
    Ok(next.rows(f.items))                                      // every page is one commit: its items and the next mark
});

// ───────── the plugin ─────────
#[derive(Default)]
pub struct Plugin { pub nodes: Vec<Box<dyn AnyNode>>, pub connections: Vec<(&'static str, &'static str)>, pub signs: Vec<(&'static str, &'static str, &'static [&'static str])> }
impl Plugin {
    pub fn node<N: Node>(mut self) -> Self { self.nodes.push(Box::new(Of::<N>(PhantomData))); self }
    pub fn transform<T: Transform>(self) -> Self { self.node::<Pure<T>>() }
    pub fn operation<O: Operation>(self) -> Self { self.node::<Just<O>>() }
    pub fn steps<L: Steps>(self) -> Self { const { assert!(!<L::Stops as Stops<L>>::UNDOES, "a line has no cancel: a stop with an undo needs `impl Node`") } self.node::<InOrder<L>>() }
    pub fn watch<L: Listing>(self) -> Self { self.node::<Watched<L>>() }
    pub fn list<L: Listing>(self) -> Self { self.node::<AllPages<L>>() }
    pub fn resource<R: Resource>(mut self) -> Self { self.connections.push((R::KEY, R::Wire::KEY)); self }
    pub fn credential<W: Wire, C: Signs<W>>(mut self) -> Self { self.signs.push((C::KEY, W::KEY, C::HOSTS)); self }
}
