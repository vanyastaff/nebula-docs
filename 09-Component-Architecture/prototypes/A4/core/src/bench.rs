//! `Bench`: a component without an engine. A `Step` cannot be made anywhere else outside the engine, so this stands behind the feature `testing`, which only `[dev-dependencies]` may switch on.
//! There is no ledger, no crash and no second life here: this tests what a component says and sends, and not what an engine makes of it.
use crate::*;
use std::{any::Any, collections::HashMap, marker::PhantomData, sync::{Arc, Mutex}};
type Call = Box<dyn Fn(Json) -> Result<Json> + Send + Sync>;
#[derive(Default)] struct Notes { sent: Mutex<Vec<(String, Json)>>, calls: Mutex<HashMap<String, Call>> }
#[derive(Clone, Default)] pub struct Bench(Arc<Notes>);
impl Bench {
    pub fn new() -> Bench { Bench::default() }
    fn cx(&self) -> Arc<CallCx> { CallCx::new("bench", Arc::new(self.clone()), &[]) }
    fn row(name: &str) -> Row { Row { call: "bench".into(), step: name.into() } }
    /// A connection that stands on this client.
    pub fn on<C: Connection>(&self, client: <C::Wire as Wire>::Client) -> On<C> { On { cell: Arc::new(Cell::new(Arc::new(Line { client: Arc::new(client), place: "bench".into() }))), id: <C as Component>::KEY.into(), cx: self.cx() } }
    pub fn login<S: Secret>(&self, secret: S) -> On<S> { On { cell: Arc::new(Cell::new(Arc::new(secret))), id: S::KEY.into(), cx: self.cx() } }
    pub fn step<E: Effect>(&self, name: &str) -> Step<E> { Step { row: Self::row(name), kind: PhantomData } }
    pub fn steps<E: Effect>(&self, name: &str) -> Steps<E> { Steps { row: Self::row(name), used: Mutex::default(), kind: PhantomData } }
    pub fn hold<X>(&self, name: &str) -> Hold<X> { Hold { row: Self::row(name), kind: PhantomData } }
    pub fn may_look<R: Bring>(&self) -> Look<R> { Look(PhantomData) }
    pub fn since<M: Form>(&self, mark: Option<M>) -> Since<M> { Since { mark } }
    pub fn person<F: Form>(&self, said: Option<F>, late: bool) -> AnswerAt<F> { AnswerAt { url: "https://bench.test/answer".into(), said, late } }
    pub fn door(&self) -> Door { Door { url: "https://bench.test/hook".into(), call: "bench".into() } }
    pub fn act<I: Form, O: Form>(&self, name: &str, f: impl Fn(I) -> O + Send + Sync + 'static) -> Act<I, O> { lock(&self.0.calls).insert(name.into(), Box::new(move |j| Ok(f(I::read(&j)?).write()))); Act { id: name.into(), call: Json::Null, host: Arc::new(self.clone()), kind: PhantomData } }
    /// Every write that left, with the name of its step, as data.
    pub fn sent(&self) -> Vec<(String, Json)> { lock(&self.0.sent).clone() }
    /// Waits for a component. Nothing here needs a runtime.
    pub fn run<T>(&self, f: impl Future<Output = T>) -> T { let mut f = std::pin::pin!(f); loop { if let std::task::Poll::Ready(v) = f.as_mut().poll(&mut std::task::Context::from_waker(std::task::Waker::noop())) { return v } } }
}
impl Host for Bench {
    fn open(&self, row: &Row, i: &Intent) -> Result<Opening> { if i.ask.any(&|j| matches!(j, Json::Clear(_))) { return Err(Fault::wrong(format!("step `{}`: a secret cannot stand in a request that is written down", row.step))) } lock(&self.0.sent).push((row.step.clone(), i.ask.clone())); Ok(Opening::Go { key: format!("key-of-{}", row.step), stored: None }) }
    fn settle(&self, _: &Row, _: Ended) -> Result<()> { Ok(()) }
    fn seen(&self, _: &str) -> Option<Json> { None }
    fn see(&self, _: &str, _: Json) -> Result<()> { Ok(()) }
    fn live(&self, id: &str, _: &'static str) -> Result<Arc<dyn Any + Send + Sync>> { Err(Fault::wrong(format!("there is no `{id}` on the bench"))) }
    fn may(&self, _: &str, _: Option<&str>) -> Result<()> { Ok(()) }
    fn keep(&self, _: &str, _: &str, _: Option<Opened>) -> Result<()> { Ok(()) }
    fn tool_card(&self, _: &Json) -> Result<(String, Vec<(String, String)>)> { Err(Fault::wrong("no tools on the bench")) }
    fn run(&self, id: String, _: Json, input: Json) -> BoxFut<'static, Result<Json>> { let out = lock(&self.0.calls).get(&id).map_or_else(|| Err(Fault::wrong(format!("no call `{id}`"))), |f| f(input)); Box::pin(async move { out }) }
    fn bytes(&self, _: &str, _: u64, into: &mut [u8]) -> Result<usize> { into.fill(7); Ok(into.len()) }
    fn ink(&self, file: Option<&str>, _: &[u8]) -> Result<String> { Ok(file.unwrap_or("f").to_owned()) }
    fn show(&self, _: &str, _: &str) {}
    fn hidden(&self, _: &str, name: &str, _: &str) -> Result<String> { Ok(format!("secret behind {name}")) }
}
