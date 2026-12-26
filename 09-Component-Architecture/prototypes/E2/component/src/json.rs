//! Stand-ins for serde_json, the error type and a runtime. The executor and `json!` follow proto/invent-foreign-src/json.rs.
use std::{collections::BTreeMap, fmt, future::Future, pin::{Pin, pin}, task::{Context, Poll, Waker}};
#[derive(Clone, Debug, PartialEq, Default)]
pub enum Json { #[default] Null, Bool(bool), Num(i64), Str(String), List(Vec<Json>), Map(BTreeMap<String, Json>) }
/// Two classes, and the line between them is the whole safety rule: `Bad` may become data (a failed item, an answer to a model), `Stop` never does.
#[derive(Clone, Debug, PartialEq)]
pub enum Fault { /** It did not work, and we know it. */ Bad(String), /** The engine takes over. A body that swallows it does not finish the node. */ Stop(Stop) }
#[derive(Clone, Debug, PartialEq)]
pub enum Stop {
    /** Sent, end unknown. `again`: a repeat under the same key is free, the next life does it. Otherwise a person decides. */ Unsettled { key: String, again: bool },
    /** It happened, the answer is kept, this build cannot read it. */ Unread { key: String, why: String },
    /** The credential was withdrawn. */ Revoked(String), /** Something at rest cannot be read by this build. */ Held(String), /** Cancelled: nothing new starts. */ Halted, /** The process died here (tests only). */ Crash }
impl From<Stop> for Fault { fn from(s: Stop) -> Self { Fault::Stop(s) } }
pub fn bad<T>(m: impl Into<String>) -> Result<T, Fault> { Err(Fault::Bad(m.into())) }
pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
impl Json {
    pub fn at(&self, place: &str) -> Option<&Json> {
        place.split('/').skip(1).try_fold(self, |j, k| match j { Json::Map(m) => m.get(k), Json::List(l) => l.get(k.parse::<usize>().ok()?), _ => None })
    }
    pub fn set(&mut self, place: &str, v: Json) -> bool {
        let Some((up, key)) = place.rsplit_once('/') else { return false };
        let mut here = self;
        for k in up.split('/').skip(1) {
            here = match here { Json::Map(m) => m.entry(k.into()).or_insert_with(|| Json::Map(BTreeMap::new())),
                Json::List(l) => match k.parse::<usize>().ok().and_then(|i| l.get_mut(i)) { Some(x) => x, None => return false }, _ => return false };
        }
        match here { Json::Map(m) => { m.insert(key.into(), v); true }, Json::List(l) => match key.parse::<usize>().ok().and_then(|i| l.get_mut(i)) { Some(x) => { *x = v; true }, None => false }, _ => false }
    }
    pub fn take(&mut self, place: &str) -> Option<Json> {
        let (up, key) = place.rsplit_once('/')?;
        let mut here = self;
        for k in up.split('/').skip(1) { here = match here { Json::Map(m) => m.get_mut(k)?, Json::List(l) => l.get_mut(k.parse::<usize>().ok()?)?, _ => return None } }
        if let Json::Map(m) = here { m.remove(key) } else { None }
    }
    pub fn text(&self) -> Option<&str> { if let Json::Str(s) = self { Some(s) } else { None } }
}
impl fmt::Display for Json {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Json::Null => f.write_str("null"), Json::Bool(b) => write!(f, "{b}"), Json::Num(n) => write!(f, "{n}"), Json::Str(s) => write!(f, "{s:?}"),
            Json::List(l) => { f.write_str("[")?; for (i, x) in l.iter().enumerate() { if i > 0 { f.write_str(",")? } write!(f, "{x}")? } f.write_str("]") }
            Json::Map(m) => { f.write_str("{")?; for (i, (k, x)) in m.iter().enumerate() { if i > 0 { f.write_str(",")? } write!(f, "{k:?}:{x}")? } f.write_str("}") }
        }
    }
}
impl From<&str> for Json { fn from(s: &str) -> Self { Json::Str(s.into()) } }
impl From<String> for Json { fn from(s: String) -> Self { Json::Str(s) } }
impl From<i64> for Json { fn from(n: i64) -> Self { Json::Num(n) } }
impl From<bool> for Json { fn from(b: bool) -> Self { Json::Bool(b) } }
#[macro_export] macro_rules! json {
    (null) => { $crate::Json::Null };
    ({ $($k:literal : $v:tt),* $(,)? }) => { $crate::Json::Map(<[(String, $crate::Json)]>::into_vec(Box::new([$(($k.to_string(), $crate::json!($v))),*])).into_iter().collect()) };
    ([ $($v:tt),* $(,)? ]) => { $crate::Json::List(vec![$($crate::json!($v)),*]) };
    ($e:expr) => { $crate::Json::from($e) };
}
pub fn wait<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f); let mut cx = Context::from_waker(Waker::noop());
    loop { if let Poll::Ready(v) = f.as_mut().poll(&mut cx) { return v } }
}
/// Runs futures side by side, results in order.
pub async fn all<T>(mut fs: Vec<BoxFut<'_, T>>) -> Vec<T> {
    let mut out: Vec<Option<T>> = fs.iter().map(|_| None).collect();
    std::future::poll_fn(move |cx| { let mut open = false;
        for (f, o) in fs.iter_mut().zip(&mut out) { if o.is_none() { match f.as_mut().poll(cx) { Poll::Ready(v) => *o = Some(v), Poll::Pending => open = true } } }
        if open { Poll::Pending } else { Poll::Ready(out.iter_mut().filter_map(Option::take).collect()) } }).await
}
/// How a request ended when there is no answer. `?` on anything else makes it `Unknown`: the lazy way is the safe way.
#[derive(Clone, Debug, PartialEq)] pub enum Miss { /** It never left this machine. */ NotSent(String), /** The other side said no. */ Refused(String), /** It may have happened. */ Unknown(String), #[doc(hidden)] Crash }
impl From<Fault> for Miss { fn from(f: Fault) -> Self { match f { Fault::Stop(Stop::Revoked(k)) => Self::NotSent(format!("`{k}` is revoked")), other => Self::Unknown(format!("{other:?}")) } } }
