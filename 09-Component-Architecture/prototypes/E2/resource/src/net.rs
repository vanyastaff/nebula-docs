//! A pretend network. Clients are built on it, and it asks for the pass, as today's `HttpTransport` would.
use crate::{Changes, Does, Inside, Json, Miss, lock};
use std::{collections::{BTreeMap, BTreeSet}, sync::{LazyLock, Mutex}};
type Server = Box<dyn FnMut(&str) -> String + Send>; type Hook = Box<dyn FnOnce() + Send>;
#[derive(Default)] struct Net { log: BTreeMap<String, Vec<String>>, crash: BTreeSet<String>, script: BTreeMap<String, Vec<String>>, server: BTreeMap<String, Server>, then: BTreeMap<String, Hook> }
static NET: LazyLock<Mutex<Net>> = LazyLock::new(Mutex::default);
/// For requests that only look.
pub fn look<D: Does>(_: &Inside<D>, host: &str, line: impl Into<String>) -> Result<Json, Miss> { wire(host, line) }
/// For requests that change something.
pub fn call<D: Changes>(_: &Inside<D>, host: &str, line: impl Into<String>) -> Result<Json, Miss> { wire(host, line) }
/// Without a pass: for credentials and streams, whose transports the prototype does not model.
pub fn wire(host: &str, line: impl Into<String>) -> Result<Json, Miss> {
    let mut n = lock(&NET); let line = line.into(); n.log.entry(host.into()).or_default().push(line.clone());
    if n.crash.remove(host) { return Err(Miss::Crash) }
    let said = match n.script.get_mut(host).filter(|s| !s.is_empty()).map(|s| s.remove(0)) { Some(s) => s, None => n.server.get_mut(host).map_or_else(|| "ok".into(), |f| f(&line)) };
    let hook = n.then.remove(host); drop(n); if let Some(h) = hook { h() }
    match said.split_once(' ') { _ if said == "crash" => Err(Miss::Crash), _ if said == "lost" => Err(Miss::Unknown("no answer".into())), _ if said == "unsent" => Err(Miss::NotSent("no route".into())), Some(("error", m)) => Err(Miss::Refused(m.into())), _ => Ok(said.into()) }
}
pub fn log(host: &str) -> Vec<String> { lock(&NET).log.get(host).cloned().unwrap_or_default() }
/// The effect happens, then the caller dies before it hears the answer.
pub fn crash_next(host: &str) { lock(&NET).crash.insert(host.into()); }
pub fn script(host: &str, answers: &[&str]) { lock(&NET).script.insert(host.into(), answers.iter().map(|s| (*s).into()).collect()); }
/// A provider with a memory of its own. It must not call back into `net`.
pub fn serve(host: &str, f: impl FnMut(&str) -> String + Send + 'static) { lock(&NET).server.insert(host.into(), Box::new(f)); }
/// Runs right after the next request was answered: something happens elsewhere while a body runs.
pub fn then(host: &str, f: impl FnOnce() + Send + 'static) { lock(&NET).then.insert(host.into(), Box::new(f)); }
