//! The durable store of the prototype. Everybody else sees it only through a `Space`, which belongs to one tenant and one lease. `nebula-storage`.
use crate::{Fault, gate::Class, json::{Json, digest}, record::Call};
use std::{collections::BTreeMap, sync::{Arc, Mutex}};

/// One request. `line` is for people. `ask` is the request itself (`op`, version `v`): kept while its row is open and not a moment longer, and never with a secret in it.
#[derive(Clone, Debug, PartialEq)]
pub struct Act { pub line: String, pub digest: String, pub op: String, pub v: u32, pub ask: Option<Json> }
/// A longer request, or answer to a question, is kept as a digest only.
pub const KEEP: usize = 64 * 1024;
impl Act {
    pub fn of(line: String, home: &str, op: &str, v: u32, ask: Json) -> Self { let t = ask.to_string(); Self { digest: digest(&format!("{home}\n{op}\n{t}")), line, op: op.into(), v, ask: (!ask.has_secret() && t.len() <= KEEP).then_some(ask) } }
    fn closed(self) -> Self { Self { ask: None, ..self } }
}
/// `on`, `to`: the connection and where it led. `reply` lies whole and under the seal: a better build can read it, and no person can. `Left`: a person said "go on without knowing".
#[derive(Clone, Debug, PartialEq)]
pub enum LedgerRow { Maybe { act: Act, class: Class, on: String, to: String, at: i64 }, Done { act: Act, reply: Json }, Refused { act: Act, why: Fault }, Left { act: Act } }
impl LedgerRow {
    pub fn done(act: Act, reply: &Json) -> Self { Self::Done { act: act.closed(), reply: reply.sealed() } }
    pub fn refused(act: Act, why: Fault) -> Self { Self::Refused { act: act.closed(), why } }
    pub fn left(act: Act) -> Self { Self::Left { act: act.closed() } }
    pub fn act(&self) -> &Act { match self { Self::Maybe { act, .. } | Self::Done { act, .. } | Self::Refused { act, .. } | Self::Left { act } => act } }
}
/// Survives a restart: saved connections, the operation ledger, the journal.
#[derive(Default)]
pub struct Store { /** files, by tenant and digest: the journal holds only what points at them */ pub blobs: Mutex<BTreeMap<String, Vec<u8>>>, pub connections: Mutex<BTreeMap<String, Call>>, pub ledger: Mutex<BTreeMap<String, LedgerRow>>, pub journal: Mutex<BTreeMap<String, Json>>, pub crash: Mutex<Option<(&'static str, u32)>>, pub commits: Mutex<u32>, pub lease: Mutex<u64> }
impl Store { pub fn crash_at(&self, point: &'static str) { self.crash_at_nth(point, 1) } pub fn crash_at_nth(&self, point: &'static str, n: u32) { *self.crash.lock().unwrap() = Some((point, n)) } }

/// The rows of one tenant. There is no way to name a row without one.
#[derive(Clone)]
pub struct Space { store: Arc<Store>, pub tenant: String, pub(crate) lease: u64 }
impl Space {
    pub fn of(store: Arc<Store>, tenant: &str) -> Self { let lease = *store.lease.lock().unwrap(); Self { store, tenant: tenant.into(), lease } }
    /// Another worker takes over: what the old one still wants to begin or to finish is refused. Main has this number for every lease (`storage-port/src/ids.rs`).
    pub fn take_over(&mut self) { let mut l = self.store.lease.lock().unwrap(); *l += 1; self.lease = *l }
    pub fn fenced(&self) -> Result<(), Fault> { if *self.store.lease.lock().unwrap() == self.lease { Ok(()) } else { Err(Fault::Closed("another worker has taken this over".into())) } }
    fn k(&self, k: &str) -> String { format!("{}|{k}", self.tenant) }
    /// The key that leaves the house: two tenants with a run of the same name are two at the provider, too.
    pub fn outside(&self, k: &str) -> String { digest(&self.k(k)) }
    pub fn die(&self, point: &'static str) -> Result<(), Fault> { let mut c = self.store.crash.lock().unwrap(); match &mut *c { Some((p, n)) if *p == point => { *n -= 1; if *n == 0 { *c = None; return Err(Fault::Crash) } Ok(()) } _ => Ok(()) } }
    pub fn kept(&self, k: &str) -> Option<Json> { self.store.journal.lock().unwrap().get(&self.k(k)).cloned() }
    pub fn blob(&self, digest: &str) -> Option<Vec<u8>> { self.store.blobs.lock().unwrap().get(&self.k(digest)).cloned() }
    pub fn keep_blob(&self, digest: &str, bytes: Vec<u8>) { self.store.blobs.lock().unwrap().entry(self.k(digest)).or_insert(bytes); }
    pub fn has(&self, k: &str) -> bool { self.store.journal.lock().unwrap().contains_key(&self.k(k)) }
    /// One commit.
    pub fn commit(&self, all: Vec<(String, Json)>) { *self.store.commits.lock().unwrap() += 1; let mut j = self.store.journal.lock().unwrap(); for (k, v) in all { j.insert(self.k(&k), v); } }
    pub fn keep(&self, k: &str, v: Json) { self.commit(vec![(k.into(), v)]) }
    pub fn drop_one(&self, k: &str) { self.store.journal.lock().unwrap().remove(&self.k(k)); }
    pub fn forget(&self, under: &str) { let p = self.k(under); self.store.journal.lock().unwrap().retain(|k, _| !k.starts_with(&p)) }
    pub fn keys(&self, under: &str) -> Vec<String> { let p = self.k(under); let cut = self.tenant.len() + 1; self.store.journal.lock().unwrap().keys().filter(|k| k.starts_with(&p)).map(|k| k[cut..].to_string()).collect() }
    pub fn row(&self, k: &str) -> Option<LedgerRow> { self.store.ledger.lock().unwrap().get(&self.k(k)).cloned() }
    pub fn rows(&self, under: &str) -> Vec<(String, LedgerRow)> { let p = self.k(under); let cut = self.tenant.len() + 1; self.store.ledger.lock().unwrap().iter().filter(|(k, _)| k.starts_with(&p)).map(|(k, r)| (k[cut..].to_string(), r.clone())).collect() }
    /// The row and everything the body had read before it: one commit.
    pub fn begin(&self, k: &str, row: LedgerRow, reads: Vec<(String, Json)>) { self.commit(reads); self.store.ledger.lock().unwrap().insert(self.k(k), row); }
    pub fn set_row(&self, k: &str, row: Option<LedgerRow>) { let mut l = self.store.ledger.lock().unwrap(); match row { Some(r) => l.insert(self.k(k), r), None => l.remove(&self.k(k)) }; }
    pub fn connection(&self, id: &str) -> Option<Call> { self.store.connections.lock().unwrap().get(&self.k(id)).cloned() }
    pub fn save(&self, id: &str, call: Call) { self.store.connections.lock().unwrap().insert(self.k(id), call); }
    pub fn connections(&self) -> Vec<(String, Call)> { let p = self.k(""); self.store.connections.lock().unwrap().iter().filter(|(k, _)| k.starts_with(&p)).map(|(k, c)| (k[p.len()..].to_string(), c.clone())).collect() }
}
