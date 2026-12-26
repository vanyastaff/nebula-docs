//! A small honest engine: a disk that survives, a process that can die at a named point, one driver per kind.
//! Not here: leases, retries by policy, real sockets, real timers (the clock is a number on the disk).
mod check; mod life;
pub use check::*;
use nb_core::*;
use std::{any::Any, collections::{BTreeMap, BTreeSet, HashMap}, sync::{Arc, Mutex, MutexGuard, atomic::{AtomicBool, AtomicU64, Ordering::SeqCst}}};

#[derive(Default, Clone)] pub struct Registry { verbs: BTreeMap<String, Entry>, things: BTreeMap<&'static str, Thing>, was: BTreeMap<&'static str, String> }
impl Registry {
    pub fn plug(self, p: Plugin) -> Self { self.try_plug(p).unwrap_or_else(|l| panic!("{}", l.join("; "))) }
    /// Admission: published names, upgrades and keys are compared before any document is read.
    pub fn try_plug(mut self, p: Plugin) -> std::result::Result<Self, Vec<String>> {
        let bad = p.check(); if !bad.is_empty() { return Err(bad) }
        for (now, m) in p.verbs.iter().flat_map(|l| l.iter()).map(|e| (format!("{}/{}", p.key, e.def.key), e.def.metadata)).chain(p.things.iter().map(|t| (t.def.key.to_owned(), t.def.metadata))) { for w in m.was { assert!(self.was.insert(w, now.clone()).is_none(), "two components were `{w}`") } }
        for e in p.verbs.iter().flat_map(|l| l.iter()) { assert!(self.verbs.insert(format!("{}/{}", p.key, e.def.key), *e).is_none(), "two verbs with one key") }
        for t in p.things { assert!(self.things.insert(t.def.key, *t).is_none(), "two things with one key") }
        Ok(self)
    }
    /// What `use` means in this build: a component keeps its records when it gets another name.
    pub fn key(&self, r: &Json) -> String { let k = r.get("use").as_str().unwrap_or("?"); self.was.get(k).cloned().unwrap_or_else(|| k.to_owned()) }
    pub fn verb(&self, r: &Json) -> Result<&Entry> { let k = self.key(r); self.verbs.get(&k).ok_or_else(|| Fault::new(Why::Held, format!("no verb `{k}` in this build"))) }
    pub fn thing(&self, r: &Json) -> Result<&Thing> { let k = self.key(r); self.things.get(k.as_str()).ok_or_else(|| Fault::new(Why::Held, format!("no `{k}` in this build"))) }
}
#[derive(Debug, Clone, PartialEq)] pub enum RowState { Maybe, Done(Json), Refused(Fault) }
/// What a person says about a row after looking at the other side.
#[derive(Debug, Clone)] pub enum Decide { /** it never arrived, or it may be tried again */ Again, /** it happened, and this is the answer */ Happened(Json) }
#[derive(Debug, Clone, PartialEq)] pub enum Die { BeforeSend(&'static str), BeforeSettle(&'static str), AfterSettle(&'static str), BeforeCommit, BeforeAck }
pub enum File { Bytes(Vec<u8>), /** a file that long, made of nothing */ Long(u64) }
/// All rows of **one tenant**. In Nebula: one database, and `(org, workspace)` is the first column of every key.
#[derive(Default)] pub struct Saved {
    pub rows: BTreeMap<Row, (Intent, RowState)>, /** when a row was opened */ pub born: BTreeMap<Row, u64>, /** sub-workflows, by name */ pub flows: BTreeMap<String, Json>, pub reads: BTreeMap<String, Json>, pub done: BTreeMap<String, Json>, pub ports: BTreeMap<String, &'static str>, pub turns: BTreeMap<String, Json>,
    /// Each call that began, with its record as it was filled then: `{use, v, data, sources, steps}`. The workflow is not asked again.
    pub begun: BTreeMap<String, Json>,
    /// Calls that ended without a result, and why. They are never driven again.
    pub over: BTreeMap<String, Fault>,
    /// What is open outside, by the call that owns it (`call` or `call#hold`), with the request that ends it.
    pub book: BTreeMap<String, Opened>,
    /// Acks that belong to committed runs and were not sent yet.
    pub acks: BTreeMap<String, Opened>,
    /// Hooks whose letter said "look" and that were not read yet. Reads of a call since its last write: a wake by the clock forgets them.
    pub looks: BTreeSet<String>, pub loose: BTreeSet<String>,
    /// Marks of triggers, with the record they belong to; how often a trigger was switched on.
    pub left: BTreeMap<String, (Json, Json)>, pub activation: BTreeMap<String, u32>,
    pub doors: BTreeMap<String, String>, pub things: BTreeMap<String, Json>, pub starts: BTreeMap<String, Json>, pub outputs: BTreeMap<String, Json>, pub asked: BTreeMap<String, Json>, pub yes: BTreeMap<String, Json>,
    pub files: BTreeMap<String, File>, pub clock: u64, pub shown: Vec<(String, String)>, pub log: Vec<String>,
}
#[derive(Default, Clone)] pub struct Disk { tenant: String, saved: Arc<Mutex<Saved>> }
impl Disk {
    /// An engine works on the disk of one tenant. There is no function that takes a tenant, so there is none that can take the wrong one.
    pub fn of(tenant: &str) -> Disk { Disk { tenant: format!("{tenant}/"), saved: Arc::default() } }
    pub fn now(&self) -> MutexGuard<'_, Saved> { self.saved.lock().unwrap_or_else(std::sync::PoisonError::into_inner) }
}
#[derive(Debug, PartialEq)] pub enum State { Done(Json), Waiting(String) }
struct Up { live: Arc<dyn Live>, /** what `open` or `issue` looked at, and what that stands on */ looked: BTreeSet<String>, until: Option<u64> }
struct Process { disk: Disk, reg: Registry, live: Mutex<HashMap<String, Up>>, alive: AtomicBool, die: Mutex<Option<Die>>, closed: Mutex<HashMap<String, String>>, finishing: Mutex<BTreeSet<String>>, issue: AtomicU64 }
#[derive(Clone)] pub struct Engine(Arc<Process>);
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> { m.lock().unwrap_or_else(std::sync::PoisonError::into_inner) }
fn base(step: &str) -> &str { step.split('[').next().unwrap_or("") }

pub fn wait<T>(f: impl Future<Output = T>) -> T {
    let mut f = std::pin::pin!(f);
    loop { if let std::task::Poll::Ready(v) = f.as_mut().poll(&mut std::task::Context::from_waker(std::task::Waker::noop())) { return v } }
}
impl Process {
    fn alive(&self) -> Result<()> { if self.alive.load(SeqCst) { Ok(()) } else { Err(Fault::new(Why::Crash, "the process is gone")) } }
    fn point(&self, at: Die) -> Result<()> { if lock(&self.die).as_ref() == Some(&at) { self.alive.store(false, SeqCst) } self.alive() }
}
fn leak(s: &str) -> &'static str { Box::leak(s.to_owned().into_boxed_str()) }
/// `*.github.com` is every host below it, and not `evilgithub.com`.
fn goes(allowed: &str, host: &str) -> bool { allowed == host || allowed.strip_prefix('*').is_some_and(|end| end.starts_with('.') && host.len() > end.len() && host.ends_with(end)) }

impl Host for Engine {
    fn open(&self, row: &Row, i: &Intent) -> Result<Opening> {
        self.0.alive()?;
        // The answers of `issue` are secrets and its steps may be repeated: no row.
        if row.call.starts_with("make:") { return Ok(Opening::Go { key: format!("{}{}:{}", self.0.disk.tenant, row.call, row.step), stored: None }) }
        if i.ask.any(&|j| matches!(j, Json::Clear(_))) { return Err(Fault::wrong(format!("step `{}`: a secret cannot stand in a request that is written down", row.step))) }
        let place = format!("{}{}", i.place, self.revisions(&i.on)); let i = &Intent { place, ..i.clone() };
        let mut stored = None;
        {
            let finishing = lock(&self.0.finishing).contains(&row.call);
            let mut d = self.0.disk.now();
            if d.done.contains_key(&row.call) || d.over.contains_key(&row.call) { return Err(Fault::new(Why::Over, format!("the call is over; step `{}` was not sent", row.step))) }
            match d.rows.get(row) {
                None if finishing => return Err(Fault::new(Why::Over, format!("cancelled; step `{}` was not sent", row.step))),
                None => { d.rows.insert(row.clone(), (i.clone(), RowState::Maybe)); let now = d.clock; d.born.insert(row.clone(), now); let mine = format!("{}|", row.call); d.loose.retain(|l| !l.starts_with(&mine)); }
                Some((old, _)) if (&old.on, old.wire, old.class) != (&i.on, i.wire, i.class) => return Err(Fault::new(Why::Held, format!("step `{}` is recorded on `{}` as {:?}; nothing was sent", row.step, old.on, old.class))),
                Some((_, RowState::Done(a))) => return Ok(Opening::Known(a.clone())),
                Some((_, RowState::Refused(f))) => return Err(f.clone()),
                Some((old, RowState::Maybe)) if old.place != i.place => return Err(Fault::new(Why::Unknown, format!("step `{}` was sent to {} and would go to {} now; a person decides", row.step, old.place, i.place))),
                // Nobody may simply send it again. The service is asked, and a person only if the service cannot tell.
                Some((old, RowState::Maybe)) if i.class == Class::Write || old.good_for.is_some_and(|s| d.clock > d.born.get(row).copied().unwrap_or(0) + s) => return Ok(Opening::Find { key: format!("{}{}:{}", self.0.disk.tenant, row.call, row.step), ask: old.ask.clone(), cancelled: finishing,
                    why: if i.class == Class::Write { format!("step `{}` may have happened; a person decides", row.step) } else { format!("step `{}` may have happened, and the other side has forgotten its key by now; a person decides", row.step) } }),
                Some((old, RowState::Maybe)) => stored = Some(old.ask.clone()),
            }
        }
        self.0.point(Die::BeforeSend(leak(base(&row.step))))?;
        Ok(Opening::Go { key: format!("{}{}:{}", self.0.disk.tenant, row.call, row.step), stored })
    }
    fn settle(&self, row: &Row, end: Ended) -> Result<()> {
        self.0.alive()?;
        if row.call.starts_with("make:") { return Ok(()) }
        self.0.point(Die::BeforeSettle(leak(&row.step)))?;
        { let mut d = self.0.disk.now(); match end { Ended::NotSent => { d.rows.remove(row); } Ended::Done(a) => if let Some(r) = d.rows.get_mut(row) { r.1 = RowState::Done(a); r.0.ask = digest(&r.0.ask) }, Ended::Refused(f) => if let Some(r) = d.rows.get_mut(row) { r.1 = RowState::Refused(f); r.0.ask = digest(&r.0.ask) } } }
        self.0.point(Die::AfterSettle(leak(&row.step)))
    }
    fn seen(&self, label: &str) -> Option<Json> { self.0.disk.now().reads.get(label).cloned() }
    fn see(&self, label: &str, answer: Json) -> Result<()> { self.0.alive()?; let mut d = self.0.disk.now(); d.reads.insert(label.into(), answer); d.loose.insert(label.into()); Ok(()) }
    fn live(&self, id: &str, reach: &'static str) -> Result<Arc<dyn Any + Send + Sync>> {
        lock(&self.0.live).get(id).ok_or_else(|| Fault::wrong(format!("`{id}` was not opened")))?.live.cell(reach).ok_or_else(|| Fault::wrong(format!("`{id}` cannot `{reach}`")))
    }
    fn may(&self, id: &str, to: Option<&str>) -> Result<()> {
        if let Some(cause) = lock(&self.0.closed).get(id) { return Err(Fault::new(Why::Later, format!("`{cause}` was revoked; nothing was sent"))) }
        let Some(host) = to else { return Ok(()) };
        let all = self.hosts(id);
        if all.is_empty() || all.iter().any(|a| goes(a, host)) { Ok(()) } else { Err(Fault::new(Why::Refused, format!("`{id}` does not go to {host}"))) }
    }
    fn keep(&self, call: &str, name: &str, open: Option<Opened>) -> Result<()> { self.0.alive()?; let k = format!("{call}#{name}"); let mut d = self.0.disk.now(); match open { Some(o) => { d.book.insert(k, o); } None => { d.book.remove(&k); } } Ok(()) }
    fn tool_card(&self, call: &Json) -> Result<(String, Vec<(String, String)>)> {
        let card = self.0.reg.verb(call)?.def;
        Ok((card.metadata.doc.into(), holes(call).into_iter().map(|h| { let shape = match &h.at { Place::Data(at) => { let field = at.trim_start_matches('/').split('/').next().unwrap_or(""); card.inputs.iter().find(|a| a.name == field).map_or("?".into(), |a| format!("{:?}", a.spec)) }
            Place::Need { among, .. } => format!("one of {}", names(among)) }; (h.name, shape) }).collect()))
    }
    fn run(&self, id: String, call: Json, input: Json) -> BoxFut<'static, Result<Json>> {
        let me = self.clone();
        Box::pin(async move { match me.drive(&id, &fill(call, &input)?).await? { State::Done(j) => Ok(j), State::Waiting(w) => Err(Fault::new(Why::Later, w)) } })
    }
    fn bytes(&self, file: &str, at: u64, into: &mut [u8]) -> Result<usize> { match self.0.disk.now().files.get(file) { None => Err(Fault::new(Why::Refused, format!("no file `{file}`"))),
        Some(File::Long(len)) => { let n = len.saturating_sub(at).min(into.len() as u64) as usize; into[..n].fill(7); Ok(n) }
        Some(File::Bytes(b)) => { let from = b.get(at as usize..).unwrap_or(&[]); let n = from.len().min(into.len()); into[..n].copy_from_slice(&from[..n]); Ok(n) } } }
    fn ink(&self, file: Option<&str>, bytes: &[u8]) -> Result<String> { let mut d = self.0.disk.now(); let id = file.map_or_else(|| format!("f{}", d.files.len()), str::to_owned); if let File::Bytes(b) = d.files.entry(id.clone()).or_insert(File::Bytes(vec![])) { b.extend_from_slice(bytes) } Ok(id) }
    fn show(&self, call: &str, part: &str) { self.0.disk.now().shown.push((call.into(), part.into())) }
    fn hidden(&self, call: &str, name: &str, to: &str) -> Result<String> {
        if let Some((id, field)) = name.strip_prefix("of:").and_then(|n| n.rsplit_once('/')) {
            if !self.given_to(call).iter().any(|x| x == id) { return Err(Fault::new(Why::Refused, format!("`{id}` was not given to this call; its secret is not sent"))) }
            if self.hosts(id).is_empty() { return Err(Fault::new(Why::Refused, format!("`{id}` goes into a request only for hosts that its owner has named; it names none"))) }
            self.may(id, Some(to))?; return String::read(self.thing(id)?.get("data").get(field)) }
        name.strip_prefix("door:").filter(|c| call == *c || call.strip_prefix(*c).is_some_and(|r| r.starts_with('!'))).map(|c| self.door_key(c)).ok_or_else(|| Fault::new(Why::Refused, "no such secret was given to this call")) }
}
/// What stays of a request when its row is settled: enough to compare, nothing to read.
fn digest(ask: &Json) -> Json { Json::text(format!("sha256:{}", hex(&sha256(ask.to_string().as_bytes())))) }

/// Where an open place of a stored call is: in the data, or a need that is chosen by name among connections a person has bound.
pub enum Place { Data(String), Need { name: String, among: Json } }
pub struct Open1 { at: Place, name: String, take: String }
fn names(among: &Json) -> String { among.items().iter().filter_map(|m| m.get("name").as_str()).collect::<Vec<_>>().join(", ") }
pub fn holes(call: &Json) -> Vec<Open1> {
    call.get("sources").items().iter().filter_map(|s| { let at = s.get("path").as_str()?;
        let place = if s.get("kind").as_str() == Some("pick") { Place::Need { name: at.trim_start_matches('/').to_owned(), among: s.get("rows").clone() } } else { Place::Data(at.to_owned()) };
        Some(Open1 { at: place, name: s.get("hole").as_str()?.to_owned(), take: s.get("take").as_str().unwrap_or("").to_owned() }) }).collect()
}
fn unplug(call: &mut Json, at: &str, with: Option<Json>) { let mut l = call.get("sources").items().to_vec(); l.retain(|s| s.get("path").as_str() != Some(at)); l.extend(with); call.put("/sources", Json::List(l)) }
/// Puts the input into the holes. A key that is no hole is refused, and a connection is found by its name only: neither a model nor a row of data can reach what is pinned.
fn fill(mut call: Json, input: &Json) -> Result<Json> {
    let open = holes(&call);
    if let Json::Map(m) = input && let Some(k) = m.keys().find(|k| !open.iter().any(|h| h.name == **k)) { return Err(Fault::new(Why::Refused, format!("`{k}` is not open for input"))) }
    for h in open { let v = input.get(&h.name).at(&h.take).clone(); match h.at {
        Place::Data(at) => if input.get(&h.name) != &Json::Null { unplug(&mut call, &at, None); call.put(&format!("/data{at}"), v) },
        Place::Need { name, among } => { let one = match (v.as_str(), among.items()) { (None, [one]) => Some(one), (Some(n), l) => l.iter().find(|m| m.get("name").as_str() == Some(n)), _ => None };
            let id = one.and_then(|m| m.get("id").as_str()).ok_or_else(|| Fault::new(Why::Refused, format!("`{name}`: {v} is none of {}", names(&among))))?; let at = format!("/{name}"); unplug(&mut call, &at, Some(Json::map([("kind", Json::text("use")), ("path", Json::text(at.clone())), ("id", Json::text(id))]))) } } }
    Ok(call)
}

impl Engine {
    fn door_key(&self, call: &str) -> String { format!("secret-of-{}{call}", self.0.disk.tenant) }
    /// The owner's list comes before the one of the type.
    fn hosts(&self, id: &str) -> Vec<String> { let r = self.0.disk.now().things.get(id).cloned().unwrap_or_default(); let own: Vec<String> = r.get("hosts").items().iter().filter_map(|h| h.as_str().map(str::to_owned)).collect();
        if own.is_empty() { self.0.reg.thing(&r).map_or(vec![], |t| t.def.metadata.hosts.iter().map(|h| (*h).to_owned()).collect()) } else { own } }
    /// The ids that the document of a call names itself: the only secrets whose names mean anything in its requests.
    fn given_to(&self, call: &str) -> Vec<String> { let mut l = vec![]; let d = self.0.disk.now();
        if let Some(id) = call.strip_prefix("make:") { if let Some(r) = d.things.get(id.split('#').next().unwrap_or("")) { ids(r, false, &mut l) } return l }
        let mut c = call.split('!').next().unwrap_or(""); loop { if let Some(r) = d.begun.get(c) { ids(r, false, &mut l); return l } match c.rfind(['/', '#']) { Some(i) => c = &c[..i], None => return l } } }
    /// What proves the letters of an open hook.
    fn letter_key(&self, me: &str, by: &Json) -> Result<String> { Ok(match by { Json::Hidden(n) => { let (id, field) = n.strip_prefix("of:").and_then(|n| n.rsplit_once('/')).ok_or_else(|| Fault::wrong("no such secret"))?; self.may(id, None)?; let r = self.thing(id)?; match r.get("data").get(field) { Json::Clear(q) => q.open(Unseal).to_owned(), j => String::read(j)? } }
        Json::Clear(q) => q.open(Unseal).to_owned(), _ => self.door_key(me) }) }
    pub fn start(disk: &Disk, reg: Registry, die: Option<Die>) -> Engine { Engine(Arc::new(Process { disk: disk.clone(), reg, live: Mutex::default(), alive: AtomicBool::new(true), die: Mutex::new(die), closed: Mutex::default(), finishing: Mutex::default(), issue: AtomicU64::new(0) })) }
    pub fn disk(&self) -> &Disk { &self.0.disk }
    fn cx(&self, id: &str, args: &'static [Named]) -> Arc<CallCx> { CallCx::new(id, Arc::new(self.clone()), args) }

    // ── one driver per kind ──
    /// Drives a call as far as it goes now. After a crash, or when a wait is over, it is simply driven again.
    pub fn go(&self, id: &str, record: &Json) -> Result<State> { wait(self.drive(id, record)) }
    fn args(&self, id: &str, e: &Entry, r: &Json, left: Json, got: Vec<Got>, door: Option<String>) -> Args { self.given(id, e, r, Given { left, got, door, ..Given::default() }) }
    fn given(&self, id: &str, e: &Entry, r: &Json, g: Given) -> Args { let now = self.0.disk.now().clock; Args::new(r.clone(), self.cx(id, e.def.inputs), e.def.inputs, Given { now, ..g }) }
    /// Puts the outputs of other nodes where `sources` says, in the call and in every call inside it. `data` is never searched for references.
    fn resolve(&self, r: &mut Json, scope: &str) {
        let mut l = vec![];
        for mut s in r.get("sources").items().to_vec() {
            if s.get("kind").as_str() == Some("value") && let (Some(at), Some(node)) = (s.get("path").as_str(), s.get("node").as_str()) {
                let v = { let d = self.0.disk.now(); d.outputs.get(node).or_else(|| d.done.get(&format!("{scope}/{node}"))).cloned().unwrap_or_default() }; r.put(&format!("/data{at}"), v.at(s.get("take").as_str().unwrap_or("")).clone()); continue }
            if s.get("call") != &Json::Null { let mut c = s.get("call").clone(); self.resolve(&mut c, scope); s.put("/call", c) }
            let mut rows = s.get("rows").items().to_vec(); for m in &mut rows { if m.get("call") != &Json::Null { let mut c = m.get("call").clone(); self.resolve(&mut c, scope); m.put("/call", c) } } if !rows.is_empty() { s.put("/rows", Json::List(rows)) }
            l.push(s) }
        r.put("/sources", Json::List(l));
    }
    /// A sub-workflow is called like a verb: `"use": "flow/orders"` (N11).
    pub(crate) fn flow(&self, r: &Json) -> Option<Json> { self.0.disk.now().flows.get(r.get("use").as_str()?.strip_prefix("flow/")?).cloned() }
    /// The call's own copy of its document: filled once, at the first start. A flow is frozen with its nodes.
    fn begin(&self, id: &str, record: &Json) -> Result<Json> {
        if let Some(r) = self.0.disk.now().begun.get(id) { return Ok(r.clone()) }
        if let Some(w) = check::twice(record).into_iter().next() { return Err(Fault::wrong(w)) }
        let mut r = record.clone(); self.resolve(&mut r, id.rsplit_once('/').map_or("", |x| x.0));
        if let Some(f) = self.flow(record) { r.put("/nodes", f.get("nodes").clone()); r.put("/gives", f.get("gives").clone()) } else { r.put("/steps", steps(self.0.reg.verb(record)?.def.inputs)) }
        self.0.disk.now().begun.insert(id.into(), r.clone()); Ok(r)
    }
    /// Nodes in their order; a node whose `when` did not happen is left out, and gives null to a node that joins the ways (merge).
    async fn nodes(&self, id: &str, r: &Json) -> Result<State> {
        self.0.disk.now().done.insert(format!("{id}/in"), r.get("data").clone());
        for n in r.get("nodes").items() { let me = format!("{id}/{}", n.get("id").as_str().unwrap_or("?")); let w = n.get("when");
            if w != &Json::Null { let from = format!("{id}/{}", w.get("node").as_str().unwrap_or("?")); let went = self.0.disk.now().ports.get(&from).is_some_and(|p| w.get("port").as_str() == Some(p)); if !went { continue } }
            if let State::Waiting(w) = self.drive(&me, n.get("call")).await? { return Ok(State::Waiting(w)) } }
        let out = self.0.disk.now().done.get(&format!("{id}/{}", r.get("gives").as_str().unwrap_or("?"))).cloned().unwrap_or_default(); self.finish(id, out).await
    }
    /// Writes of this call, and of what it called, that are finished: what a failure has to name.
    pub fn did(&self, id: &str) -> Vec<String> { let below = format!("{id}/"); self.0.disk.now().rows.iter().filter(|(r, s)| (r.call == id || r.call.starts_with(&below)) && matches!(s.1, RowState::Done(_)) && r.step != "(old)").map(|(r, _)| format!("{}{}", r.call.strip_prefix(&below).map_or(String::new(), |c| format!("{c}: ")), r.step)).collect() }
    /// A person has looked at the other side. Takes back any row that is open or refused, also the end of a job; the call goes on when it is driven again.
    pub fn decide(&self, call: &str, step: &str, said: Decide) -> bool { let mut d = self.0.disk.now(); let row = Row { call: call.into(), step: step.into() };
        if !matches!(d.rows.get(&row), Some((_, RowState::Maybe | RowState::Refused(_)))) { return false }
        match said { Decide::Again => { d.rows.remove(&row); d.born.remove(&row); } Decide::Happened(a) => if let Some(r) = d.rows.get_mut(&row) { r.0.ask = digest(&r.0.ask); r.1 = RowState::Done(a) } }
        d.over.remove(call); d.log.push(format!("a person decided {call} {step}")); true }
    /// Revisions that a person gave to a connection and to everything below it. "This is another account" raises one, and an open write does not follow.
    fn revisions(&self, id: &str) -> String { let d = self.below(id); let mut all: Vec<String> = d.into_iter().collect(); all.push(id.into()); let k = self.0.disk.now(); all.iter().filter_map(|x| { let v = k.things.get(x)?.get("rev"); (v != &Json::Null).then(|| format!(" {x}:{v}")) }).collect() }
    /// The addresses of all connections a call will use, for the person who says yes.
    async fn goes(&self, call: &Json) -> Result<Json> { let mut l = vec![]; ids(call, true, &mut l); let mut m = BTreeMap::new(); for id in l { self.open_one(&id).await?; let at = lock(&self.0.live).get(&id).map(|u| u.live.place()).unwrap_or_default(); m.insert(id.clone(), Json::text(format!("{at}{}", self.revisions(&id)))); } Ok(Json::Map(m)) }
    pub fn drive<'a>(&'a self, id: &'a str, record: &'a Json) -> BoxFut<'a, Result<State>> { Box::pin(async move {
        self.0.alive()?;
        { let d = self.0.disk.now(); if let Some(j) = d.done.get(id) { return Ok(State::Done(j.clone())) } if let Some(f) = d.over.get(id) { return Err(f.clone()) } }
        self.begin(id, record)?;
        if let Verdict::Held(why) = self.judge(id) { return Err(Fault::new(Why::Held, why.join("; "))) }                      // before anything is sent
        let r = self.begin(id, record)?;
        if r.get("nodes") != &Json::Null { let end = self.nodes(id, &r).await; if let Err(f) = &end && matches!(f.why, Why::Wrong | Why::Refused | Why::Gone | Why::Unread) { self.0.disk.now().over.insert(id.into(), f.clone()); } return end }
        let e = *self.0.reg.verb(&r)?;
        self.bind(&r).await?;
        let end = self.kind(id, &e, &r).await;
        // An answer that cannot be read after a write that must not be repeated: never data, and never a second try. The answer is in the row; a build that reads it goes on.
        let end = match end { Err(f) if matches!(f.why, Why::Wrong | Why::Refused | Why::Gone | Why::Unread) => { let did = self.did(id); let hard = self.0.disk.now().rows.iter().any(|(r, s)| r.call == id && matches!(s.1, RowState::Done(_)) && s.0.class != Class::Again && r.step != "(old)");
            if f.why == Why::Unread && hard { return Err(Fault::new(Why::Held, format!("`{}` was done, and this build cannot read what it said: {}", did.join("`, `"), f.text))) }
            Err(if did.is_empty() || f.text.contains("; already done: ") { f } else { Fault::new(f.why, format!("{}; already done: {}", f.text, did.join(", "))) }) } end => end };
        match &end {                                                                                                         // the call has failed for good: what it left open is ended
            Err(f) if matches!(f.why, Why::Wrong | Why::Refused | Why::Gone | Why::Unread) => { self.close(id).await?; self.0.disk.now().over.insert(id.into(), f.clone()); }
            _ => {} }
        end
    }) }
    async fn kind(&self, id: &str, e: &Entry, r: &Json) -> Result<State> {
        let finishing = lock(&self.0.finishing).contains(id);
        match e.def.kind {
            Kind::Job { check, tidy, .. } => {
                let (open, over) = { let d = self.0.disk.now(); (d.book.get(id).cloned(), d.turns.get(id).cloned().unwrap_or_default()) };
                if let Some(ticket) = open {
                    let end = if over == Json::Null { self.open_one(&ticket.on).await?; check(self.cx(&format!("{id}!look"), &[]), ticket).await? } else if let Some(w) = over.get("died").as_str() { Progress::Died(w.into()) } else { Progress::Ended(over.get("ended").clone()) };
                    // The result is stored before the end is sent: afterwards nobody could read it again. `finish` and `close` send the end of everything that still stands in the book.
                    let keep = |k: &str, j: Json| { let mut d = self.0.disk.now(); if tidy { d.turns.insert(id.into(), Json::map([(k, j)])); } else { d.book.remove(id); } };
                    return match end { Progress::Going { again_in } => Ok(State::Waiting(format!("look again in {again_in} s"))),
                        Progress::Ended(j) => { keep("ended", j.clone()); self.0.point(Die::BeforeCommit)?; self.finish(id, j).await }
                        Progress::Died(w) => { keep("died", Json::text(w.clone())); self.close(id).await?; Err(Fault::new(Why::Refused, w)) } } }
            }
            Kind::Question => { let url = self.door(id);
                if self.0.disk.now().asked.contains_key(id) { return Ok(State::Waiting("an answer".into())) }
                (e.call)(self.args(id, e, r, Json::Null, vec![], Some(url))).await?; self.certain(id)?; self.0.disk.now().asked.insert(id.into(), Json::Null); return Ok(State::Waiting("an answer".into())) }
            // The same body before and after the answer. What it sent is not sent again: its steps have rows.
            Kind::Asks(_) => { let url = e.def.inputs.iter().any(|a| matches!(a.spec, Spec::Answer(_))).then(|| self.door(id)); let on_what = |t: Option<i64>| State::Waiting(match (&url, t) { (None, Some(t)) => format!("second {t}"), _ => "an answer".into() });
                let mut row = self.0.disk.now().turns.get(id).cloned().unwrap_or_default();
                if row.get("open") == &Json::Bool(true) && row.get("said") == &Json::Null { let mut d = self.0.disk.now(); match *row.get("until") {
                    // The clock wakes it. What a write stood on stays; what was read since the last write is forgotten in the same commit, so a crash later in this round changes nothing.
                    Json::Num(t) if d.clock >= t as u64 => { row.put("/late", Json::Bool(true)); row.put("/open", Json::Bool(false)); let mine = format!("{id}|"); let old: Vec<String> = d.loose.iter().filter(|l| l.starts_with(&mine)).cloned().collect(); for l in old { d.loose.remove(&l); d.reads.remove(&l); } d.turns.insert(id.into(), row.clone()); }
                    ref t => return Ok(on_what(if let Json::Num(t) = t { Some(*t) } else { None })) } }
                let late = row.get("late") == &Json::Bool(true); self.0.disk.now().turns.insert(id.into(), row.clone());                                  // from here on an answer comes too late
                let done = || { let d = self.0.disk.now(); let mine = format!("{id}|"); (d.rows.keys().filter(|r| r.call == id).count(), d.reads.keys().filter(|k| k.starts_with(&mine)).count()) };
                let before = done();
                let said = (e.call)(self.given(id, e, r, Given { door: url.clone(), said: row.get("said").clone(), late, ..Given::default() })).await?; self.certain(id)?; self.0.alive()?;
                return match said { Settled::Value(j) => self.finish(id, j).await,
                    Settled::Until(_) if late && done() == before => Err(Fault::wrong("woken by the clock, it read nothing new and sent nothing new, and would sleep for ever. A loop that writes in every round is a `Turn` with `sleep`")),
                    Settled::Until(t) => { let n = u32::read(row.get("wakes")).unwrap_or(0) + 1; let t = t.map(|t| t as i64); self.0.disk.now().turns.insert(id.into(), Json::map([("open", Json::Bool(true)), ("until", t.map_or(Json::Null, Json::Num)), ("wakes", n.write())])); Ok(on_what(t)) } Settled::Broken(f) => Err(f), other => Err(Fault::wrong(format!("{other:?} of a question"))) } }
            // Nobody knows what an old action writes. The whole call is one row; after a crash it is run again only if its author said it may be.
            Kind::Old { repeats, .. } => { let row = Row { call: id.into(), step: "(old)".into() }; let was = self.0.disk.now().rows.get(&row).cloned();
                match was { Some((_, RowState::Done(_))) => {} Some(_) if !repeats => return Err(Fault::new(Why::Unknown, "this action of the old contract may have done something; a person decides")), _ => { self.0.disk.now().rows.insert(row.clone(), (Intent { on: String::new(), wire: "old", class: if repeats { Class::Again } else { Class::Write }, ask: digest(r), place: String::new(), good_for: None }, RowState::Maybe)); } }
                self.0.point(Die::BeforeSend("(old)"))?;
                let said = (e.call)(self.args(id, e, r, Json::Null, vec![], None)).await; self.0.point(Die::BeforeSettle("(old)"))?; if let Some(x) = self.0.disk.now().rows.get_mut(&row) { x.1 = RowState::Done(Json::Null) }
                return match said? { Settled::Port(p, j) => { self.0.disk.now().ports.insert(id.into(), p); self.finish(id, j).await } Settled::Sleep(t) if self.0.disk.now().clock < t => Ok(State::Waiting(format!("second {t}"))), Settled::Sleep(_) => self.finish(id, Json::Null).await, Settled::Value(j) => self.finish(id, j).await, _ => Err(Fault::wrong("kind")) } }
            Kind::Page if !finishing => { loop {
                let so_far = self.0.disk.now().turns.get(id).cloned().unwrap_or_else(|| Json::map([("items", Json::List(vec![]))]));
                let Settled::Page { items, next } = (e.call)(self.args(&format!("{id}/p{}", so_far.get("state")), e, r, so_far.get("state").clone(), vec![], None)).await? else { return Err(Fault::wrong("kind")) };
                let mut all = so_far.get("items").items().to_vec(); all.extend(items);
                if next == Json::Null { return self.finish(id, Json::List(all)).await }
                self.0.disk.now().turns.insert(id.into(), Json::map([("items", Json::List(all)), ("state", next)]));      // checkpoint per page
            } }
            Kind::Turn if !finishing => return self.turns(id, e, r).await,
            Kind::Page | Kind::Turn => return Err(Fault::new(Why::Over, "cancelled")),
            _ => {}
        }
        let door = matches!(e.def.kind, Kind::Hook { .. }).then(|| format!("https://nebula.test/hook/{id}"));
        let said = (e.call)(self.args(id, e, r, Json::Null, vec![], door)).await?;
        self.certain(id)?; self.0.alive()?;
        match said {
            Settled::Value(j) => self.finish(id, j).await,
            Settled::Sleep(until) => if self.0.disk.now().clock >= until { self.finish(id, Json::Null).await } else { Ok(State::Waiting(format!("second {until}"))) },
            Settled::Port(p, j) => { self.0.disk.now().ports.insert(id.into(), p); self.finish(id, j).await }
            Settled::Ticket(o) => { self.0.disk.now().book.insert(id.into(), o); Ok(State::Waiting("the job".into())) }
            Settled::Hook(o) => { self.0.disk.now().book.insert(id.into(), o); Ok(State::Waiting("letters".into())) }
            Settled::Broken(f) => Err(Fault::new(Why::Held, format!("it is open over there, and the request that ends it is none: {}", f.text))),
            other => Err(Fault::wrong(format!("no driver for {other:?} here"))),
        }
    }
    /// A body that swallowed an unknown outcome does not get away with it.
    fn certain(&self, id: &str) -> Result<()> { if let Some((row, _)) = self.0.disk.now().rows.iter().find(|(r, s)| r.call == id && s.1 == RowState::Maybe) { return Err(Fault::new(Why::Unknown, format!("step `{}` may have happened; a person decides", row.step))) } Ok(()) }
    async fn finish(&self, id: &str, j: Json) -> Result<State> { self.0.alive()?; if j.any(&|j| matches!(j, Json::Hidden(_) | Json::Clear(_))) { return Err(Fault::wrong("a secret, or the name of one, cannot be a result")) } self.certain(id)?; self.close(id).await?; let mut d = self.0.disk.now(); d.done.insert(id.into(), j.clone()); d.reads.retain(|k, _| !k.starts_with(&format!("{id}|"))); Ok(State::Done(j)) }

    /// Agents and fan-outs. State and wishes are committed together, before any wish runs. Up to `at_once` wishes are open at a time, whatever kind they are:
    /// a job, a question, another agent. One that nobody can settle does not hold up the others, and never becomes an answer.
    async fn turns(&self, id: &str, e: &Entry, r: &Json) -> Result<State> { loop {
        let row = self.0.disk.now().turns.get(id).cloned();
        let n = row.as_ref().map_or(0, |r| u32::read(r.get("n")).unwrap_or(0));
        if let Some(Json::Num(t)) = row.as_ref().map(|r| r.get("until")) && self.0.disk.now().clock < *t as u64 { return Ok(State::Waiting(format!("second {t}"))) }
        let (mut got, mut open, mut stuck) = (vec![], vec![], None);
        if let Some(row) = &row {
            let width = u32::read(row.get("at_once")).unwrap_or(1).max(1) as usize;
            for (i, w) in row.get("wishes").items().iter().enumerate() {
                if open.len() >= width { break }
                let w = Wish::read(w)?;
                let tools: Vec<&Json> = r.get("sources").items().iter().filter(|s| s.get("kind").as_str() == Some("calls")).flat_map(|s| s.get("rows").items()).collect();
                let tool = tools.iter().find(|t| t.get("name").as_str() == Some(&w.tool)).or(if let ([one], "") = (&tools[..], &w.tool[..]) { Some(one) } else { None });
                let child = format!("{id}/{n}/{i}");                                                                         // the engine counts; `w.id` is only a label for the model
                let end = match tool { None => Err(Fault::new(Why::Refused, format!("no tool `{}`", w.tool))), Some(t) => match fill(t.get("call").clone(), &w.input) { Err(f) => Err(f), Ok(call) => {
                    // The yes belongs to this exact call (from Solved Warrants), not to the tool.
                    let begun = self.0.disk.now().begun.contains_key(&child);
                    let shown = if t.get("approve") == &Json::Null || begun { None } else { match self.goes(&call).await { Ok(g) => Some(Json::map([("call", call.clone()), ("goes", g)])), Err(f) => { stuck = Some(f); continue } } };
                    if let Some(shown) = shown && self.0.disk.now().yes.get(&child) != Some(&shown) { self.0.disk.now().asked.insert(child.clone(), shown); Ok(State::Waiting(format!("a yes for {child}"))) }
                    else { self.drive(&child, &call).await } } } };
                match end {
                    Ok(State::Waiting(w)) => open.push(w),
                    Ok(State::Done(j)) => got.push(Got { id: w.id, tool: w.tool, ok: Some(j), failed: None, did: vec![] }),
                    Err(f) if f.why == Why::Crash => return Err(f),
                    Err(f) if matches!(f.why, Why::Unknown | Why::Held | Why::Over) => stuck = Some(f),
                    Err(f) => got.push(Got { id: w.id, tool: w.tool, ok: None, failed: Some(f.text), did: self.did(&child) }),
                }
            }
        }
        if let Some(w) = open.first() { return Ok(State::Waiting(if open.len() == 1 { w.clone() } else { format!("{} open, first: {w}", open.len()) })) }
        if let Some(f) = stuck { return Err(f) }
        let left = row.as_ref().map_or(Json::Null, |r| r.get("state").clone());
        // Each turn is a call of its own, so its `Act` has a row of its own.
        match (e.call)(self.args(&format!("{id}/t{n}"), e, r, left, got, None)).await? {
            Settled::Ask { state, wishes, at_once, until } => { self.0.alive()?; self.0.disk.now().turns.insert(id.into(), Json::map([("n", Json::Num(i64::from(n) + 1)), ("state", state), ("at_once", at_once.write()), ("wishes", wishes.write()), ("until", until.write())])); self.0.point(Die::BeforeCommit)?; }
            Settled::Value(j) => return self.finish(id, j).await,
            other => return Err(Fault::wrong(format!("{other:?} in a turn"))),
        }
    } }
    /// N18. If the session can undo (a transaction), a dead scope is forgotten and done again. If it cannot (a browser), it is done again only when nothing in it was a `Write`.
    pub fn scope(&self, id: &str, open: &Json, inner: &[(&str, Json)]) -> Result<State> { wait(async {
        if let Some(j) = self.0.disk.now().done.get(id) { return Ok(State::Done(j.clone())) }
        self.bind(open).await?;
        let e = *self.0.reg.verb(open)?;
        let Settled::Open(session) = (e.call)(self.args(id, &e, open, Json::Null, vec![], None)).await? else { return Err(Fault::wrong("this verb opens nothing")) };
        for (n, r) in inner { let mut other = vec![]; ids(r, true, &mut other); if !other.is_empty() && self.0.reg.verb(r)?.def.inputs.iter().any(|a| matches!(a.spec, Spec::Step(_) | Spec::Steps(_))) { return Err(Fault::wrong(format!("`{n}` writes on {other:?}, which the scope cannot undo"))) } }
        let commit = Row { call: id.into(), step: "commit".into() };
        if self.0.disk.now().rows.contains_key(&commit) { return Err(Fault::new(Why::Unknown, "the commit may have happened; a person decides")) }
        let mine = format!("{id}/");
        if !session.undoes && let Some((r, _)) = self.0.disk.now().rows.iter().find(|(r, s)| r.call.starts_with(&mine) && s.0.class == Class::Write) { return Err(Fault::new(Why::Unknown, format!("`{}` of {} is not undone by a new session; a person decides", r.step, r.call))) }
        { let mut d = self.0.disk.now(); d.done.retain(|k, _| !k.starts_with(&mine)); d.begun.retain(|k, _| !k.starts_with(&mine)); d.over.retain(|k, _| !k.starts_with(&mine)); d.rows.retain(|k, _| !k.call.starts_with(&mine)); d.reads.retain(|k, _| !k.starts_with(&mine)); }
        lock(&self.0.live).insert(id.into(), Up { live: session.live, looked: BTreeSet::new(), until: None });
        for (n, r) in inner { match self.drive(&format!("{mine}{n}"), r).await { Ok(State::Done(_)) => {} Ok(State::Waiting(w)) => { let _ = (session.end)(false).await; return Err(Fault::wrong(format!("a scope cannot wait for {w}"))) } Err(f) => { if f.why != Why::Crash { let _ = (session.end)(false).await; } return Err(f) } } }
        if session.undoes { self.0.disk.now().rows.insert(commit.clone(), (Intent { on: id.into(), wire: "", class: Class::Write, ask: Json::text("commit"), place: String::new(), good_for: None }, RowState::Maybe)); }
        (session.end)(true).await.map_err(|m| Fault::new(Why::Unknown, format!("{m:?}")))?;
        self.0.disk.now().rows.remove(&commit);
        self.finish(id, Json::Null).await
    }) }
    /// A person says yes to one waiting call, as shown.
    pub fn yes(&self, child: &str) { let mut d = self.0.disk.now(); if let Some(c) = d.asked.get(child).cloned() { d.yes.insert(child.into(), c); } }
    /// The typed answer of a person or a callback: once, checked against the type in the signature, and not after a cancel.
    pub fn answer(&self, id: &str, said: Json) -> Result<State> {
        let r = { let d = self.0.disk.now(); if d.done.contains_key(id) || d.over.contains_key(id) { return Err(Fault::new(Why::Over, "this question is closed")) } d.begun.get(id).cloned().unwrap_or_default() };
        let card = self.0.reg.verb(&r)?.def; let (form, on) = if let Kind::Asks(f) = card.kind { (f, true) } else { (card.gives, false) };
        if on { let t = self.0.disk.now().turns.get(id).cloned().unwrap_or_default(); if t.get("open") != &Json::Bool(true) || t.get("late") == &Json::Bool(true) || t.get("said") != &Json::Null { return Err(Fault::new(Why::Over, "this question is closed")) } }
        if let Some(w) = strict(form, &said, "", &|_| false) { return Err(Fault::new(Why::Refused, format!("the answer does not fit the form: {w}"))) }
        if on { if let Some(t) = self.0.disk.now().turns.get_mut(id) { t.put("/said", said) } return self.go(id, &r) }
        wait(self.finish(id, said))
    }
    /// The address of an answer. Nobody can guess it, and whoever has it may answer once (N10: a program posts to it).
    fn door(&self, id: &str) -> String { let url = format!("https://nebula.test/answer/{}", &hex(&hmac(format!("key of {}", self.0.disk.tenant).as_bytes(), id.as_bytes()))[..40]); self.0.disk.now().doors.insert(id.into(), url.clone()); url }
    pub fn posted(&self, url: &str, body: &str) -> Result<State> { let id = self.0.disk.now().doors.iter().find(|(_, u)| *u == url).map(|(k, _)| k.clone()).ok_or_else(|| Fault::new(Why::Refused, "nothing is asked there"))?; self.answer(&id, Json::parse(body)?) }

    // ── triggers ──
    fn activated(&self, id: &str) -> String { format!("{id}@{}", self.0.disk.now().activation.get(id).copied().unwrap_or(0)) }
    /// Each time a trigger is switched on is a call of its own, with rows of its own.
    pub fn on(&self, id: &str, record: &Json) -> Result<State> {
        { let mut d = self.0.disk.now(); let n = d.activation.get(id).copied().unwrap_or(0); if n == 0 || d.over.contains_key(&format!("{id}@{n}")) { d.activation.insert(id.into(), n + 1); } }
        let me = self.activated(id); let was = self.0.disk.now().begun.get(&me).cloned();
        // Edited while it is on: registered anew with the new settings, and only then the old one is ended.
        if let Some(was) = was && self.0.disk.now().book.contains_key(&me) && check::of(&was) != check::of(&self.upgrade(record)?.0) { return self.anew(id, record) }
        self.go(&me, record)
    }
    fn anew(&self, id: &str, record: &Json) -> Result<State> {
        let (old, n) = (self.activated(id), self.0.disk.now().activation.get(id).copied().unwrap_or(0));
        self.0.disk.now().activation.insert(id.into(), n + 1);
        // what the old one has seen and nobody has read is read before it ends; the event ids tell what comes twice
        match self.go(&self.activated(id), record) { Ok(s) => { match wait(self.look(id, &old)) { Err(f) if !matches!(f.why, Why::Gone | Why::Wrong) => return Err(f), _ => {} } self.cancel(&old)?; Ok(s) } Err(f) => { if !matches!(f.why, Why::Unknown | Why::Crash) { self.0.disk.now().activation.insert(id.into(), n); } Err(f) } }
    }
    /// A clock tick for hooks that end by themselves (Google: 7 days): registered anew a day before, the old one ended afterwards. For a moment both are on, so one change can come twice: `once` tells them apart only if the service numbers its events the same on both. Twice is better than a gap.
    pub fn renew(&self) -> Result<Vec<String>> { let mut done = vec![];
        let missed: Vec<String> = self.0.disk.now().looks.iter().cloned().collect(); for me in missed { let id = me.rsplit_once('@').map_or(me.clone(), |x| x.0.into()); wait(self.look(&id, &me))?; } let all: Vec<(String, u32)> = self.0.disk.now().activation.iter().map(|(k, n)| (k.clone(), *n)).collect();
        for (id, n) in all { let me = format!("{id}@{n}"); let (r, o, clock) = { let d = self.0.disk.now(); let (Some(r), Some(o)) = (d.begun.get(&me).cloned(), d.book.get(&me).cloned()) else { continue }; (r, o, d.clock) };
            if let Kind::Hook { until, .. } = self.0.reg.verb(&r)?.def.kind && until(&o.thing)?.is_some_and(|t| clock + 86_400 >= t) { let mut r = r; r.cut("/steps"); self.anew(&id, &r)?; done.push(id) } } Ok(done) }
    pub fn off(&self, id: &str) -> Result<Vec<String>> { self.cancel(&self.activated(id)) }
    pub fn poll(&self, id: &str, record: &Json) -> Result<usize> { self.poll_at(id, "", record) }
    /// One tick of a poll trigger. The mark, the runs it starts and the ack that is to be sent are one commit; the ack goes out after it.
    /// Several seats of one trigger (one per worker) have a mark each and share the list of events that were seen.
    pub fn poll_at(&self, id: &str, seat: &str, record: &Json) -> Result<usize> { wait(async {
        // Edited while it is on: a new activation with the new settings. The old mark belongs to the old ones.
        let me = format!("{}{seat}", self.activated(id)); let was = self.0.disk.now().begun.get(&me).cloned();
        if let Some(was) = was && was.get("v") == record.get("v") && check::of(&was) != { let mut r = record.clone(); self.resolve(&mut r, ""); check::of(&r) } { let mut d = self.0.disk.now(); let n = d.activation.get(id).copied().unwrap_or(0); d.over.insert(format!("{id}@{n}{seat}"), Fault::new(Why::Over, "edited")); d.activation.insert(id.into(), n + 1); }
        let me = format!("{}{seat}", self.activated(id));
        let r = self.begin(&me, record)?;
        if let Verdict::Held(why) = self.judge(&me) { return Err(Fault::new(Why::Held, why.join("; "))) }
        let r = self.begin(&me, &r)?; let e = *self.0.reg.verb(&r)?;
        self.bind(&r).await?;
        self.ack(&me).await?;
        let of = check::of(&r);                                             // another mailbox: the old mark means nothing
        let (tick, left) = { let d = self.0.disk.now(); (d.turns.get(&me).and_then(|t| i64::read(t).ok()).unwrap_or(0), d.left.get(&format!("{id}{seat}")).filter(|l| l.1 == of).map(|l| l.0.clone()).unwrap_or_default()) };
        let Settled::Feed { events, mark, ack } = (e.call)(self.args(&format!("{me}/{tick}"), &e, &r, left, vec![], None)).await? else { return Err(Fault::wrong("this verb is no trigger")) };
        self.0.point(Die::BeforeCommit)?;
        let n = {
            let mut d = self.0.disk.now();
            if d.turns.get(&me).and_then(|t| i64::read(t).ok()).unwrap_or(0) != tick { return Err(Fault::new(Why::Later, "another process has done this tick")) }
            d.turns.insert(me.clone(), Json::Num(tick + 1)); d.left.insert(format!("{id}{seat}"), (mark, of)); if let Some(a) = ack { d.acks.insert(me.clone(), a); }
            starts(&mut d, id, events)
        };
        self.0.point(Die::BeforeAck)?;
        self.ack(&me).await?;
        Ok(n)
    }) }
    /// A refused ack is no loss: the service gives the events again, and they are known.
    async fn ack(&self, me: &str) -> Result<()> {
        let Some(a) = self.0.disk.now().acks.get(me).cloned() else { return Ok(()) };
        let n = self.0.disk.now().turns.get(me).cloned().unwrap_or_default();
        match self.put(&format!("{me}!ack{n}"), a).await { Ok(()) => {} Err(f) if matches!(f.why, Why::Refused | Why::Gone) => self.0.disk.now().log.push(format!("ack refused: {}", f.text)), Err(f) => return Err(f) }
        self.0.disk.now().acks.remove(me); Ok(())
    }
    pub fn letter(&self, id: &str, l: &Letter) -> Result<usize> { self.deliver(id, l).map(|a| a.started) }
    /// One letter: proved, read, its runs stored once for each event id. `say` goes back to the service as it is.
    pub fn deliver(&self, id: &str, l: &Letter) -> Result<Answered> {
        let me = self.activated(id);
        if let Verdict::Held(why) = self.judge(&me) { return Err(Fault::new(Why::Held, why.join("; "))) }
        let (r, open, now) = { let d = self.0.disk.now(); (d.begun.get(&me).cloned().unwrap_or_default(), d.book.get(&me).cloned().ok_or_else(|| Fault::wrong("not registered"))?, d.clock) };
        let Kind::Hook { hear, proof, look, .. } = self.0.reg.verb(&r)?.def.kind else { return Err(Fault::wrong("no hook")) };
        if !matches!(proof, Proof::Nobody(_)) && !proof.holds(&self.letter_key(&me, &open.by)?, l, now) { return Err(Fault::new(Why::Refused, "nobody has proved this letter; it starts nothing")) }
        let started = match hear(&open.thing, l)? { Heard::Events(ev) => starts(&mut self.0.disk.now(), id, ev.iter().map(|e| (e.get("once").as_str().unwrap_or("").to_owned(), e.get("event").clone())).collect()),
            Heard::Say(say) => return Ok(Answered { started: 0, say: Some(say) }), Heard::Nothing => 0,
            Heard::Look if look.is_none() => return Err(Fault::wrong("this letter says `Look`, and the hook hands back no `Watch`")),
            // Written down first: the service is told that the letter has come, and a read that fails now is done at the next tick.
            Heard::Look => { self.0.disk.now().looks.insert(me.clone()); match wait(self.look(id, &me)) { Err(f) if f.why != Why::Crash => { self.0.disk.now().log.push(format!("{id}: will look again: {}", f.text)); 0 } n => n? } } };
        Ok(Answered { started, say: None })
    }
    /// What a hook only hinted at, read from the mark of this registration. Runs and mark are one commit, as in a poll.
    async fn look(&self, id: &str, me: &str) -> Result<usize> {
        let (r, open) = { let d = self.0.disk.now(); (d.begun.get(me).cloned().unwrap_or_default(), d.book.get(me).cloned()) };
        let (Kind::Hook { look: Some(look), .. }, Some(open)) = (self.0.reg.verb(&r)?.def.kind, open) else { self.0.disk.now().looks.remove(me); return Err(Fault::wrong("nothing to look at")) };
        self.open_one(&open.on).await?;
        let mark = || self.0.disk.now().left.get(me).map(|l| l.0.clone()).unwrap_or_default(); let old = mark();
        let Settled::Feed { events, mark: new, ack } = look(self.cx(&format!("{me}!look"), &[]), open, old.clone()).await? else { return Err(Fault::wrong("kind")) };
        self.0.point(Die::BeforeCommit)?;
        if mark() != old { return Err(Fault::new(Why::Later, "another letter has read this")) }
        let n = { let mut d = self.0.disk.now(); d.left.insert(me.into(), (new, Json::Null)); d.looks.remove(me); if let Some(a) = ack { d.acks.insert(me.into(), a); } starts(&mut d, id, events) };
        self.ack(me).await?; Ok(n)
    }

    // ── the end ──
    /// Sends a request that was written down earlier: the end of a job, an ack. No code of the verb runs; the wire is enough.
    async fn put(&self, call: &str, o: Opened) -> Result<()> {
        if o.end == Json::Null { return Ok(()) }                                    // nobody was told, so nothing ends
        self.open_one(&o.on).await?;
        let r = self.thing(&o.on)?;
        let put = self.0.reg.thing(&r)?.put.ok_or_else(|| Fault::wrong("nothing can be sent there"))?;
        put(self.cx(call, &[]), o).await
    }
    /// Ends what this call has left open, the last first, and only then takes it out of the book.
    async fn close(&self, id: &str) -> Result<Vec<String>> {
        let mine: Vec<(String, Opened)> = self.0.disk.now().book.iter().filter(|(k, _)| *k == id || k.starts_with(&format!("{id}#"))).map(|(k, o)| (k.clone(), o.clone())).collect();
        let mut ended = vec![];
        for (k, o) in mine.into_iter().rev() {
            match self.put(&format!("{k}!end"), o).await { Ok(()) => ended.push(k.clone()), Err(f) if f.why == Why::Gone => self.0.disk.now().log.push(format!("{k} was gone already: {}", f.text)),
                // The service said no to the end: the thing is still there, it stays in the book, and the next cancel asks again.
                Err(f) => { if f.why == Why::Refused { self.0.disk.now().rows.remove(&Row { call: format!("{k}!end"), step: "end".into() }); } return Err(Fault::new(Why::Unknown, format!("`{k}` is still open, its end failed: {}", f.text))) } }
            self.0.disk.now().book.remove(&k);
        }
        Ok(ended)
    }
    /// Cancel, failure, switch-off. Goes down into everything this call has started, the deepest first. Says what was ended.
    pub fn cancel(&self, id: &str) -> Result<Vec<String>> { wait(async {
        let below = format!("{id}/");
        let mut all: Vec<String> = { let d = self.0.disk.now(); d.begun.keys().filter(|k| *k == id || k.starts_with(&below)).filter(|k| !d.done.contains_key(*k) && !d.over.contains_key(*k)).cloned().collect() };
        all.sort_by_key(|k| std::cmp::Reverse(k.len()));
        let (mut ended, mut unsure) = (vec![], None);
        for k in &all {
            // A step whose answer was lost is settled with its own request and its own key, so that the body can say what it opened. A new step is refused.
            let lost = !self.0.disk.now().book.contains_key(k) && self.0.disk.now().rows.keys().any(|r| r.call == *k);
            if lost && !matches!(self.judge(k), Verdict::Held(_)) {
                lock(&self.0.finishing).insert(k.clone()); let r = self.drive(k, &Json::Null).await; lock(&self.0.finishing).remove(k);
                match r { Ok(State::Done(_)) => continue, Err(f) if matches!(f.why, Why::Unknown | Why::Later | Why::Crash) => unsure = Some(f), _ => {} }
            }
            ended.extend(self.close(k).await?);
            if unsure.is_none() { self.0.disk.now().over.entry(k.clone()).or_insert(Fault::new(Why::Over, "cancelled")); }
        }
        unsure.map_or(Ok(ended), Err)
    }) }
}
/// How a letter was taken.
#[derive(Debug, PartialEq)] pub struct Answered { pub started: usize, pub say: Option<String> }
fn starts(d: &mut Saved, id: &str, events: Vec<(String, Json)>) -> usize { let mut n = 0; for (once, event) in events { let k = format!("{id}:{once}"); if !d.starts.contains_key(&k) { d.starts.insert(k, event); n += 1 } } n }
fn steps(args: &[Named]) -> Json { Json::List(args.iter().filter(|a| matches!(a.spec, Spec::Step(_) | Spec::Steps(_) | Spec::Hold(_))).map(|a| Json::text(a.name)).collect()) }
