//! Exec. A stand-in for the engine: enough to run steps, crash, resume, cancel, rotate, revoke, and refuse before the run. Not a real store.
use action::{AnyNode, Ask, Cx, End, Ended, Fate, Holder, Hook, Hooked, Hooker, Listen, Listener, Node, NodeKind, Of, Poll, Poller, Received, Request, Scope, Step, ToolCard, Until, Wake, Who};
use component::{Binding, Bound, BoxFut, Component, Count, Fault, Json, LiveSet, Miss, Placed, Ref, Rotation, Seat, SourceKind, Stop, Thing, all, bad, form::{picks, unfit}, stored::{Entry, Moved, upgrade_all}};
use credential::{AsThing, Back, Credential, Door, Sign, SignIn};
use resource::{Book, Desk, Resource, State, clean};
use std::{any::TypeId, collections::{BTreeMap, BTreeSet, VecDeque}, sync::{Arc, Mutex, MutexGuard, atomic::{AtomicU64, Ordering::SeqCst}}};
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> { m.lock().unwrap_or_else(|e| e.into_inner()) }
type Values = BTreeMap<String, Json>;
#[derive(Debug, PartialEq)] pub enum Outcome { Done(Json), Ports(Vec<(&'static str, Json)>), Waiting(Until), /** A tool waits for a yes to exactly this act. */ NeedsYes { act: String }, /** Members that are still open, by their place in the run. */ Open(BTreeMap<String, Outcome>) }
/// What a cancel did. `open`: changes whose end nobody knows, for a person; never empty in silence.
#[derive(Debug, Default, PartialEq)] pub struct Cancelled { pub ended: Vec<String>, pub open: Vec<String> }
struct Calls { list: Vec<Ask>, at_once: usize, unknown: bool, version: (u32, u32) }
/// One node of one run. `record` is the filled, frozen record: written before the first step, read by every later life and by cancel.
#[derive(Clone, Default)] struct Saved { n: u32, record: Option<Placed>, state: Json, wake: Wake, waiting: Option<Until>, calls: Option<Arc<Calls>>, ports: Option<Vec<(&'static str, Json)>>, end: Option<Fate> }
struct Row { placed: Placed, state: Option<Json>, live: LiveSet, edit: u32, revoked: bool, seats: BTreeMap<String, Arc<Seat>> }
#[derive(Clone)] pub struct Lent { is: &'static str, seat: Arc<Seat> }
#[derive(Default)] pub struct TriggerRow { /** Counts how often it was switched on; part of every key. */ pub activation: u32, on: bool, record: Option<Placed>, registration: Option<Json>, commits: u32, cursor: Option<Json>, seen: BTreeSet<String>, pub runs: Vec<Json> }
#[derive(Clone, Default)] struct Life { n: u32, leaving: Option<bool>, end: Option<Result<(), Fault>> }
#[derive(Clone, Default)] struct Catalog { doors: BTreeMap<&'static str, Arc<dyn Door>>, nodes: BTreeMap<&'static str, Arc<dyn Node>>, inner: BTreeMap<&'static str, Arc<dyn Node>>, holders: BTreeMap<&'static str, Arc<dyn Holder>>, pollers: BTreeMap<&'static str, Arc<dyn Poller>>, hookers: BTreeMap<&'static str, Arc<dyn Hooker>>, things: BTreeMap<&'static str, Arc<dyn Thing>>, listeners: BTreeMap<&'static str, Arc<dyn Listener>>, targets: BTreeMap<&'static str, TypeId> }
#[derive(Default)] pub struct Store { asked: Mutex<BTreeMap<String, (String, Placed, Back)>>, words: AtomicU64, rows: Mutex<BTreeMap<String, Row>>, pub book: Arc<Book>, saved: Mutex<BTreeMap<String, Saved>>, yes: Mutex<BTreeSet<String>>, pub triggers: Mutex<BTreeMap<String, TriggerRow>>, lives: Mutex<BTreeMap<String, Life>> }
/// One build (the catalog) over one store, seen by one tenant. The tenant is the first part of every stored key. No author ever sees it and no document can name it.
#[derive(Clone, Default)] pub struct World { cat: Catalog, pub db: Arc<Store>, tenant: String }
impl World {
    pub fn tenant(&self, name: &str) -> Self { Self { tenant: format!("{name}:"), ..self.clone() } }
    /// The next build over the store of the last one.
    pub fn after(mut self, old: &World) -> Self { self.db = old.db.clone(); self }
    fn k(&self, id: &str) -> String { format!("{}{id}", self.tenant) }
    // ── registration: one line per component, no factory ──
    pub fn node<C: AnyNode + Component<Kind: NodeKind<C>>>(&mut self) -> Result<&mut Self, Fault> { self.new_key::<C>()?; let n = C::node(); let mut one = n.one(); while let Some(o) = one { one = o.one(); self.cat.inner.insert(o.entry().key, o); } self.cat.nodes.insert(C::KEY, n); Ok(self) }
    pub fn scope<C: Scope>(&mut self) -> Result<&mut Self, Fault> { self.new_key::<C>()?; self.cat.holders.insert(C::KEY, Arc::new(Of::<C>::default())); Ok(self) }
    pub fn poll<C: Poll>(&mut self) -> Result<&mut Self, Fault> { self.new_key::<C>()?; self.cat.pollers.insert(C::KEY, Arc::new(Of::<C>::default())); Ok(self) }
    pub fn listen<C: Listen>(&mut self) -> Result<&mut Self, Fault> { self.new_key::<C>()?; self.cat.listeners.insert(C::KEY, Arc::new(Of::<C>::default())); Ok(self) }
    pub fn hook<C: Hook>(&mut self) -> Result<&mut Self, Fault> { self.new_key::<C>()?; self.cat.hookers.insert(C::KEY, Arc::new(Of::<C>::default())); Ok(self) }
    pub fn resource<C: Resource>(&mut self) -> Result<&mut Self, Fault> { self.new_key::<C>()?; self.cat.things.insert(C::KEY, Arc::new(resource::AsThing::<C>::default())); self.same_type(C::KEY, TypeId::of::<C>())?; for (k, t) in C::gives().abilities() { self.same_type(k, t)? } Ok(self) }
    pub fn credential<C: Credential>(&mut self) -> Result<&mut Self, Fault> { self.new_key::<C>()?; self.cat.things.insert(C::KEY, Arc::new(credential::AsThing::<C>::default())); self.same_type(C::KEY, TypeId::of::<C>())?; for (k, t) in C::gives().abilities() { self.same_type(k, t)? } Ok(self) }
    pub fn sign_in<C: SignIn>(&mut self) -> Result<&mut Self, Fault> { self.credential::<C>()?; self.cat.doors.insert(C::KEY, Arc::new(AsThing::<C>::default())); Ok(self) }
    fn new_key<C: Component>(&mut self) -> Result<(), Fault> { let e = component::stored::admit::<C>()?; if self.entry(e.key).is_some() { return bad(format!("two components are called `{}`", e.key)) } for s in e.slots { self.same_type(s.target, s.of)? } Ok(()) }
    /// One key, one Rust type: two crates that both say `http.auth@1` are found when plugins load, not in the middle of a run.
    fn same_type(&mut self, key: &'static str, of: TypeId) -> Result<(), Fault> { if *self.cat.targets.entry(key).or_insert(of) == of { Ok(()) } else { bad(format!("two different types are called `{key}`")) } }
    pub fn entry(&self, key: &str) -> Option<Entry> { let c = &self.cat;
        c.nodes.get(key).map(|x| x.entry()).or_else(|| c.holders.get(key).map(|x| x.entry())).or_else(|| c.pollers.get(key).map(|x| x.entry())).or_else(|| c.hookers.get(key).map(|x| x.entry())).or_else(|| c.things.get(key).map(|x| x.entry())).or_else(|| c.listeners.get(key).map(|x| x.entry())) }
    fn any(&self, key: &str) -> Result<&Arc<dyn Node>, Fault> { self.cat.nodes.get(key).or_else(|| self.cat.inner.get(key)).map_or_else(|| bad(format!("no node `{key}`")), Ok) }
    fn entry_of(&self, key: &str) -> Option<Entry> { self.entry(key).or_else(|| self.cat.inner.get(key).map(|n| n.entry())) }
    pub fn ports(&self, key: &str) -> &'static [&'static str] { self.cat.nodes.get(key).map_or(&[], |n| n.ports()) }
    // ── documents ──
    /// Preview of an upgrade: what each record becomes and what stays for a person. Nothing is written.
    pub fn upgrade(&self, name: &str, p: Placed) -> Moved { upgrade_all(&|k| self.entry_of(k), p, name) }
    /// Every problem at once, members included.
    pub fn problems(&self, name: &str, p: &Placed) -> Vec<String> { let mut out = vec![]; self.look(name, p, false, &mut out); out }
    fn look(&self, name: &str, p: &Placed, tool: bool, out: &mut Vec<String>) {
        let Some(e) = self.entry_of(&p.uses) else { return out.push(format!("{name}: no component `{}`", p.uses)) };
        if p.version != e.metadata.version { out.push(format!("{name}: written for version {:?} of `{}`, this is {:?}", p.version, e.key, e.metadata.version)) }
        for s in e.slots { match (s.count, p.slots.get(s.name)) {
            (Count::One, None) => out.push(format!("{name}: `{}` needs a {}", s.name, s.target)), (_, None) => {}
            (Count::Many, Some(Binding::One(_))) | (Count::One | Count::Maybe, Some(Binding::Many(_))) => out.push(format!("{name}: `{}` is bound in the wrong shape", s.name)),
            (_, Some(b)) => for (n, r) in b.refs() { if let Some(w) = self.misfit(s.target, r) { out.push(format!("{name}: `{}`{}{n} {w}", s.name, if n.is_empty() { "" } else { "." })) } },
        } }
        for k in p.slots.keys() { if !e.slots.iter().any(|s| s.name == k) { out.push(format!("{name}: `{}` has no need `{k}`", p.uses)) } }
        let later = |at: &str| p.sources.iter().any(|s| s.place == at);
        let mut wrong = vec![]; unfit(&e.form, &p.data, "", &later, &mut wrong); wrong.extend(self.lost_picks(&e, p, &p.data, &later)); out.extend(wrong.into_iter().map(|m| format!("{name}: {m}")));
        if !tool { for s in &p.sources { if matches!(s.kind, SourceKind::Model { .. }) { out.push(format!("{name}: {} waits for a model, and this node is no tool", s.place)) } } }
        for (i, m) in p.members.iter().enumerate() { let at = format!("{name}.{}", m.name); if p.members[..i].iter().any(|o| o.name == m.name) { out.push(format!("{at}: two members have this name")) } self.look(&at, &m.node, true, out) }
    }
    fn lost_picks(&self, e: &Entry, p: &Placed, data: &Json, later: &dyn Fn(&str) -> bool) -> Vec<String> {
        let mut found = vec![]; picks(&e.form, data, "", &mut found);
        found.into_iter().filter(|(at, ..)| !later(at)).filter_map(|(at, target, n)| {
            let s = e.slots.iter().find(|s| s.count == Count::Many && s.target == target)?;
            let names: Vec<_> = p.slots.get(s.name).map(|b| b.refs().iter().map(|(n, _)| (*n).to_string()).collect()).unwrap_or_default(); let has = names.join(", ");
            match n { Some(n) => (!names.contains(&n)).then(|| format!("{at} picks `{n}`; `{}` has: {has}", s.name)), None => (names.len() != 1).then(|| format!("{at} names nothing; `{}` has: {has}", s.name)) }
        }).collect()
    }
    fn misfit(&self, target: &str, r: &Ref) -> Option<String> {
        if r.to == "scope" { return (r.is != target).then(|| format!("lends `{}`, not `{target}`", r.is)) }
        let below = { let rows = lock(&self.db.rows);
            let Some(row) = rows.get(&self.k(&r.id)) else { return Some(format!("is bound to `{}`, which does not exist", r.id)) };
            if row.placed.uses != r.is { return Some(format!("says `{}` is `{}`, but it is `{}`", r.id, r.is, row.placed.uses)) }
            if row.revoked { return Some(format!("is bound to `{}`, whose credential is revoked", r.id)) }
            if !row.live.by_target.contains_key(target) { return Some(format!("is bound to a `{}`, which does not give `{target}`", r.is)) }
            row.placed.clone() };
        let e = self.entry(&below.uses)?;                                  // the connection stands; does what it stands on?
        e.slots.iter().filter_map(|s| Some((s, below.slots.get(s.name)?))).flat_map(|(s, b)| b.refs().into_iter().filter_map(move |(_, x)| self.misfit(s.target, x)).collect::<Vec<_>>()).next().map(|w| format!("is bound to `{}`, which {w}", r.id))
    }
    pub fn who_uses<'a>(id: &str, docs: impl IntoIterator<Item = (&'a str, &'a Placed)>) -> Vec<String> {
        fn walk(id: &str, at: &str, p: &Placed, out: &mut Vec<String>) { for (s, b) in &p.slots { for (n, r) in b.refs() { if r.id == id { out.push(format!("{at}.{s}{}{n}", if n.is_empty() { "" } else { "." })) } } } for m in &p.members { walk(id, &format!("{at}.{}", m.name), &m.node, out) } }
        let mut out = vec![]; for (n, p) in docs { walk(id, n, p, &mut out) } out }
    // ── connections: open, rotate, revoke, remove ──
    pub async fn add(&self, id: &str, p: Placed) -> Result<(), Fault> { if let Some(m) = self.problems(id, &p).into_iter().next() { return bad(m) }
        let live = self.open(&p).await?; lock(&self.db.rows).insert(self.k(id), Row { placed: p, state: None, live, edit: 0, revoked: false, seats: BTreeMap::new() }); Ok(()) }
    fn door(&self, uses: &str) -> Result<&Arc<dyn Door>, Fault> { self.cat.doors.get(uses).map_or_else(|| bad(format!("`{uses}` is not a sign-in")), Ok) }
    /// C1, step 1: the page a person opens. The word in it is kept with the row it is for and works once. (The prototype counts; a real one draws it at random.)
    pub fn ask_person(&self, id: &str, p: Placed) -> Result<String, Fault> { if let Some(m) = self.problems(id, &p).into_iter().next() { return bad(m) }
        let back = Back { url: "https://hooks/back".into(), state: format!("word-{}", self.db.words.fetch_add(1, SeqCst)) };
        let page = self.door(&p.uses)?.ask(&p.data, &back)?; lock(&self.db.asked).insert(back.state.clone(), (self.k(id), p, back)); Ok(page) }
    /// Step 2: the person is back. A new row is made; an old one, a revoked one too, gets the new sign-in and every node that waits on it goes on.
    pub async fn person_is_back(&self, id: &str, word: &str, code: &str) -> Result<Vec<String>, Fault> {
        let (_, p, back) = { let mut asked = lock(&self.db.asked); if asked.get(word).is_none_or(|(at, ..)| *at != self.k(id)) { return bad("nobody was asked with this word") } asked.remove(word).unwrap_or_else(|| unreachable!()) };
        let s = self.door(&p.uses)?.sign(&p.data, &self.bind(&p, None, None)?, Sign::Code(&back, code)).await.or_else(|m| bad(format!("signing in: {m:?}")))?;
        { let mut rows = lock(&self.db.rows); let r = rows.entry(self.k(id)).or_insert_with(|| Row { placed: p.clone(), state: None, live: LiveSet { by_target: BTreeMap::new() }, edit: 0, revoked: false, seats: BTreeMap::new() }); if r.placed.data != p.data { r.edit += 1 } r.placed = p; r.state = Some(s.state) }
        self.seat_anew(id, s.live).await }
    /// The live thing of a row. A sign-in is renewed: its new state is stored before anybody sees it.
    async fn reopen(&self, id: &str, p: &Placed) -> Result<LiveSet, Fault> {
        let old = lock(&self.db.rows).get(&self.k(id)).and_then(|r| r.state.clone()); let Some(old) = old else { return self.open(p).await };
        match self.door(&p.uses)?.sign(&p.data, &self.bind(p, None, None)?, Sign::Renew(&old)).await {
            Ok(s) => { if let Some(r) = lock(&self.db.rows).get_mut(&self.k(id)) { r.state = Some(s.state) } Ok(s.live) }
            Err(Miss::Refused(m)) => { self.revoke(id).await?; bad(format!("`{id}` must be signed in again: {m}")) } Err(m) => bad(format!("not renewed, the old one stays: {m:?}")) } }
    fn thing(&self, uses: &str) -> Result<&Arc<dyn Thing>, Fault> { self.cat.things.get(uses).map_or_else(|| bad(format!("`{uses}` is not a resource or a credential")), Ok) }
    async fn open(&self, p: &Placed) -> Result<LiveSet, Fault> { self.thing(&p.uses)?.open(&p.data, &self.bind(p, None, None)?).await }
    fn seat(&self, id: &str, target: &str) -> Result<Arc<Seat>, Fault> {
        let mut rows = lock(&self.db.rows); let Some(row) = rows.get_mut(&self.k(id)) else { return bad(format!("no `{id}`")) };
        if let Some(s) = row.seats.get(target) { return Ok(s.clone()) }
        let Some(live) = row.live.by_target.get(target) else { return bad(format!("`{id}` does not give `{target}`")) };
        let s = Seat::new(id, row.edit, (!row.revoked).then(|| live.clone())); row.seats.insert(target.into(), s.clone()); Ok(s) }
    fn bind(&self, p: &Placed, desk: Option<Arc<Desk>>, lent: Option<&Lent>) -> Result<Bound, Fault> {
        let Some(e) = self.entry_of(&p.uses) else { return bad(format!("no component `{}`", p.uses)) };
        let mut b = Bound { seats: BTreeMap::new(), desk: desk.map(|d| d.any()) };
        for s in e.slots { for (n, r) in p.slots.get(s.name).map(Binding::refs).unwrap_or_default() {
            let seat = match lent { Some(l) if r.to == "scope" && l.is == s.target => l.seat.clone(), _ if r.to == "scope" => return bad(format!("`{}` is bound to the scope around the node, and there is none that lends `{}`", s.name, s.target)), _ => self.seat(&r.id, s.target)? };
            b.seats.entry(s.name.into()).or_default().insert(n.into(), seat); } }
        Ok(b) }
    fn users(&self, id: &str) -> Vec<(String, String, Placed)> { let rows = lock(&self.db.rows); rows.iter().filter_map(|(k, r)| Some((k.strip_prefix(&self.tenant)?, r))).flat_map(|(k, r)| r.placed.slots.iter().filter(|(_, b)| b.refs().iter().any(|(_, x)| x.id == id)).map(move |(s, _)| (k.to_string(), s.clone(), r.placed.clone()))).collect() }
    /// A row got a new value, or stands on one that did. Its holders decide: `Applied`, or a new live thing for the next call; the old one lives while a call holds it.
    pub fn replace<'a>(&'a self, id: &'a str, data: Option<Json>) -> BoxFut<'a, Result<Vec<String>, Fault>> { Box::pin(async move {
        let placed = { let mut rows = lock(&self.db.rows); let Some(r) = rows.get_mut(&self.k(id)) else { return bad("no row") }; if let Some(d) = data { r.placed.data = d; r.edit += 1 } r.placed.clone() };
        let live = self.reopen(id, &placed).await?; self.seat_anew(id, live).await }) }
    fn seat_anew<'a>(&'a self, id: &'a str, live: LiveSet) -> BoxFut<'a, Result<Vec<String>, Fault>> { Box::pin(async move {
        { let mut rows = lock(&self.db.rows); if let Some(r) = rows.get_mut(&self.k(id)) { for (t, s) in &r.seats { if let Some(l) = live.by_target.get(t.as_str()) { s.swap(r.edit, l.clone()) } } r.live = live; r.revoked = false } }
        let mut done = vec![];
        for (rid, slot, p) in self.users(id) {
            let (t, bound) = (self.thing(&p.uses)?, match self.bind(&p, None, None) { Ok(b) => b, Err(_) => continue });
            // (The prototype moves the live set out while it asks, instead of holding a lock over an await.)
            let Some((live, dead)) = lock(&self.db.rows).get_mut(&self.k(&rid)).map(|r| (std::mem::replace(&mut r.live, LiveSet { by_target: BTreeMap::new() }), r.revoked)) else { continue };
            let how = if dead { Ok(Rotation::Replace) } else { t.rotated(&live, &bound, &slot).await };
            if let Some(r) = lock(&self.db.rows).get_mut(&self.k(&rid)) { r.live = live }
            let how = how?; done.push(format!("{rid}.{slot}: {how:?}")); if how == Rotation::Replace { done.extend(self.replace(&rid, None).await?) }
        }
        Ok(done)
    }) }
    /// A stolen credential. Seats close first, so nothing new is sent; then everything that stands on it, the derived credentials included, is closed and cut.
    pub fn revoke<'a>(&'a self, id: &'a str) -> BoxFut<'a, Result<Vec<String>, Fault>> { Box::pin(async move {
        let (uses, live) = { let mut rows = lock(&self.db.rows); let Some(r) = rows.get_mut(&self.k(id)) else { return bad(format!("no `{id}`")) }; if r.revoked { return Ok(vec![]) } r.revoked = true; for s in r.seats.values() { s.close() } (r.placed.uses.clone(), LiveSet { by_target: r.live.by_target.clone() }) };
        self.thing(&uses)?.cut(&live).await; let mut done = vec![id.to_string()];
        for (rid, _, _) in self.users(id) { done.extend(self.revoke(&rid).await?) } Ok(done)
    }) }
    /// S8. A row somebody stands on is not deleted.
    pub fn remove<'a>(&self, id: &str, docs: impl IntoIterator<Item = (&'a str, &'a Placed)>) -> Result<(), Vec<String>> { let mut who = Self::who_uses(id, docs); who.extend(self.users(id).into_iter().map(|(r, s, _)| format!("{r}.{s}"))); if who.is_empty() { lock(&self.db.rows).remove(&self.k(id)); Ok(()) } else { Err(who) } }
    pub fn needs<N: component::Needs>(&self, p: &Placed) -> Result<N, Fault> { N::take(&self.bind(p, None, None)?) }
    // ── nodes ──
    pub fn run<'a>(&'a self, at: &str, p: &'a Placed, up: &'a Values) -> BoxFut<'a, Result<Outcome, Fault>> { self.drive(self.k(at), p.clone(), up.clone(), None) }
    fn saved(&self, at: &str) -> Saved { lock(&self.db.saved).get(at).cloned().unwrap_or_default() }
    fn save(&self, at: &str, s: Saved) { lock(&self.db.saved).insert(at.into(), s); }
    fn finish(&self, at: &str, end: Fate) { lock(&self.db.saved).entry(at.into()).or_default().end = Some(end); }
    fn drive<'a>(&'a self, at: String, p: Placed, up: Values, lent: Option<Lent>) -> BoxFut<'a, Result<Outcome, Fault>> { Box::pin(async move { loop {
        let s = self.saved(&at);
        match s.end { Some(Fate::Done { out }) => return Ok(Outcome::Done(out)), Some(Fate::Failed { why, .. }) => return bad(why), Some(Fate::Unknown { key }) => return Err(Stop::Unsettled { key, again: false }.into()), Some(Fate::Cancelled { .. }) => return Err(Stop::Halted.into()), None => {} }
        if let Some(p) = s.ports { return Ok(Outcome::Ports(p)) }
        if self.db.book.is_halted(&at) { return Err(Stop::Halted.into()) }
        if let Some(u) = s.waiting { return Ok(Outcome::Waiting(u)) }
        if s.calls.is_some() { if let Some(open) = self.members(&at, s, lent.as_ref()).await? { return Ok(Outcome::Open(open)) } continue }
        self.advance(&at, &p, &up, lent.as_ref()).await?;
    } }) }
    /// The frozen record as this build writes it.
    fn today(&self, at: &str, record: Placed) -> Result<Placed, Fault> { if self.entry_of(&record.uses).is_none() { return Err(Stop::Held(format!("{at}: `{}` is not installed", record.uses)).into()) } let m = self.upgrade(at, record); if m.now.version == self.entry_of(&m.now.uses).map(|e| e.metadata.version).unwrap_or_default() { Ok(m.now) } else { Err(Stop::Held(m.kept.join("; ")).into()) } }
    fn readable(&self, at: &str, s: &Saved) -> Result<Placed, Fault> { let p = self.today(at, s.record.clone().unwrap_or_else(|| Placed::new("", (0, 0), Json::Null)))?;
        let rests = (s.wake != Wake::First || s.waiting.is_some() || s.calls.is_some()).then_some(&s.state);
        match self.any(&p.uses)?.reads(&p.data, rests) { Err(Fault::Bad(why)) => Err(Stop::Held(format!("{at}: this build cannot read what the last one left: {why}")).into()), Err(e) => Err(e), Ok(()) => Ok(p) } }
    /// One step: read, do, store.
    async fn advance(&self, at: &str, p: &Placed, up: &Values, lent: Option<&Lent>) -> Result<(), Fault> {
        let mut s = self.saved(at);
        if s.record.is_none() {
            let ready = fill(p, up).and_then(|data| { let e = self.any(&p.uses)?.entry(); match self.lost_picks(&e, p, &data, &|_| false).into_iter().next() { Some(m) => bad(m), None => Ok(data) } });
            match ready { Ok(data) => { s.record = Some(Placed { data, sources: vec![], ..p.clone() }); self.save(at, s.clone()) } Err(Fault::Bad(why)) => { self.finish(at, Fate::Failed { why: why.clone(), did: vec![] }); return bad(why) } Err(e) => return Err(e) }
        }
        let now = self.readable(at, &s)?; let node = self.any(&now.uses)?;
        let desk = Desk::new(self.db.book.clone(), format!("{at}/{}", s.n), &self.tenant);
        let bound = self.bind(&now, Some(desk.clone()), lent)?;
        let cards = now.members.iter().filter(|m| m.name != "body").map(|m| ToolCard { name: m.name.clone(), about: m.about.clone(), fills: m.node.sources.iter().filter_map(|x| if let SourceKind::Model { about } = &x.kind { Some((x.place.clone(), about.clone())) } else { None }).collect() }).collect();
        let cx = Cx::new(format!("https://hooks/{at}"), cards);
        let end = node.step(&now.data, &bound, s.state.clone(), s.wake.clone(), &cx).await;
        if let Some(stop) = desk.verdict() { return Err(stop.into()) }          // whatever the body made of it
        let failed = |why: String| Fate::Failed { why, did: self.db.book.below(at).into_iter().filter(|(_, r)| r.changes() && matches!(r.state, State::Done(_))).map(|(_, r)| r.op.to_string()).collect() };
        let step = match end { Ok(step) => step, Err(Fault::Bad(why)) => {
            if node.ends() && s.wake != Wake::First { let desk = Desk::ending(self.db.book.clone(), format!("{at}/end@{}", s.n), &self.tenant); let end = node.cancel(&self.bind(&now, Some(desk.clone()), lent)?, s.state.clone()).await; if let Some(x) = desk.verdict() { return Err(x.into()) } end? }
            self.finish(at, failed(why.clone())); return bad(why) } Err(e) => return Err(e) };
        match step {
            Step::Done(out) => s.end = Some(Fate::Done { out }), Step::Failed(why) => s.end = Some(failed(why)), Step::Ports(x) => s.ports = Some(x), Step::Again(j) => (s.state, s.wake) = (j, Wake::Again), Step::Sleep { state, until } => (s.state, s.waiting) = (state, Some(until)),
            Step::Members { state, asks, at_once, unknown } => {
                let mut names = BTreeSet::new(); if let Some(twin) = asks.iter().find(|a| !names.insert(&a.name)) { let why = format!("two items are named `{}`; nothing was sent", twin.name); self.finish(at, failed(why.clone())); return bad(why) }
                let version = node.one().map(|o| o.entry().metadata.version).unwrap_or_default(); s.state = state; s.calls = Some(Arc::new(Calls { list: asks, at_once: at_once.max(1), unknown, version })) }
        }
        s.n += 1; self.save(at, s); Ok(())
    }
    /// Keeps `at_once` members open until all have ended. Each member is a node with rows of its own; the parent is not rewritten while they run.
    async fn members(&self, at: &str, mut s: Saved, lent: Option<&Lent>) -> Result<Option<BTreeMap<String, Outcome>>, Fault> {
        let Some(calls) = s.calls.clone() else { return Ok(None) }; let parent = self.readable(at, &s)?;
        let key = |a: &Ask| format!("{at}/{}/{}", s.n, clean(&a.name)); let end = |a: &Ask| lock(&self.db.saved).get(&key(a)).and_then(|s| s.end.clone());
        let mut todo: VecDeque<&Ask> = calls.list.iter().filter(|a| end(a).is_none()).collect(); let (mut window, mut parked): (Vec<&Ask>, Option<Stop>) = (vec![], None); let mut seats = calls.at_once;
        loop {
            while window.len() < seats { match todo.pop_front() { Some(a) => window.push(a), None => break } }
            if window.is_empty() { break }
            let ends = all(window.iter().map(|a| self.member(key(a), a, calls.version, &parent, lent)).collect()).await;
            let (mut still, mut open) = (vec![], BTreeMap::new());
            for (a, e) in window.iter().zip(ends) { match e {
                Ok(None) => {} Ok(Some(o)) => { open.insert(key(a), o); still.push(*a) }
                Err(Fault::Stop(Stop::Unsettled { key: k, again: false })) if calls.unknown => self.finish(&key(a), Fate::Unknown { key: k }),
                Err(Fault::Stop(x @ (Stop::Crash | Stop::Halted))) => return Err(x.into()),
                Err(Fault::Stop(x)) => { parked.get_or_insert(x); seats -= 1 }                // it keeps its seat; the next life looks again
                Err(e) => return Err(e) } }
            if still.len() == window.len() || seats == 0 { if parked.is_some() { break } return Ok(Some(open)) }
            window = still;
        }
        if let Some(x) = parked { return Err(x.into()) }
        s.wake = Wake::Members(calls.list.iter().filter_map(|a| Some(Ended { name: a.name.clone(), who: a.who.clone(), fate: end(a)? })).collect()); s.calls = None; self.save(at, s); Ok(None)
    }
    /// `None`: it has ended, its fate is stored. `Some`: still open.
    fn member<'a>(&'a self, key: String, a: &'a Ask, version: (u32, u32), parent: &'a Placed, lent: Option<&'a Lent>) -> BoxFut<'a, Result<Option<Outcome>, Fault>> { Box::pin(async move {
        let no = |why: String| { self.finish(&key, Fate::Failed { why, did: vec![] }); Ok(None) }; let mut up = Values::new();
        let p = match &a.who {
            Who::One => match self.any(&parent.uses)?.one() { Some(o) => Placed { slots: parent.slots.clone(), ..Placed::new(o.entry().key, version, a.args.clone()) }, None => return bad("engine error: a batch of nothing") },
            Who::Body => { up.insert("loop".into(), a.args.clone()); match parent.member("body") { Some(b) => b.node.clone(), None => return no("the loop has no body".into()) } }
            Who::Tool(t) => {
                let Some(m) = parent.member(t) else { return no(format!("no tool `{t}`")) };
                let (mut p, mut holes, mut given) = (m.node.clone(), vec![], vec![]); p.sources.retain(|s| if matches!(s.kind, SourceKind::Model { .. }) { holes.push(s.place.clone()); false } else { true }); leaves(&a.args, "", &mut given);
                if let Some((x, _)) = given.iter().find(|(x, _)| !holes.contains(x)) { return no(format!("`{x}` is not yours to fill")) }
                for h in &holes { let Some((_, v)) = given.iter().find(|(x, _)| x == h) else { return no(format!("`{h}` is missing")) }; p.data.set(h, v.clone()); }
                let act = format!("{key} {} {} {:?}", p.uses, p.data, p.slots); if m.approve && !lock(&self.db.yes).contains(&act) { return Ok(Some(Outcome::NeedsYes { act })) } p }
        };
        match self.drive(key.clone(), p, up, lent.cloned()).await { Ok(Outcome::Done(_)) | Err(Fault::Bad(_)) => Ok(None), Ok(Outcome::Ports(p)) => { self.finish(&key, Fate::Done { out: Json::Map(p.into_iter().map(|(k, v)| (k.into(), v)).collect()) }); Ok(None) } Ok(open) => Ok(Some(open)), Err(e) => Err(e) }
    }) }
    pub fn say_yes(&self, act: &str) { lock(&self.db.yes).insert(act.into()); }
    /// The clock: every sleeping node of this tenant at or below `at` wakes.
    pub fn time(&self, at: &str) { let (at, below) = (self.k(at), format!("{}/", self.k(at))); for (k, s) in lock(&self.db.saved).iter_mut() { if (*k == at || k.starts_with(&below)) && s.end.is_none() && matches!(s.waiting, Some(Until::In(_))) { s.waiting = None; s.wake = Wake::Time } } }
    /// The time a person or a caller had is over.
    pub fn too_late(&self, at: &str) { if let Some(s) = lock(&self.db.saved).get_mut(&self.k(at)) && s.waiting.is_some() { s.waiting = None; s.wake = Wake::Time } }
    /// An answer that does not fit the declared event is refused to its sender; the node keeps waiting.
    pub fn answer(&self, at: &str, j: Json) -> Result<(), Fault> { let at = self.k(at); let s = self.saved(&at);
        let (Some(record), Some(_), None, false) = (&s.record, &s.waiting, &s.end, self.db.book.is_halted(&at)) else { return bad("nobody waits here") };
        let mut wrong = vec![]; unfit(&self.any(&record.uses)?.event(), &j, "", &|_| false, &mut wrong); if let Some(w) = wrong.into_iter().next() { return bad(w) }
        self.save(&at, Saved { waiting: None, wake: Wake::Event(j), ..s }); Ok(()) }
    /// Tries a failed node once more. What it did stays done; what was refused is asked again.
    pub fn retry(&self, at: &str) { let at = self.k(at); let mut s = self.saved(&at); if matches!(s.end, Some(Fate::Failed { .. })) { s.end = None; let step = format!("{at}/{}", s.n); self.db.book.forget(|r| r.step == step && matches!(r.state, State::Refused(_))); if self.db.book.below(&format!("{at}/end@{}", s.n)).is_empty() { self.save(&at, s) } else { self.save(&at, Saved { n: s.n + 1, record: s.record, ..Saved::default() }) } } }
    /// Closes the node and everything below it for new requests, then ends what was started, the deepest first. Safe to repeat.
    pub async fn cancel(&self, at: &str) -> Result<Cancelled, Fault> { let at = self.k(at); self.db.book.halt(&at);
        let mut keys: Vec<String> = lock(&self.db.saved).iter().filter(|(k, s)| s.end.is_none() && (**k == at || k.starts_with(&format!("{at}/")))).map(|(k, _)| k.clone()).collect(); keys.sort_by_key(|k| std::cmp::Reverse(k.matches('/').count()));
        let mut out = Cancelled::default();
        for k in keys {
            let mut s = self.saved(&k); let end = Fate::Cancelled { why: "cancelled".into() };
            let Some(record) = s.record.clone() else { self.finish(&k, end); continue }; let step = format!("{k}/{}", s.n);
            if self.any(&record.uses).is_ok_and(|n| n.ends()) {
                // Begun, and nobody has the ticket: replay the first step from the frozen record and the stored request. A new name stops it.
                if s.wake == Wake::First && s.waiting.is_none() && !self.db.book.below(&step).is_empty() { match self.advance(&k, &record, &Values::new(), None).await { Ok(()) | Err(Fault::Bad(_) | Fault::Stop(Stop::Halted)) => {} Err(Fault::Stop(Stop::Unsettled { key, .. } | Stop::Unread { key, .. } | Stop::Held(key) | Stop::Revoked(key))) => { out.open.push(key); continue } Err(e) => return Err(e) } s = self.saved(&k) }
                if s.end.is_none() && (s.wake != Wake::First || s.waiting.is_some()) {
                    let now = match self.readable(&k, &s) { Ok(p) => p, Err(e) => { out.open.push(format!("{e:?}")); continue } };
                    let desk = Desk::ending(self.db.book.clone(), format!("{k}/end@{}", s.n), &self.tenant); let done = self.any(&now.uses)?.cancel(&self.bind(&now, Some(desk.clone()), None)?, s.state).await;
                    match desk.verdict().map_or(done, |x| Err(x.into())) { Ok(()) => out.ended.push(k.clone()), Err(Fault::Stop(Stop::Crash)) => return Err(Stop::Crash.into()), Err(e) => { out.open.push(format!("{k}: {e:?}")); continue } } }
            }
            out.open.extend(self.db.book.open(&step).into_iter().filter(|(_, r)| r.step == step).map(|(k, _)| k)); if self.saved(&k).end.is_none() { self.finish(&k, end) }
        }
        out.open.sort(); out.open.dedup(); Ok(out)
    }
    /// Before a new build takes traffic: everything at rest that it cannot read, all at once.
    pub fn held(&self) -> Vec<String> {
        let nodes: Vec<(String, Saved)> = lock(&self.db.saved).iter().filter(|(_, s)| s.end.is_none() && s.record.is_some()).map(|(k, s)| (k.clone(), s.clone())).collect();
        let mut out: Vec<String> = nodes.iter().filter_map(|(k, s)| match self.readable(k, s) { Err(Fault::Stop(Stop::Held(m))) => Some(m), Err(e) => Some(format!("{k}: {e:?}")), Ok(_) => None }).collect();
        for (k, t) in lock(&self.db.triggers).iter() { if let (true, Some(p), Some(r)) = (t.on, &t.record, &t.registration) { match self.cat.hookers.get(p.uses.as_str()) { Some(h) => if let Err(e) = h.reads(r) { out.push(format!("{k}: registration: {e:?}")) }, None => out.push(format!("{k}: `{}` is not installed", p.uses)) } } } out }
    // ── scopes ──
    /// Runs the members of a scope in order. The held thing dies with the process, so a new life enters again and repeats every member.
    pub async fn scope_run(&self, at: &str, p: &Placed) -> Result<(), Fault> { let at = self.k(at);
        let Some(h) = self.cat.holders.get(p.uses.as_str()) else { return bad("not a scope") };
        let mut life = lock(&self.db.lives).get(&at).cloned().unwrap_or_default(); let seat_of = |n: u32| format!("scope@{n}");
        if let Some(end) = life.end { return end }
        if life.leaving == Some(true) { if let Some((key, _)) = self.db.book.open(&format!("{at}@{}", life.n)).into_iter().next() { return Err(Stop::Unsettled { key, again: false }.into()) } life.end = Some(Ok(())); lock(&self.db.lives).insert(at, life); return Ok(()) }
        // What went through the dead session was never committed: its rows are void. Rows to other services stay and are replayed.
        let (dead, below) = (seat_of(life.n), format!("{at}/")); self.db.book.forget(|r| r.on == dead && r.step.starts_with(&below)); lock(&self.db.saved).retain(|k, _| !k.starts_with(&below));
        life.n += 1; life.leaving = None; let note = |l: &Life| { lock(&self.db.lives).insert(at.clone(), l.clone()); }; note(&life);
        let desk = Desk::new(self.db.book.clone(), format!("{at}@{}/hold", life.n), &self.tenant);
        let (held, live) = h.enter(&p.data, &self.bind(p, Some(desk.clone()), None)?).await?; let lent = Lent { is: h.lends(), seat: Seat::new(&seat_of(life.n), 0, Some(live)) };
        let mut end = Ok(());
        for m in &p.members { match self.drive(format!("{at}/{}", m.name), m.node.clone(), Values::new(), Some(lent.clone())).await { Ok(Outcome::Done(_) | Outcome::Ports(_)) => {} Err(Fault::Stop(Stop::Crash)) => return Err(Stop::Crash.into()), Ok(_) => { end = bad(format!("`{}` waits, and a scope cannot be held that long", m.name)); break } Err(e) => { end = Err(e); break } } }
        life.leaving = Some(end.is_ok()); if matches!(end, Err(Fault::Bad(_))) { life.end = Some(end.clone()) } note(&life);
        h.leave(held, if end.is_ok() { End::Commit } else { End::Undo }).await?; if let Some(x) = desk.verdict() { return Err(x.into()) } if end.is_ok() { life.end = Some(Ok(())); note(&life) } end
    }
    // ── triggers ──
    /// The cursor, the seen ids and the new runs are one commit.
    pub async fn poll_once(&self, id: &str, p: &Placed, die_before_commit: bool) -> Result<(), Fault> { let id = self.k(id);
        let Some(t) = self.cat.pollers.get(p.uses.as_str()) else { return bad("not a poll trigger") };
        let (n, after) = { let mut triggers = lock(&self.db.triggers); let r = triggers.entry(id.clone()).or_default(); (r.commits, r.cursor.clone()) };
        let desk = Desk::new(self.db.book.clone(), format!("{id}/poll/{n}"), &self.tenant);
        let (events, next) = t.poll(&p.data, &self.bind(p, Some(desk), None)?, after).await?; if die_before_commit { return Err(Stop::Crash.into()) }
        let mut triggers = lock(&self.db.triggers); let row = triggers.entry(id).or_default();
        for (eid, e) in events { if row.seen.insert(eid) { row.runs.push(e) } } row.cursor = Some(next); row.commits += 1; Ok(()) }
    pub async fn listen_once(&self, id: &str, p: &Placed, die_before_ack: bool) -> Result<bool, Fault> { let id = self.k(id);
        let Some(t) = self.cat.listeners.get(p.uses.as_str()) else { return bad("not a stream trigger") };
        let store = |eid: String, e: Json| { let mut triggers = lock(&self.db.triggers); let r = triggers.entry(id.clone()).or_default(); if r.seen.insert(eid) { r.runs.push(e) } if die_before_ack { Err(Stop::Crash.into()) } else { Ok(()) } };
        t.one(&p.data, &self.bind(p, None, None)?, &store).await }
    pub async fn options(&self, p: &Placed, at: &str) -> Result<Vec<String>, Fault> { let Some(l) = self.entry(&p.uses).and_then(|e| e.loaders.into_iter().find(|l| l.at == at)) else { return bad("no options there") }; (l.list)(&p.data, &self.bind(p, None, None)?).await }
    /// A registration is a job: same row before the call, same way to end it. The number of the activation makes the second "on" a new act.
    pub async fn hook_on(&self, id: &str, p: &Placed) -> Result<Hooked, Fault> { let id = self.k(id);
        let Some(t) = self.cat.hookers.get(p.uses.as_str()) else { return bad("not a hook") };
        let (n, record) = { let mut all = lock(&self.db.triggers); let r = all.entry(id.clone()).or_default(); if !r.on { r.on = true; r.activation += 1; r.record = Some(p.clone()); r.registration = None } else if r.record.as_ref() != Some(p) { return bad("it is on with other settings; switch it off first") } (r.activation, p.clone()) };
        let at = Hooked { url: format!("https://hooks/{id}/{n}"), secret: format!("secret-{id}-{n}") };
        let desk = Desk::new(self.db.book.clone(), format!("{id}@{n}/on"), &self.tenant); let reg = t.register(&record.data, &self.bind(&record, Some(desk.clone()), None)?, &at).await; if let Some(x) = desk.verdict() { return Err(x.into()) }
        let reg = reg?; if let Some(r) = lock(&self.db.triggers).get_mut(&id) { r.registration = Some(reg) } Ok(at) }
    pub fn hook_post(&self, p: &Placed, r: &Request, at: &Hooked) -> Result<Received<Json>, Fault> { let Some(t) = self.cat.hookers.get(p.uses.as_str()) else { return bad("not a hook") }; t.receive(&p.data, r, at) }
    pub async fn hook_off(&self, id: &str) -> Result<(), Fault> { let key = self.k(id);
        let (n, record, reg) = { let mut all = lock(&self.db.triggers); let r = all.entry(key.clone()).or_default(); if !r.on { return Ok(()) } (r.activation, r.record.clone(), r.registration.clone()) };
        let Some(p) = record else { return Ok(()) }; self.db.book.halt(&format!("{key}@{n}"));
        // Switched on, died before the answer was stored: learn the registration first (same key), then end it.
        let reg = match reg { Some(r) => Some(r), None if self.db.book.below(&format!("{key}@{n}/on")).is_empty() => None, None => match self.hook_on(id, &p).await { Ok(_) => lock(&self.db.triggers).get(&key).and_then(|r| r.registration.clone()), Err(Fault::Stop(Stop::Halted)) => None, Err(e) => return Err(e) } };
        if let (Some(reg), Some(t)) = (reg, self.cat.hookers.get(p.uses.as_str())) { let desk = Desk::ending(self.db.book.clone(), format!("{key}@{n}/off"), &self.tenant); let end = t.unregister(&reg, &self.bind(&p, Some(desk.clone()), None)?).await; if let Some(x) = desk.verdict() { return Err(x.into()) } end? }
        if let Some(r) = lock(&self.db.triggers).get_mut(&key) { r.on = false; r.registration = None } Ok(()) }
}
/// Sources put values into `data`; what arrives is data and stays data.
fn fill(p: &Placed, up: &Values) -> Result<Json, Fault> {
    let mut data = p.data.clone();
    for s in &p.sources { let v = match &s.kind { SourceKind::Reference { node, output } => up.get(node).and_then(|j| if output.is_empty() { Some(j) } else { j.at(output) }).cloned(), SourceKind::Expression(_) => return bad("the prototype has no expressions"), SourceKind::Model { .. } => return bad(format!("{} waits for a model, and this node is no tool", s.place)) };
        let Some(v) = v else { return bad(format!("{}: its source has no value", s.place)) }; data.set(&s.place, v); }
    Ok(data)
}
fn leaves(j: &Json, at: &str, out: &mut Vec<(String, Json)>) { match j { Json::Map(m) if !m.is_empty() || at.is_empty() => for (k, v) in m { leaves(v, &format!("{at}/{k}"), out) }, v => out.push((at.into(), v.clone())) } }
