//! A small engine: freezes, moves, binds, fills, drives the phases. Only what the claims need.
//!
//! The rule: **what rests is a document.** When a step begins, its record is filled (values computed, rows computed, picks resolved to a
//! connection) and stored whole, as a `Call` with its version. Whoever goes on with it, a second life, a cancel, a person who says yes, a newer build,
//! reads that document and moves it by the same steps as any other. So does a request that was begun, and the request that ends a thing.
use crate::{Fault, ability::*, block_on, form::{CallCard, ComponentMetadata, Filled, Secret, Shape, literal}, gate::{Class, Cut, Found, Later, Life, Miss, OpRow, Rule}, json::{Json, digest}, kind::*, record::*, store::*, upgrade, world};
use std::{collections::{BTreeMap, BTreeSet}, sync::{Arc, Mutex}};

/// A chosen connection, checked: what it is asked for is what it gives.
#[derive(Clone)]
pub struct Pinned { pub id: String, lens: Lens, cell: Option<Arc<Cell>> } // the cell only for a scope; every other one is opened when it is needed
type Entries = Arc<BTreeMap<&'static str, ComponentDefinition>>;
pub struct Plan { pub entry: ComponentDefinition, pub record: Record<Pinned> }
struct Seen { entry: ComponentDefinition, holes: Vec<(String, String)> }
impl CallCard for Seen { fn about(&self) -> String { [self.entry.metadata.name, self.entry.metadata.about].iter().filter(|t| !t.is_empty()).copied().collect::<Vec<_>>().join(". ") } fn holes(&self) -> Vec<(String, String)> { self.holes.clone() } }
fn hole(at: &str) -> String { at[1..].replace('/', "_") }
#[derive(Clone, Debug, PartialEq)]
pub struct Refusal { pub at: String, pub why: String }
type Scopes = BTreeMap<String, (ComponentDefinition, Arc<Cell>)>;
struct Opened { cell: Arc<Cell>, watch: Arc<Watch> }
type Flows = Arc<Mutex<BTreeMap<String, (ComponentDefinition, Vec<(String, Call)>)>>>;
pub struct Engine { entries: Entries, flows: Flows, pub space: Space, open: Mutex<BTreeMap<String, Opened>>, /** what streams say, by step: a screen, not a store */ pub screen: Arc<Mutex<BTreeMap<String, Vec<Json>>>> }
/// `token` names the question; an answer to another question is not one to this.
#[derive(Debug, PartialEq)]
pub enum Ended { Done(Json), Waits { on: &'static str, shown: String, token: String }, /** the run is over: `code` is empty when it ended well */ Stops { code: String, why: String } }
/// `On` again with another form is an edit: a new activation first, then the end of the old one. `Clock`: a hook that is about to expire is made anew.
pub enum Moment<'a> { On(&'a Call), Delivery(Vec<(String, String)>, String), Clock, Off }
/// What a person found out about a write whose end nobody knew.
pub enum Settled { Arrived(Json), NeverArrived, GoOnWithoutKnowing }
/// `did`: what had been written before, for the person who reads this.
#[derive(Debug, Default, PartialEq)]
pub struct Cancelled { pub ended: Vec<String>, pub unknown: Vec<String>, pub did: Vec<String> }

// ───────── a form against a record, without decoding: the same answer as `Field::read` ─────────
#[derive(Clone)]
enum Host { Unsaid, Is(String), Later } // Later: it comes from a source; the filled record is checked again
struct Place { at: String, shape: Shape, host: Host, must: bool }
/// Stands for the `url` crate: only what every parser reads alike.
fn host_of(url: &str) -> Result<String, String> {
    let rest = url.strip_prefix("https://").ok_or("an https:// address expected")?; let all = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    if url.chars().any(|c| c.is_control() || c.is_whitespace() || c == '\\') || all.contains('@') { return Err("an address without a user and without odd characters expected".into()) }
    let (h, port) = all.rsplit_once(':').unwrap_or((all, "")); if h.is_empty() || !port.chars().all(|c| c.is_ascii_digit()) { return Err("a host expected".into()) }
    Ok(h.trim_end_matches('.').to_ascii_lowercase())
}
struct Walk<'a> { valued: &'a dyn Fn(&str) -> bool, places: Vec<Place>, bad: Vec<(String, String)> }
impl Walk<'_> {
    fn go(&mut self, shape: Shape, data: &Json, at: String, host: &Host, must: bool) {
        if (self.valued)(&at) { return }
        match shape {
            Shape::Ports(_) | Shape::May(_) => {}
            Shape::Need(_) | Shape::Rows(_) | Shape::Call(_) => self.places.push(Place { at, shape, host: host.clone(), must: must && !matches!(shape, Shape::Rows(_)) }),
            Shape::Maybe(s) => self.go(*s, data, at, host, false),
            Shape::Value(kind) => { let fits = match (kind, data) { ("any", _) => true, (_, Json::Null) => !must, ("text", Json::Str(_)) | ("number", Json::Num(_)) | ("yes or no", Json::Bool(_)) | ("secret", Json::Str(_) | Json::Secret(_)) | ("file", Json::Obj(_)) => true, _ => false };
                if !fits { self.bad.push((at, if *data == Json::Null { "missing".into() } else { format!("{kind} expected, found {data}") })) } }
            Shape::List(s) => match data { Json::List(l) => for (i, v) in l.iter().enumerate() { self.go(*s, v, format!("{at}/{i}"), host, true) }, Json::Null => if must { self.bad.push((at, "missing".into())) }, _ => self.bad.push((at, "a list expected".into())) },
            Shape::Group(f) => { if *data == Json::Null && !must { return } if !matches!(data, Json::Obj(_) | Json::Null) { self.bad.push((at, "a group of fields expected".into())); return }
                if let Json::Obj(o) = data { for k in o.keys() { if !f.iter().any(|s| s.name == k && !matches!(s.shape, Shape::May(_))) { self.bad.push((format!("{at}/{k}"), "the form has no such field".into())) } } }
                for s in f { let here = format!("{at}/{}", s.host); let host = if s.host.is_empty() { host.clone() } else if literal(s.host) { Host::Is(s.host.into()) } else if (self.valued)(&here) { Host::Later } else { match data.get(s.host).str().map(host_of) { Some(Ok(h)) => Host::Is(h), Some(Err(e)) => { self.bad.push((here, e)); Host::Later } None => Host::Unsaid } };
                    self.go(s.shape, data.get(s.name), format!("{at}/{}", s.name), &host, true) } }
            Shape::Choice(f) => match data { Json::Null if !must => {}
                Json::Obj(o) if o.len() == 1 => for (k, v) in o { match f.iter().find(|s| s.name == k) { Some(s) => self.go(s.shape, v, format!("{at}/{k}"), host, true), None => self.bad.push((at.clone(), format!("no variant `{k}`"))) } },
                _ => self.bad.push((at, "exactly one variant expected".into())) },
        }
    }
}
fn lens(entry: ComponentDefinition, want: Want, host: &Host) -> Result<Lens, String> {
    if entry.is(want.key) { return Ok(Arc::new(move |l| (want.direct)(l))) }
    let offers = (entry.offers)(); let (mut major, mut next, mut ups) = (want.major, want.lifts, vec![]);
    loop {
        if let Some((i, o)) = offers.iter().enumerate().find(|(_, o)| o.0 == want.key && o.1 == major) {
            if !o.2.is_empty() { match host { Host::Is(h) if !o.2.contains(&h.as_str()) => return Err(format!("{} serves {}, not {h}", entry.key, o.2.join(", "))), Host::Unsaid => return Err(format!("{} serves only {}, and this form does not say where it goes", entry.key, o.2.join(", "))), _ => {} } }
            return Ok(Arc::new(move |l| ups.iter().rev().try_fold((entry.offered)(i, l)?, |e, up: &fn(Erased) -> Option<Erased>| up(e))));
        }
        let Some(l) = next else { break }; major = l.from; ups.push(l.by); next = l.older;
    }
    Err(match offers.iter().find(|o| o.0 == want.key) { Some(o) => format!("{} gives {}@{}, but {}@{} is asked for", entry.key, o.0, o.1, want.key, want.major), None => format!("{} is no {}", entry.key, want.key) })
}
fn said(out: &[Refusal]) -> String { out.iter().map(|r| format!("{} {}", r.at, r.why)).collect::<Vec<_>>().join("; ") }

impl Engine {
    pub fn new(entries: &[ComponentDefinition], store: Arc<Store>) -> Self { Self::of(entries, store, "home") }
    pub fn of(entries: &[ComponentDefinition], store: Arc<Store>, tenant: &str) -> Self { Self { entries: Arc::new(entries.iter().map(|e| (e.key, *e)).collect()), flows: Flows::default(), space: Space::of(store, tenant), open: Mutex::default(), screen: Arc::default() } }
    /// By its key, or by one that it had before. A saved workflow is a component, too: `flow:<id>`.
    pub fn entry(&self, key: &str) -> Option<ComponentDefinition> { self.entries.get(key).or_else(|| self.entries.values().find(|e| e.is(key))).copied().or_else(|| self.flows.lock().unwrap().get(key).map(|f| f.0)) }
    fn op(&self, key: &str) -> Option<OpRow> { self.entries.values().flat_map(ComponentDefinition::all_sends).find(|s| s.1.op.key == key).map(|s| s.1.op) }
    pub fn save(&self, id: &str, json: &str) { self.space.save(id, Call::parse(json).unwrap()); }
    /// A published workflow: what it takes, what it gives, its steps in order. Its nodes see `$in` and `$node.<name>`.
    pub fn publish(&self, id: &str, v: u32, takes: Shape, gives: Shape, nodes: Vec<(String, Call)>) { let key: &'static str = Box::leak(format!("flow:{id}").into_boxed_str());
        self.flows.lock().unwrap().insert(key.into(), (ComponentDefinition { key, sends: &[], pace: Pace::every(60), was: &[], version: v, kind: "flow", metadata: ComponentMetadata { name: "", about: "" }, own: None, opens_login: "", care: crate::kind::Care::NONE, paste: "", shape: takes, out: gives, kept: Shape::Group(&[]), phases: Phases::Flow, upgrades: &[], offers: Vec::new, offered: |_, _| None }, nodes)); }
    /// Everything that can be chosen, and what it may change outside.
    pub fn catalog(&self) -> Json { let flows: Vec<_> = self.flows.lock().unwrap().values().map(|f| f.0).collect(); Json::List(self.entries.values().map(ComponentDefinition::card).chain(flows.iter().map(|f| { let mut c = f.card(); if let Json::Obj(o) = &mut c { let l = self.may_send(&Call { key: f.key.into(), v: f.version, record: Record::default() }); o.insert("sends".into(), Json::List(l.into_iter().map(Into::into).collect())); } c })).collect()) }
    /// Everything that a filled-in component may change, with all it calls: the body of a loop, the steps of a saved workflow. The tools of an agent are asked for one by one.
    pub fn may_send(&self, c: &Call) -> Vec<String> { let mut out = vec![]; self.sends_of(c, 0, &mut out); out }
    fn sends_of(&self, c: &Call, deep: u8, out: &mut Vec<String>) {
        if deep > 9 { return out.push("a call of itself".into()) } let steps: Vec<Call> = self.flows.lock().unwrap().get(&c.key).map(|f| f.1.iter().map(|n| n.1.clone()).collect()).unwrap_or_default(); for s in &steps { self.sends_of(s, deep + 1, out) }
        if let Some(e) = self.entry(&c.key) { if e.kind == "old" { out.push(format!("{}: not known", c.key)) } for (_, s) in e.all_sends() { let t = format!("{} ({})", s.line, s.told()); if !out.contains(&t) { out.push(t) } } if !e.opens_login.is_empty() { out.push(format!("{}: not known, holds a login itself: {}", c.key, e.opens_login)) } for (_, k) in e.unknown() { let t = format!("{k}: not known"); if !out.contains(&t) { out.push(t) } } }
        fn calls<'a>(r: &'a Record, all: &mut Vec<&'a Call>) { for s in r.sources() { match s { Source::Call { call, .. } => all.push(call), Source::Rows { rows, .. } => for r in rows { calls(&r.record, all) }, _ => {} } } } let mut all = vec![]; calls(&c.record, &mut all); for c in all { self.sends_of(c, deep + 1, out) }
    }

    // ───────── binding: pure; opens nothing ─────────
    /// Everything that is missing or wrong, at once; or the plan. Before the run on the document, and once more on the filled record.
    pub fn bind(&self, call: &Call, scopes: &Scopes) -> Result<Plan, Vec<Refusal>> { let mut out = vec![]; let p = self.bind_call(call, "", false, scopes, &mut vec![], &mut out); match p { Some(p) if out.is_empty() => Ok(p), _ => Err(out) } }
    fn bind_call(&self, call: &Call, here: &str, tool: bool, scopes: &Scopes, way: &mut Vec<String>, out: &mut Vec<Refusal>) -> Option<Plan> {
        let Some(entry) = self.entry(&call.key) else { out.push(Refusal { at: here.into(), why: format!("no component `{}`", call.key) }); return None };
        if entry.version != call.v { out.push(Refusal { at: here.into(), why: if call.v > entry.version { format!("written by a newer build: version {}, this is {}", call.v, entry.version) } else { format!("written for version {}, this is {}: upgrade first", call.v, entry.version) } }); return None }
        Some(Plan { entry, record: self.bind_record(entry.shape, &call.record, here, tool, scopes, way, out)? })
    }
    /// A saved connection as this build reads it, with everything below it. A missing or revoked credential two levels down is found here.
    fn known(&self, id: &str, way: &mut Vec<String>) -> Result<(ComponentDefinition, Call), String> {
        if way.iter().any(|w| w == id) { return Err(format!("{} goes round", way.join(" -> "))) }
        let call = self.space.connection(id).ok_or_else(|| format!("no connection {id}"))?; if self.space.has(&format!("con/{id}/revoked")) { return Err(format!("{id} was revoked")) }
        let call = self.upgrade(call, &mut vec![]).map_err(|e| format!("{id}: {e}"))?;
        way.push(id.into()); let mut out = vec![]; let p = self.bind_call(&call, "", false, &Scopes::new(), way, &mut out); way.pop();
        match p { Some(p) if out.is_empty() => Ok((p.entry, call)), _ => Err(format!("{id}: {}", said(&out))) }
    }
    fn pin(&self, c: &Chosen, want: Want, host: &Host, way: &mut Vec<String>) -> Result<Pinned, String> {
        let (entry, _) = self.known(&c.id, way)?; if !entry.is(&c.of) { return Err(format!("{} is a {} now, not a {}", c.id, entry.key, c.of)) }
        // the owner of a login has said where it may go: what does not say where it goes gets none
        let only = self.space.kept(&format!("con/{}/hosts", c.id)); if let Some(only) = &only { let fits = |h: &str| only.list().iter().filter_map(Json::str).any(|o| o == h || o.strip_prefix("*.").is_some_and(|d| h.strip_suffix(d).is_some_and(|b| b.ends_with('.')))); match host { Host::Is(h) if !fits(h) => return Err(format!("{} may not go to {h}: its owner has not allowed it", c.id)), Host::Unsaid => return Err(format!("{} may go only where its owner allowed, and this form does not say where it goes", c.id)), _ => {} } }
        Ok(Pinned { id: c.id.clone(), cell: None, lens: lens(entry, want, host)? })
    }
    #[allow(clippy::too_many_arguments)] // the state of one walk
    fn bind_record(&self, shape: Shape, rec: &Record, here: &str, tool: bool, scopes: &Scopes, way: &mut Vec<String>, out: &mut Vec<Refusal>) -> Option<Record<Pinned>> {
        let valued = |at: &str| rec.source(at).is_some_and(Source::is_value); let mut w = Walk { valued: &valued, places: vec![], bad: vec![] };
        w.go(shape, rec.data(), String::new(), &Host::Unsaid, true); let (spots, bad) = (w.places, w.bad);
        let mut no = |at: &str, why: String| out.push(Refusal { at: format!("{here}{at}"), why });
        for (at, why) in bad { no(&at, why) }
        for p in &spots {
            match rec.source(&p.at) { None if p.must => no(&p.at, match p.shape { Shape::Need(w) => format!("choose a {}", w.key), _ => "missing".into() }), Some(Source::Open { hint, .. }) => no(&p.at, format!("choose again ({hint})")), _ => {} }
            if *rec.data().at(&p.at, false).unwrap_or(&Json::Null) != Json::Null { no(&p.at, "data stands where only a connection or a record can be".into()) }
        }
        let mut sources = vec![];
        for s in rec.sources() {
            let at = s.at().to_string(); let spot = spots.iter().find(|p| p.at == at);
            if s.is_value() && shape.at(&at).is_none_or(|s| s.holds_need()) && !shape_of_list(shape, &at) { out.push(Refusal { at: format!("{here}{at}"), why: "a connection, or a group that holds one, cannot be computed".into() }); continue }
            let mut no = |why: String| out.push(Refusal { at: format!("{here}{at}"), why });
            if !tool && matches!(s, Source::Model { .. }) { no("only the call of a tool has a place for a model".into()); continue }
            sources.push(match (s, spot.map(|p| (p.shape, &p.host))) {
                (Source::Expression { text, .. }, _) => Source::Expression { at, text: text.clone() }, (Source::Reference { node, output, .. }, _) => Source::Reference { at, node: node.clone(), output: output.clone() }, (Source::Model { about, .. }, _) => Source::Model { at, about: about.clone() },
                (Source::Use { pin, .. }, Some((Shape::Need(w), host))) => match self.pin(pin, w, host, way) { Ok(pin) => Source::Use { at, pin }, Err(e) => { no(e); continue } },
                (Source::Scope { node, .. }, Some((Shape::Need(w), host))) => match scopes.get(node).ok_or(format!("`{node}` is no scope around this node")).and_then(|(e, c)| Ok(Pinned { id: node.clone(), cell: Some(c.clone()), lens: lens(*e, w, host)? })) { Ok(pin) => Source::Use { at, pin }, Err(e) => { no(e); continue } },
                (Source::Pick { by, among, .. }, Some((Shape::Need(w), host))) => { let mut all = vec![]; for (n, m) in among { match m { Member::Is(c) => match self.pin(c, w, host, way) { Ok(p) => all.push((n.clone(), Member::Is(p))), Err(e) => no(format!("{n}: {e}")) }, Member::Open(h) => no(format!("{n}: choose again ({h})")) } } Source::Pick { at, by: by.clone(), among: all } }
                (Source::Rows { rows, .. }, Some((Shape::Rows(s), _))) => { let mut all = vec![]; for r in rows { if let Some(record) = self.bind_record(*s, &r.record, &format!("{here}{at}[{}]", r.name), false, scopes, way, out) { all.push(Row { name: r.name.clone(), record }) } } Source::Rows { at, rows: all } }
                (Source::Each { over, name, row, .. }, Some((Shape::Rows(s), _))) => match self.bind_record(*s, row, &format!("{here}{at}[*]"), false, scopes, way, out) { Some(r) => Source::Each { at, over: over.clone(), name: name.clone(), row: Box::new(r) }, None => continue },
                (Source::Call { call, .. }, Some((Shape::Call(want), _))) => match self.bind_call(call, &format!("{here}{at}"), true, scopes, way, out) { Some(p) if !p.entry.out.fits(want) => { out.push(Refusal { at: format!("{here}{at}"), why: format!("{} gives {}, and {} is asked for", call.key, p.entry.out.told(), want.told()) }); continue } Some(p) => Source::Call { at, call: Box::new(crate::record::Call { key: call.key.clone(), v: call.v, record: p.record }) }, None => continue },
                (Source::Open { .. }, _) => continue,
                _ => { no("the form has no such place for this source".into()); continue }
            });
        }
        Record::new(rec.data().clone(), sources).map_err(|why| out.push(Refusal { at: here.into(), why })).ok()
    }

    // ───────── live things ─────────
    fn cell(&self, id: &str) -> Result<Arc<Cell>, Fault> {
        let to = self.place_of(id).to_string(); let found = self.open.lock().unwrap().get(id).map(|o| (o.cell.clone(), o.cell.to() == to && !o.cell.revoked())); // in real life: the revision of the row
        if let Some((cell, same)) = found { if !same { self.again(id)?; } return Ok(cell) } // saved by another worker that could not tell this one
        let (live, watch) = self.make(id)?; let cell = Cell::at(id, live, to, false); self.open.lock().unwrap().insert(id.into(), Opened { cell: cell.clone(), watch }); Ok(cell)
    }
    fn opening(&self, id: &str) -> (Arc<Watch>, Seed) { let n = num(self.space.kept(&format!("con/{id}/opened"))); (Arc::default(), Life::new(self.space.clone(), &format!("con/{id}/{n}"), false, false)) }
    /// Where a connection leads: its record without secrets and tuning, the credentials it names with the number of their account, and all it stands on. A document, so a new build can still compare it.
    fn place_of(&self, id: &str) -> Json { let Some(c) = self.space.connection(id) else { return Json::Null }; let c = self.upgrade(c.clone(), &mut vec![]).unwrap_or(c); let (mut u, mut below) = (vec![], vec![]); c.record.uses("", &mut u);
        for (_, p) in u { below.push(Json::obj([("account", num(self.space.kept(&format!("con/{}/account", p.id))).into()), ("is", if self.space.connection(&p.id).and_then(|c| self.entry(&c.key)).is_some_and(|e| e.kind != "grant" && e.kind != "consented") { self.place_of(&p.id) } else { Json::Null })])) }
        self.placed(c, Json::List(below)) }
    fn placed(&self, c: Call, below: Json) -> Json { let shape = self.entry(&c.key).map_or(Shape::Value("any"), |e| e.shape); let (d, s) = c.record.into_parts(); Json::obj([("call", Record::new(shape.place(&d), s.clone()).map_or_else(|_| d.clone(), |record| Call { key: c.key, v: c.v, record }.write())), ("below", below)]) }
    /// A place that an older build wrote down, as this one would.
    fn placed_now(&self, old: &Json) -> Json { let below = Json::List(old.get("below").list().iter().map(|b| Json::obj([("account", b.get("account").clone()), ("is", if *b.get("is") == Json::Null { Json::Null } else { self.placed_now(b.get("is")) })])).collect());
        match Call::read(old.get("call")).and_then(|c| self.upgrade(c, &mut vec![])) { Ok(c) => self.placed(c, below), Err(_) => old.clone() } }
    fn still_there(&self, id: &str, to: &Json) -> bool { self.placed_now(to) == self.place_of(id) }
    fn make(&self, id: &str) -> Result<(AnyArc, Arc<Watch>), Fault> {
        let (entry, call) = self.known(id, &mut vec![]).map_err(Fault::Bad)?; let plan = self.bind(&call, &Scopes::new()).map_err(|r| Fault::bad(said(&r)))?; let (watch, life) = self.opening(id);
        let live = match entry.phases {
            Phases::Supply(f) => block_on(f(self.fill(&plan.record, &watch)?, life))?.0,
            Phases::Consent { open, .. } => { let t = self.space.kept(&format!("con/{id}/tokens")).ok_or_else(|| Fault::bad(format!("{id}: nobody has given consent yet")))?; block_on(open(self.fill(&plan.record, &watch)?, t, life))?.0 }
            Phases::Pool(f) => { let me = Self { entries: self.entries.clone(), flows: self.flows.clone(), space: self.space.clone(), open: Mutex::default(), screen: self.screen.clone() }; let id = id.to_string(); let first = self.fill(&plan.record, &watch)?; drop(first);
                let cells: Vec<_> = { let mut u = vec![]; plan.record.uses("", &mut u); u.into_iter().map(|(_, p)| Ok((p.id.clone(), self.cell(&p.id)?))).collect::<Result<_, Fault>>()? };
                f(Arc::new(move || { let (watch, life) = me.opening(&id); Ok((me.fill_with(&plan.record, &watch, &cells)?, watch, life)) }), entry.care.reset) }
            _ => return Err(Fault::bad(format!("{id} gives nothing that lives"))),
        };
        watch.close(); Ok((live, watch))
    }
    /// A saved connection changed, or its token was renewed: the same account, so what is open goes on. Returns whose `run` had to run again.
    pub fn rotate(&self, id: &str, json: &str) -> Result<Vec<String>, Fault> { self.save(id, json); self.space.forget(&format!("con/{id}/revoked")); self.again(id) }
    /// The person says that it is another account now: a key means nothing there, and an open write waits for a person.
    pub fn rotate_to_another_account(&self, id: &str, json: &str) -> Result<Vec<String>, Fault> { let k = format!("con/{id}/account"); self.space.keep(&k, Json::Num(num(self.space.kept(&k)) + 1)); self.rotate(id, json) }
    fn again(&self, id: &str) -> Result<Vec<String>, Fault> {
        let mut again = vec![id.to_string()]; let mut todo = vec![id.to_string()];
        while let Some(id) = todo.pop() {
            if !self.open.lock().unwrap().contains_key(&id) { continue }
            let to = self.place_of(&id).to_string(); let (live, watch) = self.make(&id)?; let mut open = self.open.lock().unwrap(); if let Some(o) = open.get_mut(&id) { o.watch = watch; o.cell.moved(to); o.cell.publish(live); }
            for (n, o) in open.iter() { if (o.watch.stale() || o.cell.revoked() && self.stands_on(n, &id)) && !todo.contains(n) { todo.push(n.clone()); again.push(n.clone()) } }
        }
        Ok(again)
    }
    fn stands_on(&self, id: &str, below: &str) -> bool { let mut u = vec![]; let c = self.space.connection(id); if let Some(c) = &c { c.record.uses("", &mut u) } u.iter().any(|(_, p)| p.id == below || self.stands_on(&p.id, below)) }
    /// A stolen secret. Written down first, so that no process opens it again; then everything that stands on it is shut, whoever holds it.
    /// Without waiting: a call on the wire is cut, and if it was a write, its end is unknown.
    pub fn revoke(&self, id: &str) -> Vec<String> { self.space.keep(&format!("con/{id}/revoked"), Json::Bool(true)); let mut gone = vec![id.to_string()]; for (n, o) in self.open.lock().unwrap().iter() { if n == id || self.stands_on(n, id) { o.cell.revoke(); if n != id { gone.push(n.clone()) } } } gone }
    /// The owner of a login says where it may go. `None`: anywhere.
    pub fn allow(&self, id: &str, hosts: &[&str]) { self.space.keep(&format!("con/{id}/hosts"), Json::List(hosts.iter().map(|h| (*h).into()).collect())) }
    /// The button "check". `Ok` holds what the author wants to show: whose account it is, the version of the server.
    pub async fn check(&self, id: &str) -> Result<String, Fault> { let (e, _) = self.known(id, &mut vec![]).map_err(Fault::Bad)?; let f = e.care.check.ok_or_else(|| Fault::bad(format!("{} cannot be checked", e.key)))?; let live = self.cell(id)?.get().1.ok_or_else(|| Fault::Revoked(id.into()))?; f(live).await }
    /// Here first, so that nobody uses it any more; then at the service, until it is through: `Revokes` holds only writes that bear a repeat. `false`: the service offers nothing, or it is done.
    pub async fn revoke_at_service(&self, id: &str) -> Result<bool, Fault> { self.revoke(id); let (k, call) = (format!("con/{id}/tokens"), self.space.connection(id).ok_or_else(|| Fault::bad(format!("no connection {id}")))?); let call = self.upgrade(call, &mut vec![]).map_err(Fault::Bad)?;
        let (Some(f), Some(t)) = (self.entry(&call.key).and_then(|e| e.care.revoke), self.space.kept(&k)) else { return Ok(false) }; let plan = self.bind(&call, &Scopes::new()).map_err(|r| Fault::bad(said(&r)))?;
        f(self.fill(&plan.record, &Arc::default())?, t, Life::new(self.space.clone(), &format!("con/{id}/revoke"), false, true)).await?; self.space.die("before the commit")?; self.space.drop_one(&k); Ok(true) }
    pub fn used_by(&self, id: &str) -> Vec<String> { let mut out = vec![]; for (n, c) in self.space.connections() { let mut u = vec![]; c.record.uses("", &mut u); out.extend(u.into_iter().filter(|(_, p)| p.id == id).map(|(at, _)| format!("{n}{at}"))) } out }
    // consent of a person on another page
    pub fn consent_page(&self, id: &str) -> Result<String, Fault> { let (e, watch, f) = self.consent(id)?; let Phases::Consent { page, .. } = e.phases else { return Err(Fault::bad("no consent needed")) }; page(self.fill(&f.record, &watch)?, &format!("https://nebula/back/{}/{id}", self.space.tenant)) }
    pub async fn consent_back(&self, id: &str, code: &str) -> Result<(), Fault> { let (e, watch, f) = self.consent(id)?; let Phases::Consent { trade, .. } = e.phases else { return Err(Fault::bad("no consent needed")) }; let n = num(self.space.kept(&format!("con/{id}/opened"))); let (_, life) = self.opening(id);
        let t = trade(self.fill(&f.record, &watch)?, Secret::new(code), format!("https://nebula/back/{}/{id}", self.space.tenant), life).await?; self.space.commit(vec![(format!("con/{id}/tokens"), t), (format!("con/{id}/opened"), Json::Num(n + 1))]); self.again(id).map(drop) }
    /// A refresh token is spent by being used: a write with a row. The new tokens and the next number are one commit.
    pub async fn renew(&self, id: &str) -> Result<Vec<String>, Fault> { let (e, watch, f) = self.consent(id)?; let Phases::Consent { renew, .. } = e.phases else { return Err(Fault::bad("nothing to renew")) }; let n = num(self.space.kept(&format!("con/{id}/opened"))); let (_, life) = self.opening(id); let t = self.space.kept(&format!("con/{id}/tokens")).ok_or_else(|| Fault::bad("no consent yet"))?;
        let t = renew(self.fill(&f.record, &watch)?, t, life).await?; self.space.die("before the commit")?; self.space.commit(vec![(format!("con/{id}/tokens"), t), (format!("con/{id}/opened"), Json::Num(n + 1))]); self.again(id) }
    fn consent(&self, id: &str) -> Result<(ComponentDefinition, Arc<Watch>, Plan), Fault> { let (e, c) = self.known(id, &mut vec![]).map_err(Fault::Bad)?; Ok((e, Arc::default(), self.bind(&c, &Scopes::new()).map_err(|r| Fault::bad(said(&r)))?)) }

    // ───────── upgrades ─────────
    /// Every record moves by the steps of its own component; a tool by those of the tool, never by those of the agent. A tool whose plugin is missing stays as it is.
    pub fn upgrade(&self, mut call: Call, said: &mut Vec<String>) -> Result<Call, String> {
        let Some(entry) = self.entry(&call.key) else { said.push(format!("kept: no component `{}`", call.key)); return Ok(call) }; call.key = entry.key.into();
        for u in entry.upgrades { if u.to > call.v { call.record = upgrade::apply(call.record, u.steps, said)?; call.v = u.to } }
        call.record = self.upgrade_inside(call.record, said)?; Ok(call)
    }
    fn upgrade_inside(&self, rec: Record, said: &mut Vec<String>) -> Result<Record, String> {
        let (data, mut sources) = rec.into_parts();
        for s in &mut sources { match s { Source::Rows { rows, .. } => for r in rows { r.record = self.upgrade_inside(r.record.clone(), said)? }, Source::Each { row, .. } => **row = self.upgrade_inside((**row).clone(), said)?, Source::Call { call, .. } => **call = self.upgrade((**call).clone(), said)?, _ => {} } }
        Record::new(data, sources)
    }
    /// What rested (`{"v":1,"ticket":..}`), as this build reads it.
    fn wake(&self, e: ComponentDefinition, rested: &Json) -> Result<Json, Fault> {
        let stop = |t: String| Fault::Unknown(format!("{}: this build cannot go on with what an earlier one kept: {t}", e.key));
        let Json::Num(v) = rested.get("v") else { return Err(stop("no version".into())) }; if *v > i64::from(e.version) { return Err(stop(format!("it was kept by a newer build, version {v}"))) }
        let Shape::Group([spot]) = e.kept else { return Err(stop("nothing is kept".into())) };
        // the old name of the kept thing is the name of its kind, and that never changes: only what is inside moves
        let mut rec = Record::new(Json::obj([(spot.name, rested.get(spot.name).clone())]), vec![]).map_err(stop)?;
        for u in e.upgrades { if i64::from(u.to) > *v { rec = upgrade::apply(rec, u.kept, &mut vec![]).map_err(stop)? } }
        let mut w = Walk { valued: &|_| false, places: vec![], bad: vec![] }; w.go(e.kept, rec.data(), String::new(), &Host::Unsaid, true);
        match w.bad.first() { None => Ok(rec.data().get(spot.name).clone()), Some((at, why)) => Err(stop(format!("{at}: {why}"))) }
    }
    fn rest(e: ComponentDefinition, v: Json, more: Vec<(&str, Json)>) -> Json { let Shape::Group([spot]) = e.kept else { return Json::Null }; let mut o = BTreeMap::from([("v".to_string(), Json::Num(e.version.into())), (spot.name.to_string(), v)]); o.extend(more.into_iter().map(|(k, v)| (k.to_string(), v))); Json::Obj(o) }
    /// Before a new build takes traffic: everything that rests, and whether this build can go on with it, also with the requests that are open or wait to end something.
    pub fn resting(&self) -> Vec<(String, Result<(), String>)> {
        self.space.keys("").into_iter().filter_map(|k| k.strip_suffix("/filled").map(str::to_string)).filter(|w| !["done", "ended", "refused"].iter().any(|e| self.space.has(&format!("{w}/{e}")))).map(|w| { let check = || -> Result<(), Fault> {
            let (e, _, _) = self.resume(&w, &Scopes::new())?; for k in ["ticket", "sub", "mark"] { if let Some(r) = self.space.kept(&format!("{w}/{k}")) { self.wake(e, &r)?; for o in Later::read(r.get("end")).0 { self.op(&o.op).ok_or_else(|| Fault::bad(format!("nothing here can send `{}`", o.line)))?; } } }
            for (_, r) in self.space.rows(&format!("{w}:")) { if let LedgerRow::Maybe { act, .. } = r { let op = self.op(&act.op).ok_or_else(|| Fault::bad(format!("nothing here can send `{}` again", act.line)))?; if let Some(a) = act.ask { let a = op.lift(act.v, a).map_err(Fault::Bad)?; let mut w = Walk { valued: &|_| false, places: vec![], bad: vec![] }; w.go(op.shape, &a, String::new(), &Host::Unsaid, true); if let Some((at, why)) = w.bad.first() { return Err(Fault::bad(format!("the open request `{}`: {at} {why}", act.line))) } } } }
            for part in ["turn", "page"] { if let Some(r) = self.space.keys(&format!("{w}/{part}/")).iter().rfind(|k| k.matches('/').count() == w.matches('/').count() + 2).and_then(|k| self.space.kept(k)) && *r.get("v") != Json::Null { self.wake(e, &r)?; } } Ok(()) };
            let r = check().map_err(|e| e.to_string()); (w, r) }).collect()
    }

    // ───────── freezing and filling ─────────
    /// The record with everything computed: values stand in `data`, computed rows are rows, a picked name is its connection. What a model fills stays open.
    fn freeze(&self, call: &Call, scope: &Json) -> Result<Call, Fault> { Ok(Call { key: call.key.clone(), v: call.v, record: freeze(&call.record, scope)? }) }
    fn fill(&self, rec: &Record<Pinned>, watch: &Arc<Watch>) -> Result<Filled, Fault> { self.fill_with(rec, watch, &[]) }
    fn fill_with(&self, rec: &Record<Pinned>, watch: &Arc<Watch>, open: &[(String, Arc<Cell>)]) -> Result<Filled, Fault> {
        let mut tree = Filled::of(rec.data().clone());
        for s in rec.sources() { let v = match s {
            Source::Use { pin, .. } => { let cell = match (&pin.cell, open.iter().find(|o| o.0 == pin.id)) { (Some(c), _) | (None, Some((_, c))) => c.clone(), _ => self.cell(&pin.id)? }; Filled::Live(Link { cell, lens: pin.lens.clone(), watch: watch.clone() }) }
            Source::Rows { at, rows } => Filled::Rows(at.clone(), rows.iter().map(|r| Ok((r.name.clone(), self.fill_with(&r.record, watch, open)?))).collect::<Result<_, Fault>>()?),
            Source::Call { at, call } => Filled::Call(at.clone(), Arc::new(Seen { entry: self.entry(&call.key).ok_or_else(|| Fault::bad("no component"))?, holes: call.record.sources().iter().filter_map(|s| match s { Source::Model { at, about } => Some((hole(at), about.clone())), _ => None }).collect() })),
            _ => return Err(Fault::bad(format!("{} is not filled", s.at()))),
        }; tree.set(s.at(), v)?; }
        Ok(tree)
    }
    /// The filled record is checked before it is stored; what is wrong with it is an answer (to a model, too), and nothing has begun. Its secrets lie under the seal.
    fn begin(&self, who: &str, filled: &Call, scopes: &Scopes) -> Result<(), Fault> { let now = self.upgrade(filled.clone(), &mut vec![]).map_err(Fault::Bad)?; self.bind(&now, scopes).map_err(|r| Fault::bad(said(&r)))?; self.space.keep(&format!("{who}/filled"), self.sealed(&now).write()); Ok(()) }
    fn sealed(&self, c: &Call) -> Call { Call { key: c.key.clone(), v: c.v, record: self.entry(&c.key).map_or_else(|| c.record.clone(), |e| self.seal_in(e.shape, &c.record)) } }
    fn seal_in(&self, shape: Shape, r: &Record) -> Record { let (d, mut s) = r.clone().into_parts(); for s in &mut s { match s { Source::Call { call, .. } => **call = self.sealed(call), Source::Rows { at, rows } => if let Some(Shape::Rows(of)) = shape.at(at).map(Shape::bare) { for r in rows { r.record = self.seal_in(*of, &r.record) } }, _ => {} } } Record::new(shape.seal(&d), s).unwrap_or_else(|_| r.clone()) }
    /// The stored record of a step that has begun, moved to this build and bound.
    fn resume(&self, who: &str, scopes: &Scopes) -> Result<(ComponentDefinition, Call, Plan), Fault> {
        let old = self.space.kept(&format!("{who}/filled")).ok_or_else(|| Fault::bad(format!("{who} has not begun")))?;
        let stop = |t: String| Fault::Unknown(format!("{who}: this build cannot go on with what was begun: {t}")); // never an answer: another build, or a person, can
        let call = self.upgrade(Call::read(&old).map_err(stop)?, &mut vec![]).map_err(stop)?; let plan = self.bind(&call, scopes).map_err(|r| stop(said(&r)))?; Ok((plan.entry, call, plan))
    }

    // ───────── requests that are open ─────────
    fn live_for(&self, op: &OpRow, on: &str) -> Result<(Arc<Cell>, Erased), Fault> { let cell = self.cell(on)?; let e = self.space.connection(on).and_then(|c| self.entry(&c.key)).ok_or_else(|| Fault::bad(format!("no connection {on}")))?; let live = cell.get().1.ok_or_else(|| Fault::Revoked(on.into()))?;
        let l = (op.live)((e.offers)().len(), e.offered, &live).ok_or_else(|| Fault::bad(format!("{on} cannot take `{}`", op.key)))?; Ok((cell, l)) }
    /// What an earlier life began and nobody knows the end of is sent again first: the stored request, under the same key, to the same place. The body is not asked, so it may have changed.
    /// `true`: the answer was lost once more.
    async fn resend(&self, who: &str) -> Result<bool, Fault> {
        let mut lost = false; let end = who.rsplit('/').next().is_some_and(|t| t.starts_with('~'));
        for (key, row) in self.space.rows(&format!("{who}:")) {
            let LedgerRow::Maybe { act, class, on, to, at } = row else { continue }; let stop = |t: String| Fault::Unknown(format!("{}: {t}", act.line));
            let Some(ask) = act.ask.clone() else { if class == Class::Never { return Err(Fault::Unknown(act.line)) } continue }; // it held a secret: the body has to make the same one again
            let op = self.op(&act.op).ok_or_else(|| stop("nothing here can send it again".into()))?; let ask = op.lift(act.v, ask).map_err(stop)?;
            if !self.still_there(&on, &Json::parse(&to).unwrap_or_default()) { return Err(stop("the connection was changed since it was sent; its key means nothing at another address".into())) }
            let (cell, live) = self.live_for(&op, &on).map_err(|e| if let Fault::Revoked(_) = e { e } else { stop(e.to_string()) })?; self.space.fenced()?;
            if class == Class::Never || class == Class::Keyed && world::now() - at > op.lasts_s {
                match (op.find)(live, ask, self.space.outside(&key)).await { Ok(Found::Arrived(a)) => self.space.set_row(&key, Some(LedgerRow::done(act, &a.0))), Ok(Found::NeverArrived) => self.space.set_row(&key, None), _ if class == Class::Never => return Err(Fault::Unknown(act.line)), _ => return Err(stop("the service has forgotten its key by now".into())) } continue }
            let got = Cut { fut: (op.send)(live, ask.clone(), self.space.outside(&key)), cell: &cell }.await; self.space.die("after the send")?;
            match got { Ok(Ok(v)) => self.space.set_row(&key, Some(LedgerRow::done(act, &v))), Ok(Err(Miss::Gone(_))) if end => self.space.set_row(&key, Some(LedgerRow::done(act, &Json::Null))), Ok(Err(Miss::Unknown(_))) => lost = true,
                Ok(Err(m)) => { let (_, live) = self.live_for(&op, &on)?; match (op.find)(live, ask, self.space.outside(&key)).await { Ok(Found::Arrived(a)) => self.space.set_row(&key, Some(LedgerRow::done(act, &a.0))), Ok(Found::NeverArrived) => self.space.set_row(&key, None), _ => return Err(stop(format!("sent again, and refused: {}", Fault::from(m)))) } } Err(id) => return Err(stop(format!("cut because {id} was revoked"))) } // a refused repeat says nothing about the first attempt
        }
        Ok(lost)
    }
    /// Lives, one after another, until every row they began has an end.
    async fn live<T>(&self, who: &str, body: impl Fn(Seed) -> Result<Out<T>, Fault>) -> Result<T, Fault> { self.lives(who, false, body).await }
    /// `waits`: a life may end at a question; what it has read is kept whole, because days can pass before the next one.
    async fn lives<T>(&self, who: &str, waits: bool, body: impl Fn(Seed) -> Result<Out<T>, Fault>) -> Result<T, Fault> {
        for n in 1.. {
            if self.resend(who).await? { if n >= 3 { return Err(Fault::Unknown(self.unsettled(who).join(", "))) } continue }
            let life = Life::of(self.space.clone(), who, false, true, waits); let got = match body(life) { Ok(f) => f.await, Err(e) => Err(e) };
            if matches!(got, Err(Fault::Crash | Fault::Revoked(_))) { return got }
            if n < 3 && !self.unsettled(who).is_empty() { continue } // whatever the body made of it, an open row is an unknown end
            let open = self.unsettled(who); if !open.is_empty() { return Err(match got { Err(Fault::Unknown(t)) => Fault::Unknown(t), _ => Fault::Unknown(open.join(", ")) }) }
            let rows = self.space.rows(&format!("{who}:")); let left = rows.iter().find_map(|(_, r)| if let LedgerRow::Left { act } = r { Some(act.line.clone()) } else { None }); let did = did(&rows);
            return match (got, left) { (Err(e), Some(l)) if e.is_answer() => Err(Fault::Unknown(l)), // a person let it go on without knowing: then a failure is not known to be one
                (Err(e), _) if e.is_answer() && !did.is_empty() => Err(Fault::Bad(format!("{e}; already done: {}", did.join(", ")))), (got, _) => got }
        }
        unreachable!()
    }
    fn unsettled(&self, who: &str) -> Vec<String> { self.space.rows(&format!("{who}:")).into_iter().filter_map(|(_, r)| if let LedgerRow::Maybe { act, .. } = r { Some(act.line) } else { None }).collect() }
    /// A person has looked at the service, or takes back an answer: every row but a finished one.
    pub fn settle(&self, key: &str, how: Settled) -> bool { let Some(LedgerRow::Maybe { act, .. } | LedgerRow::Refused { act, .. } | LedgerRow::Left { act }) = self.space.row(key) else { return false }; self.space.set_row(key, match how { Settled::Arrived(reply) => Some(LedgerRow::done(act, &reply)), Settled::NeverArrived => None, Settled::GoOnWithoutKnowing => Some(LedgerRow::left(act)) }); true }
    /// Requests that were made earlier to be sent now. With the place they were made for: a ticket knows its address.
    fn pinned(&self, l: &Later) -> Json { Json::List(l.write().list().iter().map(|o| { let mut o = o.clone(); let to = self.place_of(o.get("on").str().unwrap_or("")); if let Json::Obj(m) = &mut o { m.insert("to".into(), to); } o }).collect()) }
    fn same_places(&self, l: &Json) -> Result<(), Fault> { for o in l.list() { if !self.still_there(o.get("on").str().unwrap_or(""), o.get("to")) { return Err(Fault::Unknown(format!("{}: the connection leads somewhere else now", o.get("line").str().unwrap_or("")))) } } Ok(()) }
    async fn carry(&self, who: &str, tag: &str, l: &Json) -> Result<(), Fault> {
        self.same_places(l)?; let l = Later::read(l); self.live(&format!("{who}/~{tag}"), |life| {
            let all = l.0.iter().map(|o| { let stop = |t: String| Fault::Unknown(format!("{}: {t}", o.line)); let op = self.op(&o.op).ok_or_else(|| stop("nothing here can send it".into()))?; let ask = op.lift(o.v, o.ask.clone()).map_err(stop)?; let (cell, live) = self.live_for(&op, &o.on).map_err(|e| stop(e.to_string()))?; Ok((o.name.clone(), Act::of(o.line.clone(), &o.on, op.key, op.version, ask.clone()), op, ask, cell, live)) }).collect::<Result<Vec<_>, Fault>>()?;
            Ok(Box::pin(async move { for (i, (name, act, op, ask, cell, live)) in all.into_iter().enumerate() { life.write(format!("{name}/{i}"), act, Rule { each: false, end: true, class: op.class }, &cell, Box::new(move |key| (op.send)(live, ask, key))).await?; } Ok(()) })) }).await
    }
    fn holds(&self, who: &str) -> Vec<String> { self.space.keys(&format!("{who}/")).into_iter().filter(|k| k.contains("/hold/")).collect() }
    /// What a step left open is ended by the requests it held ready.
    async fn undo(&self, who: &str) -> Result<bool, Fault> { let all = self.holds(who); for k in &all { let l = self.space.kept(k).unwrap_or_default(); let (w, n) = k.split_once("/hold/").unwrap_or((k, "")); self.carry(w, &format!("undo-{n}"), &self.pinned(&Later::read(&l))).await?; self.space.forget(k) } Ok(!all.is_empty()) }

    // ───────── the drivers, one for each kind ─────────
    pub async fn step(&self, who: &str, doc: &Call, scope: &Json) -> Result<Ended, Fault> { self.enter(who, || self.freeze(doc, scope), &Scopes::new()).await }
    async fn enter(&self, who: &str, first: impl FnOnce() -> Result<Call, Fault>, scopes: &Scopes) -> Result<Ended, Fault> {
        let s = &self.space; if let Some(v) = s.kept(&format!("{who}/done")) { return Ok(Ended::Done(v)) } if let Some(v) = s.kept(&format!("{who}/stop")) { return Ok(Ended::Stops { code: v.get("code").str().unwrap_or("").into(), why: v.get("why").str().unwrap_or("").into() }) } if self.closing(who) { return Err(Fault::Closed(format!("{who} is being ended"))) }
        if !s.has(&format!("{who}/filled")) { self.begin(who, &first()?, scopes)? }
        match self.drive(who, scopes).await { Ok(Ended::Done(v)) if v.has_secret() => Err(Fault::Unknown(format!("{who}: its result holds a secret and is not stored"))), Ok(Ended::Done(v)) => { s.die("before the commit")?; s.fenced()?; for k in self.holds(who) { s.forget(&k) } s.keep(&format!("{who}/done"), v.clone()); Ok(Ended::Done(v)) } Ok(Ended::Stops { code, why }) => { s.die("before the commit")?; s.fenced()?; if code.is_empty() { for k in self.holds(who) { s.forget(&k) } } else { self.undo(who).await?; } s.keep(&format!("{who}/stop"), Json::obj([("code", code.as_str().into()), ("why", why.as_str().into())])); Ok(Ended::Stops { code, why }) } Err(e) if e.is_answer() => { if self.undo(who).await? && s.has(&format!("{who}/ticket")) { s.keep(&format!("{who}/ended"), Json::Bool(true)) } Err(e) } r => r } // a job that failed and was cleaned up is not ended a second time by a later cancel
    }
    async fn drive(&self, who: &str, scopes: &Scopes) -> Result<Ended, Fault> {
        let s = &self.space; let (entry, call, plan) = self.resume(who, scopes)?; let watch = Arc::<Watch>::default(); let fill = || self.fill(&plan.record, &watch);
        let waits = |on, shown: String, token: String| Ok(Ended::Waits { on, shown, token });
        Ok(Ended::Done(match entry.phases {
            Phases::Once(f) => self.live(who, |l| Ok(f(fill()?, l))).await?,
            Phases::Stream(f) => self.live(who, |l| { let (screen, w) = (self.screen.clone(), who.to_string()); screen.lock().unwrap().remove(&w); Ok(f(fill()?, Arc::new(move |d| screen.lock().unwrap().entry(w.clone()).or_default().push(d)), l)) }).await?, // a new life begins with an empty screen
            Phases::Pick(f) => Json::obj([("ports", Json::Obj(self.live(who, |l| Ok(f(fill()?, l))).await?.into_iter().map(|(p, v)| (p.to_string(), v)).collect()))]),
            Phases::Stops(f) => match self.live(who, |l| Ok(f(fill()?, l))).await? { Stops::GoOn(v) => v, Stops::Finished(why) => return Ok(Ended::Stops { code: String::new(), why }), Stops::Failed { code, why } => return Ok(Ended::Stops { code: if code.is_empty() { "failed".into() } else { code }, why }) }
            Phases::Page(f) => { let (mut all, mut n) = (vec![], 0); let mut mark = None;
                loop { let k = format!("{who}/page/{n}"); let page = match s.kept(&k) { Some(p) => p, None => { let (items, next) = self.live(&format!("{who}/{n}"), |l| Ok(f(fill()?, mark.clone(), l))).await?; let p = match next { Some(m) => Self::rest(entry, m, vec![("items", Json::List(items))]), None => Json::obj([("items", Json::List(items))]) }; s.keep(&k, p.clone()); p } };
                    all.extend(page.get("items").list().iter().cloned()); if *page.get("v") == Json::Null { break Json::List(all) } mark = Some(self.wake(entry, &page)?); n += 1 } }
            Phases::Batch { split, one } => { let k = format!("{who}/items"); let items = match s.kept(&k) { Some(i) => i, None => { let i = Json::List(self.live(who, |l| Ok(split(fill()?, l))).await?.into_iter().map(|i| Self::rest(entry, i, vec![])).collect()); s.keep(&k, i.clone()); i } }; let (mut out, mut unknown) = (vec![], vec![]);
                for (n, item) in items.list().iter().enumerate() { let k = format!("{who}/item/{n}"); let r = match s.kept(&k) { Some(r) => r, None => { let item = self.wake(entry, item)?; let w = format!("{who}/{n}");
                    let r = match self.live(&w, |l| Ok(one(fill()?, item.clone(), l))).await { Ok(v) => Json::obj([("ok", v)]), Err(e) if e.is_answer() => { self.undo(&w).await?; Json::obj([("failed", e.to_string().into())]) } Err(Fault::Unknown(t)) if self.unsettled(&w).is_empty() && self.left(&w) => Json::obj([("unknown", t.into())]), Err(Fault::Unknown(t)) => { unknown.push(format!("item {n}: {t}")); continue } Err(e) => return Err(e) }; s.keep(&k, r.clone()); r } }; out.push(r) }
                if !unknown.is_empty() { return Err(Fault::Unknown(unknown.join("; "))) } Json::List(out) } // the others are done; these wait for a person
            Phases::Job { start, look } => { let k = format!("{who}/ticket"); let kept = match s.kept(&k) { Some(t) => t, None => { let (t, end) = self.live(who, |l| Ok(start(fill()?, l))).await?; s.die("before the commit")?; let t = Self::rest(entry, t, vec![("end", self.pinned(&end))]); s.keep(&k, t.clone()); t } };
                let ticket = self.wake(entry, &kept)?; self.same_places(kept.get("end"))?;
                match self.live(&format!("{who}/look"), |l| Ok(look(fill()?, ticket.clone(), l))).await { Err(e) if e.is_answer() => return waits("clock", format!("cannot look now: {e}"), who.into()), // the job goes on; only `Failed` ends it
                    r => match r? { Look::Running { again_in_s } => return waits("clock", format!("{again_in_s}s"), who.into()), Look::Done(v) => v, Look::Failed(e) => return Err(Fault::bad(e)) } } }
            Phases::Wait { run, .. } => { for k in s.keys(&format!("{who}/answer/")) { if let Some(a) = s.kept(&k) && matches!(a.get("v"), Json::Num(v) if *v != i64::from(entry.version)) { s.keep(&k, Self::rest(entry, self.wake(entry, &a)?, vec![])) } } // answers of an earlier build, as this one reads them
                match self.lives(who, true, |l| Ok(run(fill()?, l))).await { Err(Fault::Waits(on, shown, token)) => return Ok(Ended::Waits { on, shown, token }), r => r? } }
            Phases::Turn(f) => { let mut n = 0; let mut back: Option<Back<Json>> = None;
                loop { let k = format!("{who}/turn/{n}");
                    let turn = match s.kept(&k) { Some(t) => t, None => { let t = match self.live(&format!("{who}/{n}"), |l| Ok(f(fill()?, back.clone(), l))).await? { Turn::Done(v) => Json::obj([("done", v)]),
                        Turn::Calls { keep, wishes } => Self::rest(entry, keep, vec![("calls", Json::List(wishes.into_iter().map(|w| wanted(&call.record, w)).collect()))]) }; s.keep(&k, t.clone()); t } };
                    if let Json::Obj(t) = &turn && let Some(v) = t.get("done") { break v.clone() }
                    let (mut answers, mut stop) = (vec![], None); // all of them are begun, also when one has to wait
                    for (i, c) in turn.get("calls").list().iter().enumerate() { let name = c.get("tool").str().unwrap_or("").to_string();
                        match self.tool(&format!("{k}/{i}"), who, c).await { Ok(Ended::Done(v)) => answers.push((name, v)), Err(e) if e.is_answer() => answers.push((name, Json::obj([("refused", e.to_string().into())]))), Err(e @ Fault::Crash) => return Err(e),
                            Ok(w) => { stop.get_or_insert(Ok(w)); } Err(e) => if !matches!(stop, Some(Err(_))) { stop = Some(Err(e)) } } }
                    if let Some(stop) = stop { return stop }
                    back = Some(Back { keep: self.wake(entry, &turn)?, answers }); n += 1 } }
            Phases::Flow => { let k = format!("{who}/flow"); let nodes = match s.kept(&k) { Some(n) => n, None => { let n = Json::List(self.flows.lock().unwrap().get(entry.key).into_iter().flat_map(|f| &f.1).map(|(n, c)| Json::obj([("name", n.as_str().into()), ("call", c.write())])).collect()); s.keep(&k, n.clone()); n } }; // its steps as they were when it began
                let (mut done, mut last) = (BTreeMap::new(), Json::Null); for n in nodes.list() { let name = n.get("name").str().unwrap_or(""); let scope = Json::obj([("in", plan.record.data().clone()), ("node", Json::Obj(done.clone()))]); let doc = Call::read(n.get("call")).map_err(Fault::Bad)?;
                    match Box::pin(self.enter(&format!("{who}/do/{name}"), || self.freeze(&self.upgrade(doc, &mut vec![]).map_err(Fault::Bad)?, &scope), &Scopes::new())).await? { Ended::Done(v) => { done.insert(name.to_string(), v.clone()); last = v } Ended::Stops { code, .. } if code.is_empty() => { last = Json::Null; break } Ended::Stops { code, why } => return Err(Fault::bad(format!("{code}: {why}"))), w => return Ok(w) } } last }
            Phases::Poll(..) | Phases::Listen { .. } | Phases::Hook { .. } | Phases::Supply(_) | Phases::Consent { .. } | Phases::Pool(_) | Phases::Scope { .. } => return Err(Fault::bad(format!("{} is no step", entry.key))),
        }))
    }
    fn left(&self, who: &str) -> bool { self.space.rows(&format!("{who}:")).iter().any(|(_, r)| matches!(r, LedgerRow::Left { .. })) }
    /// One call of a model or a loop. The turn holds the whole call, filled; nothing is looked up in the agent's form any more.
    async fn tool(&self, who: &str, agent: &str, c: &Json) -> Result<Ended, Fault> {
        let s = &self.space; if let Some(w) = c.get("refused").str().map(str::to_string).or_else(|| s.kept(&format!("{who}/refused")).and_then(|w| w.str().map(str::to_string))) { return Err(Fault::Bad(w)) }
        let (doc, name) = (c.get("call"), c.get("tool").str().unwrap_or("")); let refuse = |t: String| { s.keep(&format!("{who}/refused"), t.as_str().into()); Err(Fault::Bad(t)) };
        if let Json::Num(max) = c.get("times") { let k = format!("{agent}/used/{name}"); let mut used = match s.kept(&k) { Some(Json::List(l)) => l, _ => vec![] };
            if !used.contains(&who.into()) { if used.len() as i64 >= *max { return refuse(format!("spent: {max} of {max} used")) } used.push(who.into()); s.keep(&k, Json::List(used)) } }
        if *c.get("approve") == Json::Bool(true) && !s.has(&format!("{who}/done")) {
            // a yes is for this call of this turn of this run, with this filled record, this version and these connections as they are now
            let call = self.upgrade(Call::read(doc).map_err(Fault::Bad)?, &mut vec![]).map_err(Fault::Bad)?; let mut u = vec![]; call.record.uses("", &mut u);
            u.sort_by(|a, b| a.1.id.cmp(&b.1.id)); u.dedup_by(|a, b| a.1.id == b.1.id); let pinned: Vec<(String, Call)> = u.iter().filter_map(|(_, p)| Some((p.id.clone(), self.space.connection(&p.id)?))).collect();
            let with = pinned.iter().map(|(id, c)| format!("{id} = {}", self.face(c))).collect::<Vec<_>>().join(", "); let sends = self.may_send(&call).join(", ");
            let shown = format!("{name}: {} with {with}{}", self.face(&call), if sends.is_empty() { String::new() } else { format!("; it can send {sends}") });
            let places = digest(&u.iter().map(|(_, p)| self.place_of(&p.id).to_string()).collect::<String>());
            let token = format!("{who}#{}-{places}", digest(&format!("{}\n{who}\n{shown}\n{}", self.space.tenant, call.write()))); let begun = s.has(&format!("{who}/filled")); // keyed with the server's secret in real life
            match s.kept(&format!("{who}/yes")) { Some(y) if y.get("token").str() == Some(&token) => if *y.get("yes") != Json::Bool(true) { return refuse("a person said no".into()) },
                // what has begun is moved by the steps like everything else and asks nobody again, but never goes to another place under the old yes
                Some(y) if begun && y.get("token").str().is_some_and(|t| t.ends_with(&format!("-{places}"))) => {}
                _ if begun && !s.rows(&format!("{who}:")).is_empty() => return Err(Fault::Unknown(format!("{who}: a connection was changed after the yes, and something was sent before"))),
                _ => { s.forget(&format!("{who}/filled")); return Ok(Ended::Waits { on: "person", shown, token }) } } }
        match Box::pin(self.enter(who, || Call::read(doc).map_err(Fault::Bad), &Scopes::new())).await { Err(e) if e.is_answer() => refuse(e.to_string()), r => r }
    }
    /// What a person is shown of a call: every value, row and inner call in its place, connections by name, and no `Secret`.
    fn face(&self, c: &Call) -> Json { let shape = self.entry(&c.key).map_or(Shape::Value("secret"), |e| e.shape); Json::obj([("use", c.key.as_str().into()), ("v", Json::Num(c.v.into())), ("data", self.face_of(shape, &c.record))]) }
    fn face_of(&self, shape: Shape, r: &Record) -> Json {
        let mut d = shape.hide(r.data()); for s in r.sources() { let v = match s {
            Source::Use { pin, .. } => format!("-> {}", pin.id).into(), Source::Call { call, .. } => self.face(call),
            Source::Rows { at, rows } => { let of = match shape.at(at).map(Shape::bare) { Some(Shape::Rows(s)) => *s, _ => Shape::Value("secret") }; Json::Obj(rows.iter().map(|r| (r.name.clone(), self.face_of(of, &r.record))).collect()) }
            other => format!("? {}", other.at()).into() }; if let Some(p) = d.at_mut(s.at()) { *p = v } }
        d
    }
    /// The answer of a person to one question. Refused if the question is not open any more.
    pub fn say(&self, token: &str, yes: bool) -> Result<(), Fault> { let (who, _) = token.split_once('#').ok_or_else(|| Fault::bad("no question"))?; if self.closing(who) { return Err(Fault::bad("this run has ended")) }
        if self.space.has(&format!("{who}/filled")) || self.space.has(&format!("{who}/refused")) { return Err(Fault::bad("this has been answered")) } self.space.keep(&format!("{who}/yes"), Json::obj([("token", token.into()), ("yes", Json::Bool(yes))])); Ok(()) }
    /// The answer to a question, checked against its form when it is sent. The token names the question; an answer to an earlier one, or to a text that was changed since, is refused.
    pub fn answer(&self, token: &str, a: Json) -> Result<(), Fault> { let (who, n) = token.split_once('@').ok_or_else(|| Fault::bad("no question"))?; let (n, again) = n.split_once('.').unwrap_or((n, "0")); let s = &self.space; let (e, _, _) = self.resume(who, &Scopes::new())?;
        if s.has(&format!("{who}/done")) || self.closing(who) || s.has(&format!("{who}/answer/{n}")) || s.kept(&format!("{who}/wait/{n}")).is_none_or(|q| q.get("again").to_string() != again) { return Err(Fault::bad("this has been answered")) }
        let Phases::Wait { check, .. } = e.phases else { return Err(Fault::bad("no question")) }; s.keep(&format!("{who}/answer/{n}"), Self::rest(e, check(a)?, vec![])); Ok(()) }
    /// It, or anything around it, is being ended: an answer that comes now is refused, and nothing in it is entered.
    fn closing(&self, who: &str) -> bool { who.match_indices('/').map(|(i, _)| &who[..i]).chain([who]).any(|w| self.space.has(&format!("{w}/closing"))) }
    fn address(&self, who: &str) -> Address { Address::of(&self.space, who) }
    /// For a service that takes no registration: the address that the person pastes there. It stays the same over every edit; letters go to the activation that is on.
    pub fn paste(&self, who: &str) -> String { format!("https://nebula/hook/{}/{who}", self.space.tenant) }

    // ───────── the end of a run ─────────
    /// Goes down to every call that has begun, deepest first. What was begun is sent again under its key; what is open then is ended by the request that was stored for it, without the component.
    /// Whatever could not be ended stays in `resting`, and a second cancel tries it again.
    pub async fn cancel(&self, who: &str) -> Result<Cancelled, Fault> {
        let mut all: Vec<String> = self.space.keys(who).into_iter().filter_map(|k| k.strip_suffix("/filled").map(str::to_string)).filter(|k| k == who || k.starts_with(&format!("{who}/"))).collect(); all.sort_by_key(|k| std::cmp::Reverse(k.len())); let mut out = Cancelled::default();
        self.space.keep(&format!("{who}/closing"), Json::Bool(true)); // from now on nobody enters
        for w in all { if ["done", "refused", "ended"].iter().any(|e| self.space.has(&format!("{w}/{e}"))) { continue } match self.end(&w).await { Ok(true) => out.ended.push(w.clone()), Ok(false) => {} Err(Fault::Crash) => return Err(Fault::Crash), Err(e) => { out.unknown.push(format!("{w}: {e}")); continue } } self.space.keep(&format!("{w}/ended"), Json::Bool(true)) }
        out.did = did(&self.space.rows(who).into_iter().filter(|(k, _)| k.starts_with(&format!("{who}:")) || k.starts_with(&format!("{who}/")) && !k.contains("/~")).collect::<Vec<_>>()); Ok(out)
    }
    async fn end(&self, w: &str) -> Result<bool, Fault> {
        let s = &self.space; let mut n = 0; while self.resend(w).await? { n += 1; if n >= 3 { return Err(Fault::Unknown(self.unsettled(w).join(", "))) } }
        if let Some(t) = s.kept(&format!("{w}/ticket")) { self.carry(w, "end", t.get("end")).await?; return Ok(true) }
        // it was cut before it could say what is open: the body runs once more with the book closed; what it began is answered, anything new is refused
        if !s.rows(&format!("{w}:")).is_empty() { let (e, _, plan) = self.resume(w, &Scopes::new())?; let watch = Arc::default(); let closed = Life::new(s.clone(), w, true, true); let fill = self.fill(&plan.record, &watch)?;
            let r = match e.phases { Phases::Wait { run, .. } => run(fill, Life::of(s.clone(), w, true, true, true)).await.map(drop), Phases::Job { start, .. } => match start(fill, closed).await { Ok((_, end)) => { let l = self.pinned(&end); s.keep(&format!("{w}/hold/job"), l); Ok(()) } Err(e) => Err(e) }, Phases::Once(f) => f(fill, closed).await.map(drop), _ => Ok(()) };
            if let Err(e @ (Fault::Crash | Fault::Revoked(_) | Fault::Unknown(_))) = r { return Err(e) } }
        let ended = self.undo(w).await?; let u: Vec<String> = s.rows(&format!("{w}/")).into_iter().filter(|(k, _)| !k[w.len() + 1..].contains("/turn/")).filter_map(|(_, r)| if let LedgerRow::Maybe { act, .. } = r { Some(act.line) } else { None }).chain(self.unsettled(w)).collect(); if u.is_empty() { Ok(ended) } else { Err(Fault::Unknown(u.join(", "))) }
    }

    // ───────── triggers: everything of one activation stands under its number ─────────
    fn activation(&self, who: &str) -> String { format!("{who}/on/{}", num(self.space.kept(&format!("{who}/activation")))) }
    fn next(&self, who: &str) -> String { format!("{who}/on/{}", num(self.space.kept(&format!("{who}/activation"))) + 1) }
    fn over(&self, who: &str, w: &str) { let s = &self.space; s.commit(vec![(format!("{w}/ended"), Json::Bool(true)), (format!("{who}/activation"), Json::Num(num(s.kept(&format!("{who}/activation"))) + 1))]) }
    /// What it runs with and what is saved now, both as this build writes them.
    fn edited(&self, w: &str, doc: &Call) -> Result<Option<Call>, Fault> { let up = |c: Call| self.upgrade(c, &mut vec![]).map(|c| self.sealed(&c)).map_err(Fault::Unknown); let new = up(self.freeze(doc, &Json::Null)?)?; Ok(match self.space.kept(&format!("{w}/filled")) { Some(old) if up(Call::read(&old).map_err(Fault::Bad)?)? == new => None, _ => Some(new) }) }
    /// The activation that holds now. An edited trigger is a new one: its first look sets a new mark, and the old mark is never sent to a new place.
    fn held(&self, who: &str, doc: &Call) -> Result<String, Fault> {
        let s = &self.space; let w = self.activation(who); let Some(new) = self.edited(&w, doc)? else { return Ok(w) }; if !s.has(&format!("{w}/filled")) { self.begin(&w, &new, &Scopes::new())?; return Ok(w) }
        let next = self.next(who); self.begin(&next, &new, &Scopes::new())?; self.over(who, &w); Ok(next)
    }
    fn tick(rested: Option<&Json>) -> i64 { rested.map_or(0, |r| num(Some(r.get("tick").clone()))) }
    /// When it looks again, and how many looks brought nothing.
    fn rests(&self, w: &str, pace: Pace, quiet: i64) -> (String, Json) { (format!("{w}/pace"), Json::obj([("quiet", quiet.into()), ("at", (world::now() + pace.rest(quiet, w)).into())])) }
    /// Is it time? A trigger that has never looked is due.
    pub fn due(&self, who: &str) -> bool { self.space.kept(&format!("{}/pace", self.activation(who))).is_none_or(|p| world::now() >= num(Some(p.get("at").clone()))) }
    /// The runs that start, the mark and the next look are one commit. `all`: these events are news even without a mark.
    fn took(&self, e: ComponentDefinition, who: &str, w: &str, (events, mark, ack, broke): Brought, all: bool) -> Result<(Vec<Json>, Json), Fault> {
        let s = &self.space; s.die("before the commit")?; s.fenced()?; let ack = self.pinned(&ack); let tick = Self::tick(s.kept(&format!("{w}/mark")).as_ref()); let quiet = if events.is_empty() || broke.is_some() { num(s.kept(&format!("{w}/pace")).map(|p| p.get("quiet").clone())) + 1 } else { 0 };
        let mut new = vec![]; for (id, v) in events { let k = format!("{who}/run/{id}"); if (all || !ack.list().is_empty()) && !s.has(&k) { new.push((k, v)) } } let out = new.iter().map(|n| n.1.clone()).collect();
        new.push((format!("{w}/mark"), Self::rest(e, mark, vec![("tick", Json::Num(tick + 1)), ("ack", ack.clone())]))); new.push(self.rests(w, e.pace, quiet)); if let Some(why) = broke { new.push((format!("{w}/broke"), why.to_string().into())) } s.commit(new); Ok((out, ack))
    }
    /// One poll; the first only sets the mark. An `ack` comes after the commit, and is repeated until it is through.
    pub async fn poll(&self, who: &str, doc: &Call) -> Result<Vec<Json>, Fault> {
        let s = &self.space; let w = self.held(who, doc)?;
        let (e, _, plan) = self.resume(&w, &Scopes::new())?; let Phases::Poll(f) = e.phases else { return Err(Fault::bad("no poll")) }; let watch = Arc::default(); let rested = s.kept(&format!("{w}/mark")); let tick = Self::tick(rested.as_ref());
        let mark = rested.as_ref().map(|r| self.wake(e, r)).transpose()?; if let Some(r) = &rested { self.carry(&format!("{w}/{tick}"), "ack", r.get("ack")).await? }
        let got = match self.live(&format!("{w}/{tick}"), |l| Ok(f(self.fill(&plan.record, &watch)?, mark.clone(), l))).await { Ok(got) => got, Err(Fault::Crash) => return Err(Fault::Crash), Err(why) => { self.slower(&w, e.pace); return Err(why) } };
        let (out, ack) = self.took(e, who, &w, got, rested.is_some())?; s.die("before the ack")?; self.carry(&format!("{w}/{}", tick + 1), "ack", &ack).await?; Ok(out)
    }
    fn slower(&self, w: &str, pace: Pace) { let s = &self.space; let quiet = num(s.kept(&format!("{w}/pace")).map(|p| p.get("quiet").clone())) + 1; s.commit(vec![self.rests(w, pace, quiet)]) }
    /// Opens the line and reads from it until it breaks; `started` hears of every run. One worker has the lease, and a line whose lease is gone stores nothing.
    pub async fn listen(&self, who: &str, doc: &Call, mut started: impl FnMut(Json)) -> Result<(), Fault> {
        let s = &self.space; let w = self.held(who, doc)?; let (e, _, plan) = self.resume(&w, &Scopes::new())?; let Phases::Listen { open, next, stored } = e.phases else { return Err(Fault::bad("no listener")) }; let watch = Arc::default();
        let at = || s.kept(&format!("{w}/mark")); let mark = at().as_ref().map(|r| self.wake(e, r)).transpose()?; let tick = Self::tick(at().as_ref());
        let went = async {
            let line: Line = Arc::new(Mutex::new(Some(self.live(&format!("{w}/{tick}/open"), |l| Ok(open(self.fill(&plan.record, &watch)?, mark.clone(), l))).await?)));
            loop {
                let tick = Self::tick(at().as_ref()); let got = self.live(&format!("{w}/{tick}"), |l| Ok(next(self.fill(&plan.record, &watch)?, line.clone(), l))).await?; let mark = got.1.clone();
                let (out, ack) = self.took(e, who, &w, got, true)?; out.into_iter().for_each(&mut started); s.die("before the ack")?; self.carry(&format!("{w}/{}", tick + 1), "ack", &ack).await?; stored(line.clone(), mark).await?;
            }
        }; let why: Fault = match went.await { Ok(never) => never, Err(why) => why }; if why != Fault::Crash { self.slower(&w, e.pace) } Err(why)
    }
    async fn attach(&self, w: &str, doc: &Call) -> Result<(), Fault> { let s = &self.space; if !s.has(&format!("{w}/filled")) { self.begin(w, doc, &Scopes::new())? } if s.has(&format!("{w}/sub")) { return Ok(()) }
        let (e, _, plan) = self.resume(w, &Scopes::new())?; let Phases::Hook { attach, .. } = e.phases else { return Err(Fault::bad("no hook")) }; let watch = Arc::default(); let a = self.live(w, |l| Ok(attach(self.fill(&plan.record, &watch)?, self.address(w), l))).await?; s.die("before the commit")?;
        s.keep(&format!("{w}/sub"), Self::rest(e, a.sub, vec![("end", self.pinned(&a.end)), ("until", a.until.map_or(Json::Null, Json::Num)), ("secret", a.secret.map_or(Json::Null, |s| s.seal()))])); Ok(()) }
    async fn detach(&self, w: &str) -> Result<(), Fault> { let s = &self.space; if !s.has(&format!("{w}/sub")) { if s.rows(&format!("{w}:")).is_empty() { return Ok(()) } self.attach(w, &Call::read(&s.kept(&format!("{w}/filled")).unwrap_or_default()).map_err(Fault::Bad)?).await? } // attached, but nobody wrote it down
        let sub = s.kept(&format!("{w}/sub")).unwrap_or_default(); self.carry(w, "end", sub.get("end")).await }
    async fn renew_hook(&self, who: &str, doc: &Call) -> Result<(), Fault> { let (old, new) = (self.activation(who), self.next(who)); self.attach(&new, doc).await?; self.over(who, &old); self.detach(&old).await } // first the new one, so nothing is missed
    pub async fn hook(&self, who: &str, what: Moment<'_>) -> Result<Heard<(String, Json)>, Fault> {
        let s = &self.space; let w = self.activation(who); let sub = s.kept(&format!("{w}/sub"));
        match what {
            Moment::On(doc) => match self.edited(&w, doc)? { Some(new) if s.has(&format!("{w}/filled")) => self.renew_hook(who, &new).await?, Some(new) => self.attach(&w, &new).await?, None => self.attach(&w, doc).await? },
            Moment::Clock => if let Some(Json::Num(until)) = sub.as_ref().map(|s| s.get("until")) && world::now() + 3600 >= *until { let doc = Call::read(&s.kept(&format!("{w}/filled")).unwrap_or_default()).map_err(Fault::Bad)?; self.renew_hook(who, &doc).await? },
            Moment::Off => { if s.has(&format!("{w}/filled")) { self.detach(&w).await? } self.over(who, &w) }
            // the proof first, over the bytes; then the events that are new, and where the hook has read to, in one commit
            Moment::Delivery(headers, raw) => { let Some(sub) = sub else { return Ok(Heard::Nothing) }; let (e, _, plan) = self.resume(&w, &Scopes::new())?; let Phases::Hook { proof, secret, accept, .. } = e.phases else { return Err(Fault::bad("no hook")) }; let watch = Arc::default();
                let made = if let Json::Secret(s) = sub.get("secret") { Some(Secret::new(s.as_str())) } else { None }; let secret = secret(self.fill(&plan.record, &watch)?)?.or(made).unwrap_or(self.address(&w).secret); let letter = Letter::open(headers, raw, proof, &secret)?;
                let life = Life::new(s.clone(), &format!("{w}/letter"), true, false); let heard = accept(self.fill(&plan.record, &watch)?, self.wake(e, &sub)?, letter, life.clone()).await?; s.die("before the commit")?; s.fenced()?;
                let (mut all, mut new) = (vec![], vec![]); if let Some(at) = life.moved.lock().unwrap().take() && let (Json::Obj(mut o), Shape::Group([spot])) = (sub.clone(), e.kept) { o.insert("v".into(), Json::Num(e.version.into())); o.insert(spot.name.into(), at); all.push((format!("{w}/sub"), Json::Obj(o))) }
                let heard = match heard { Heard::Events(l) => { for (id, e) in l { let k = format!("{who}/run/{id}"); if e.has_secret() { return Err(Fault::bad("an event holds a secret")) } if !s.has(&k) && !all.iter().any(|a| a.0 == k) { all.push((k, e.clone())); new.push((id, e)) } } Heard::Events(new) } other => other };
                if !all.is_empty() { s.commit(all) } return Ok(heard) }
        }
        Ok(Heard::Nothing)
    }

    /// Several nodes inside one scope, on one worker. Nothing of them is kept before the scope has ended well; a crash inside runs the region again from its start.
    /// Writes to other services keep their rows, so they are not sent again.
    pub async fn region(&self, who: &str, scope: (&str, &Call), nodes: &[(&str, &Call)]) -> Result<Vec<Json>, Fault> {
        let s = &self.space; if let Some(Json::List(l)) = s.kept(&format!("{who}/done")) { return Ok(l) } let end = format!("{who}:end"); if let Some(LedgerRow::Maybe { act, .. }) = s.row(&end) { return Err(Fault::Unknown(act.line)) }
        s.forget(&format!("{who}/")); let plan = self.bind(&self.freeze(scope.1, &Json::Null)?, &Scopes::new()).map_err(|r| Fault::bad(said(&r)))?; let Phases::Scope { open, close } = plan.entry.phases else { return Err(Fault::bad("no scope")) };
        let watch = Arc::<Watch>::default(); let live = open(self.fill(&plan.record, &watch)?, Life::new(s.clone(), &format!("{who}/scope"), false, false)).await?; watch.close(); let mut out = vec![];
        let ran = async { let scopes = Scopes::from([(scope.0.to_string(), (plan.entry, Cell::at(scope.0, live.clone(), String::new(), true)))]);
            for (name, call) in nodes { match self.enter(&format!("{who}/{name}"), || self.freeze(call, &Json::Null), &scopes).await? { Ended::Done(v) => out.push(v), Ended::Waits { .. } => return Err(Fault::bad("nothing may wait inside a scope")), Ended::Stops { code, .. } if code.is_empty() => break, Ended::Stops { code, why } => return Err(Fault::bad(format!("{code}: {why}"))) } } Ok(()) }.await;
        if ran == Err(Fault::Crash) { return Err(Fault::Crash) } // the connection is gone, and the server rolls back
        let act = Act::of(format!("end of {who}"), "", "", 1, Json::Null); if ran.is_ok() { s.begin(&end, LedgerRow::Maybe { act: act.clone(), class: Class::Never, on: String::new(), to: String::new(), at: world::now() }, vec![]) }
        close(live, ran.is_ok()).await?; s.die("after the end of the scope")?; ran?; s.set_row(&end, Some(LedgerRow::done(act, &Json::Null))); s.keep(&format!("{who}/done"), Json::List(out.clone())); Ok(out)
    }
    /// The options of a field: its question is read from the fields beside it, in the same record.
    pub async fn options(&self, doc: &Call, field: &str) -> Result<Vec<String>, Fault> {
        let plan = self.bind(doc, &Scopes::new()).map_err(|r| Fault::bad(said(&r)))?; let (group, name) = field.rsplit_once('/').ok_or_else(|| Fault::bad("no field"))?; let (Some(Shape::Group(f)), watch) = (plan.entry.shape.at(group), Arc::default()) else { return Err(Fault::bad("no field")) };
        let o = f.iter().find(|s| s.name == name).and_then(|s| s.options).ok_or_else(|| Fault::bad("no options"))?; let Shape::Group(reads) = o.reads else { return Err(Fault::bad("no question")) };
        let mut at = self.fill(&plan.record, &watch)?; for n in group.split('/').skip(1) { at = at.group()?.0.remove(n).ok_or_else(|| Fault::bad("no group"))? }
        let mut beside = at.group()?; beside.0.retain(|k, _| reads.iter().any(|r| r.name == k)); (o.load)(Filled::Group(beside.0), Life::new(self.space.clone(), "options", true, false)).await
    }
}
fn did(rows: &[(String, LedgerRow)]) -> Vec<String> { rows.iter().filter_map(|(_, r)| if let LedgerRow::Done { act, .. } = r { Some(act.line.clone()) } else { None }).collect() }
fn num(j: Option<Json>) -> i64 { if let Some(Json::Num(n)) = j { n } else { 0 } }
/// `/parameters/0` counts into a list of plain values.
fn shape_of_list(shape: Shape, at: &str) -> bool { let mut s = Some(shape); for n in at.split('/').skip(1) { s = match s.map(Shape::bare) { Some(Shape::Group(f) | Shape::Choice(f)) => f.iter().find(|x| x.name == n).map(|x| x.shape), Some(Shape::List(s)) => Some(*s), Some(Shape::Value("any")) => Some(Shape::Value("any")), _ => None } } s.is_some_and(|s| !s.holds_need()) }
/// A wish becomes a whole call at once, with the settings of its row; from here on no address of the agent is needed.
fn wanted(agent: &Record, w: Wish) -> Json {
    let find = || -> Result<(Json, Json, Call), String> { let (rec, at) = match &w.row { Some(r) => (agent.row(&w.place, r).ok_or_else(|| format!("no tool `{r}`"))?, "/call"), None => (agent, w.place.as_str()) };
        let Some(Source::Call { call, .. }) = rec.source(at) else { return Err("no call".into()) }; Ok((rec.data().get("approve").clone(), rec.data().get("times").clone(), told(call, &w.args)?)) };
    let name = Json::from(w.row.clone().unwrap_or_else(|| w.place[1..].into())); match find() { Ok((approve, times, call)) => Json::obj([("tool", name), ("approve", approve), ("times", times), ("call", call.write())]), Err(e) => Json::obj([("tool", name), ("refused", e.into())]) }
}
/// What the model said, at the places marked for it and nowhere else.
fn told(call: &Call, args: &Json) -> Result<Call, String> {
    let (mut data, sources) = call.record.clone().into_parts(); let (open, rest): (Vec<_>, Vec<_>) = sources.into_iter().partition(|s| matches!(s, Source::Model { .. }));
    if let Json::Obj(a) = args { if let Some(k) = a.keys().find(|k| !open.iter().any(|s| hole(s.at()) == **k)) { return Err(format!("the model may not fill `{k}`")) } }
    for s in open { match args.get(&hole(s.at())) { Json::Null => return Err(format!("the model left out `{}`", hole(s.at()))), v => *data.at_mut(s.at()).ok_or("no place")? = v.clone() } }
    Ok(Call { key: call.key.clone(), v: call.v, record: Record::new(data, rest)? })
}
fn eval(text: &str, scope: &Json) -> Result<Json, Fault> { let (t, maybe) = text.strip_suffix('?').map_or((text, false), |t| (t, true)); let path = format!("/{}", t.trim_start_matches('$').replace('.', "/")); match scope.at(&path, true) { Some(v) => Ok(v.clone()), None if maybe => Ok(Json::Null), None => Err(Fault::bad(format!("`{t}` is not there"))) } }
fn freeze(rec: &Record, scope: &Json) -> Result<Record, Fault> {
    let (mut data, sources) = rec.clone().into_parts(); let mut left = vec![];
    for s in sources { let (at, v) = match s {
        Source::Expression { at, text } => { let v = eval(&text, scope)?; (at, v) }
        Source::Reference { at, node, output } => { let v = scope.get("node").get(&node).at(&output, true).cloned().ok_or_else(|| Fault::bad(format!("{node}{output} is not there")))?; (at, v) }
        Source::Pick { at, by, among } => { let name = eval(&by, scope)?; let name = name.str().ok_or_else(|| Fault::bad("a pick needs a name"))?; match among.into_iter().find(|(n, _)| n == name) { Some((_, Member::Is(pin))) => left.push(Source::Use { at, pin }), _ => return Err(Fault::bad(format!("nobody chose a connection for `{name}`"))) } continue }
        Source::Rows { at, rows } => { left.push(Source::Rows { at, rows: rows.into_iter().map(|r| Ok(Row { name: r.name, record: freeze(&r.record, scope)? })).collect::<Result<_, Fault>>()? }); continue }
        Source::Each { at, over, name, row } => { let (mut rows, mut names) = (vec![], BTreeSet::new());
            for item in eval(&over, scope)?.list() { let mut o = match scope { Json::Obj(o) => o.clone(), _ => BTreeMap::new() }; o.insert("row".into(), item.clone()); let scope = Json::Obj(o); let n = match eval(&name, &scope)? { Json::Str(s) => s, Json::Num(n) => n.to_string(), _ => String::new() };
                if n.is_empty() || !names.insert(n.clone()) { return Err(Fault::bad(format!("two computed rows are named `{n}`"))) } rows.push(Row { name: n, record: freeze(&row, &scope)? }) }
            left.push(Source::Rows { at, rows }); continue }
        Source::Call { at, call } => { left.push(Source::Call { at, call: Box::new(Call { record: freeze(&call.record, scope)?, ..*call }) }); continue }
        s => { left.push(s); continue }
    }; *data.at_mut(&at).ok_or_else(|| Fault::bad(format!("no place {at}")))? = v }
    Record::new(data, left).map_err(Fault::Bad)
}
