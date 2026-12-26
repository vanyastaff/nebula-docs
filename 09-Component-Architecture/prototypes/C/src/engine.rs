//! A toy of the engine side: one loop for every kind of node. Storage is text in memory; the provider is a closure.
use crate::contract::*;

// ───────── stored text ─────────
/// A form in the database: plain data and, apart from it, the chosen connections by address.
pub fn store(form: &Json) -> String {
    fn split(j: &Json, at: &str, links: &mut Vec<Json>) -> Json {
        match j {
            Json::Link(l) => { links.push(Json::map([("path", Json::text(at)), ("connection", Json::text(l.id()))])); Json::Null }
            Json::Map(m) => Json::Map(m.iter().map(|(k, v)| (k.clone(), split(v, &format!("{at}/{k}"), links))).collect()),
            Json::List(l) => Json::List(l.iter().enumerate().map(|(i, v)| split(v, &format!("{at}/{i}"), links)).collect()),
            plain => plain.clone(),
        }
    }
    let mut links = vec![];
    let data = split(form, "", &mut links);
    Json::map([("data", data), ("sources", Json::List(links))]).to_string()
}
pub fn load(text: &str) -> Json {
    let j = Json::parse(text).unwrap_or(Json::Null);
    let mut form = j.get("data").cloned().unwrap_or(Json::Null);
    if let Some(Json::List(links)) = j.get("sources") { for l in links { let at = l.get("path").map_or("", Json::str); form.put(at, Json::Link(Link::chosen(l.get("connection").map_or("", Json::str), at))) } }
    form
}
impl Open {
    pub fn to_json(&self) -> Json {
        match self {
            Self::Call { op, version, effect, on, at, request, after } => Json::map([("call", Json::text(format!("{op}@{version}"))), ("effect", Json::text(effect)), ("on", Json::text(on)), ("at", Json::text(at)), ("request", request.clone()), ("after", after.to_json())]),
            Self::Ask { who, hours, deliver } => Json::map([("ask", Json::text(who)), ("hours", hours.to_json()), ("deliver", deliver.to_json())]),
            Self::Run { tool, component, form, approver } => Json::map([("run", Json::text(component)), ("tool", Json::text(tool)), ("form", Json::text(store(form))), ("approver", approver.to_json())]),
            Self::Listen { event, verify } => Json::map([("listen", Json::text(event)), ("verify", verify.clone())]),
            Self::Sleep { until } => Json::map([("sleep", until.to_json())]),
            Self::Each { at_most, items } => Json::map([("each", Json::List(items.iter().map(Self::to_json).collect())), ("at_most", Json::Num(*at_most as i64))]),
            Self::Known(j) => Json::map([("known", j.clone())]),
        }
    }
    pub fn from_json(j: &Json) -> Option<Open> {
        let text = |k: &str| j.get(k).map(|t| t.str().to_owned());
        let num = |k: &str| j.get(k).and_then(|n| u64::from_json(n).ok());
        if let Some(call) = text("call") { let (op, v) = call.rsplit_once('@')?; return Some(Self::Call { op: op.into(), version: v.parse().ok()?, effect: text("effect")?, on: text("on")?, at: text("at")?, request: j.get("request")?.clone(), after: num("after")? }) }
        if let Some(who) = text("ask") { return Some(Self::Ask { who, hours: num("hours")?, deliver: Box::new(Self::from_json(j.get("deliver")?)?) }) }
        if let Some(component) = text("run") { return Some(Self::Run { component, tool: text("tool")?, form: load(&text("form")?), approver: Form::from_json(j.get("approver")?).ok()? }) }
        if let Some(event) = text("listen") { return Some(Self::Listen { event, verify: j.get("verify")?.clone() }) }
        if j.get("sleep").is_some() { return Some(Self::Sleep { until: num("sleep")? }) }
        if let Some(Json::List(l)) = j.get("each") { return Some(Self::Each { at_most: num("at_most")? as usize, items: l.iter().map(Self::from_json).collect::<Option<_>>()? }) }
        j.get("known").cloned().map(Self::Known)
    }
}

pub fn stop_name(stop: &Json) -> String { match stop { Json::Map(m) => match m.first() { Some((k, Json::Str(at))) if k == "at" => at.split('/').next().unwrap_or(at).to_owned(), Some((k, _)) => k.clone(), None => String::new() }, _ => String::new() } }
/// The types already say it; this one comparison at commit is for whoever got around them.
fn on_card(node: &dyn AnyNode, moved: Result<Moved, Fault>) -> Result<Moved, Fault> {
    fn calls<'o>(o: &'o Open, out: &mut Vec<(&'o str, u32)>) { match o { Open::Call { op, version, .. } => out.push((op, *version)), Open::Each { items, .. } => items.iter().for_each(|i| calls(i, out)), Open::Ask { deliver, .. } => calls(deliver, out), _ => {} } }
    let moved = moved?;
    if let Moved::Wait { stop, open, .. } = &moved {
        let (name, cards, mut all) = (stop_name(stop), node.cards(), vec![]);
        calls(open, &mut all);
        if let Some((op, v)) = all.iter().find(|(op, v)| !cards.iter().any(|c| c.stop == name && c.does == *op && c.version == *v)) { return Err(Fault::new(format!("{op}@{v} is not on the card of `{name}`"))) }
    }
    Ok(moved)
}

// ───────── the row of a node ─────────
#[derive(Clone, Debug, PartialEq)]
pub enum State { Ready, Sent, Got(String), Asked(Option<Box<Row>>) }
#[derive(Clone, Debug, PartialEq)]
pub struct Item { pub open: String, pub once: String, pub state: State }
/// Enough to go on in any process. Items are rows of the operation ledger.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct Row { pub id: String, pub component: String, pub form: String, pub rev: u64, pub stop: Option<String>, pub many: Option<usize>, pub items: Vec<Item>, pub rows: Vec<(String, Json)>, pub out: Option<Result<Json, Fault>>, pub may: Vec<String> }
impl Row {
    pub fn new(id: &str, component: &str, form: &Json, may: Vec<String>) -> Self { Self { id: id.into(), component: component.into(), form: store(form), may, ..Self::default() } }
    pub fn count(&self, f: impl Fn(&State) -> bool) -> usize { self.items.iter().filter(|i| f(&i.state)).count() }
    fn once(&self) -> Once { Once(format!("{}/{}", self.id, self.rev + 1)) }
    /// One transaction: the new stop, its requests, the rows it gives. Nothing was sent yet.
    fn commit(&mut self, moved: Result<Moved, Fault>) {
        let once = self.once();
        self.rev += 1;
        self.items.clear();
        match moved {
            Err(f) => self.out = Some(Err(f)),
            Ok(Moved::Done { out, rows }) => { self.rows.extend(rows); self.out = Some(Ok(out)) }
            Ok(Moved::Wait { stop, open, rows }) => {
                self.rows.extend(rows);
                self.stop = Some(stop.to_string());
                let item = |open: Open, once: Once| Item { open: open.to_json().to_string(), once: once.0, state: State::Ready };
                (self.many, self.items) = match open { Open::Each { at_most, items } => (Some(at_most), items.into_iter().enumerate().map(|(i, o)| item(o, once.item(i))).collect()), one => (None, vec![item(one, once)]) };
            }
        }
    }
}

// ───────── the outside ─────────
#[derive(Clone, Debug, PartialEq)] pub struct Sent { pub op: String, pub on: String, pub request: Json, pub once: String }
pub struct World<'a> {
    pub provider: Box<dyn FnMut(&Sent) -> Result<Json, Fault> + 'a>,
    pub log: Vec<Sent>, pub die_after: Option<usize>, pub stop_after: Option<usize>, pub most_at_once: usize,
}
impl<'a> World<'a> { pub fn new(provider: impl FnMut(&Sent) -> Result<Json, Fault> + 'a) -> Self { Self { provider: Box::new(provider), log: vec![], die_after: None, stop_after: None, most_at_once: 0 } } }
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Went { Done, Parked, /** asked to stop: what was in flight is settled */ Stopped, Died, /** a person must say what happened */ Unknown }

pub struct Engine { pub nodes: Vec<Box<dyn AnyNode>> }
impl Engine {
    pub fn node(&self, key: &str) -> Option<&dyn AnyNode> { self.nodes.iter().find(|n| n.key() == key).map(|n| &**n) }
    pub fn drive(&self, row: &mut Row, world: &mut World) -> Went {
        let Some(node) = self.node(&row.component) else { return Went::Unknown };
        loop {
            if row.out.is_some() { return Went::Done }
            let form = load(&row.form);
            let Some(stop) = row.stop.as_deref().and_then(Json::parse) else { let first = on_card(node, node.step(&form, None, &row.once())); row.commit(first); continue };
            if let Some(went) = self.settle(row, world) { return went }
            let mut got: Vec<Json> = row.items.iter().filter_map(|i| if let State::Got(t) = &i.state { Json::parse(t) } else { None }).collect();
            let got = if row.many.is_some() { Json::List(got) } else { got.remove(0) };
            let next = on_card(node, node.step(&form, Some((&stop, &got)), &row.once()));
            row.commit(next);
        }
    }
    /// `None`: every item has its answer.
    fn settle(&self, row: &mut Row, world: &mut World) -> Option<Went> {
        let many = row.many.is_some();
        for item in row.items.iter_mut().filter(|i| i.state == State::Sent) {      // left by a process that died: the effect class decides
            let Some(Open::Call { effect, .. }) = Json::parse(&item.open).as_ref().and_then(Open::from_json) else { item.state = State::Ready; continue };
            if effect != "write" { item.state = State::Ready }                       // same request, same key
            else if many { item.state = State::Got(Json::map([("refused", Fault { unknown: true, text: "sent, but nobody knows if it arrived".into() }.to_json())]).to_string()) }
            else { return Some(Went::Unknown) }
        }
        loop {
            let ready: Vec<usize> = (0..row.items.len()).filter(|i| row.items[*i].state == State::Ready).take(row.many.unwrap_or(1)).collect();
            if ready.is_empty() { break }
            if world.stop_after.is_some_and(|n| world.log.len() >= n) { return Some(Went::Stopped) }
            for i in &ready { row.items[*i].state = State::Sent }                    // committed before anything leaves
            world.most_at_once = world.most_at_once.max(ready.len());
            for i in ready {
                let open = Json::parse(&row.items[i].open).as_ref().and_then(Open::from_json)?;
                let once = row.items[i].once.clone();
                match self.one(&open, &once, world) { Ok(state) => row.items[i].state = state, Err(went) => return Some(went) }
            }
        }
        row.items.iter().any(|i| !matches!(i.state, State::Got(_))).then_some(Went::Parked)
    }
    fn one(&self, open: &Open, once: &str, world: &mut World) -> Result<State, Went> {
        Ok(match open {
            Open::Call { op, on, request, .. } => {
                let sent = Sent { op: op.clone(), on: on.clone(), request: request.clone(), once: once.into() };
                let reply = (world.provider)(&sent);
                world.log.push(sent);
                if world.die_after == Some(world.log.len()) { return Err(Went::Died) }
                let read = self.nodes.iter().flat_map(|n| n.cards()).find(|c| c.does == *op).and_then(|c| c.read);
                let got = reply.and_then(|r| read.map_or(Ok(r.clone()), |read| read(&r)));
                State::Got(match got { Ok(j) => Json::map([("ok", j)]), Err(f) => Json::map([("refused", f.to_json())]) }.to_string())
            }
            Open::Ask { deliver, .. } => { self.one(deliver, once, world)?; State::Asked(None) }
            Open::Listen { .. } => State::Asked(None),
            Open::Sleep { until } => State::Got(until.to_string()),
            Open::Known(j) => State::Got(j.to_string()),
            Open::Each { .. } => return Err(Went::Unknown),                          // `Each<Each<_>>` is not built here
            Open::Run { component, form, approver, .. } => {
                let mut child = Row::new(once, component, form, vec![]);
                let Some(node) = self.node(component) else { return Ok(State::Got(ToolGot::Failed { why: format!("no component {component}") }.to_json().to_string())) };
                let first = on_card(node, node.step(form, None, &child.once()));
                child.commit(first);                                                 // the exact request exists before anybody is asked
                if approver.is_some() { State::Asked(Some(Box::new(child))) } else { self.child(child, world)? }
            }
        })
    }
    fn child(&self, mut child: Row, world: &mut World) -> Result<State, Went> {
        Ok(match self.drive(&mut child, world) {
            Went::Done => State::Got(match child.out { Some(Ok(out)) => ToolGot::Ran { out }, Some(Err(f)) => ToolGot::Failed { why: f.text }, None => ToolGot::Failed { why: "no result".into() } }.to_json().to_string()),
            Went::Parked => State::Asked(Some(Box::new(child))),
            other => return Err(other),
        })
    }
    /// What the approver is shown: the committed requests, not a summary.
    pub fn asked(row: &Row, item: usize) -> Vec<String> { if let State::Asked(Some(child)) = &row.items[item].state { child.items.iter().map(|i| i.open.clone()).collect() } else { vec![] } }
    pub fn decide(&self, row: &mut Row, item: usize, by: &str, yes: bool, world: &mut World) -> Went {
        let State::Asked(Some(child)) = row.items[item].state.clone() else { return Went::Parked };
        row.items[item].state = if yes { match self.child(*child, world) { Ok(s) => s, Err(w) => return w } } else { State::Got(ToolGot::Denied { by: by.into() }.to_json().to_string()) };
        self.drive(row, world)
    }
    /// An answer from outside. It was checked against the shape of the question before it got here.
    pub fn answer(&self, row: &mut Row, got: &Json, world: &mut World) -> Went {
        if let Some(i) = row.items.iter_mut().find(|i| matches!(i.state, State::Asked(None))) { i.state = State::Got(got.to_string()) }
        self.drive(row, world)
    }
    /// Cancel: settle what is in flight, move once without sending, then clean up at the place reached.
    pub fn cancel(&self, row: &mut Row, world: &mut World) -> Went {
        let (Some(node), Some(stop)) = (self.node(&row.component), row.stop.as_deref().and_then(Json::parse)) else { return Went::Done };
        match node.cancel(&load(&row.form), &stop, &row.once()) { Ok(Some(open)) => { if let Err(w) = self.one(&open, &row.once().0, world) { return w } } Ok(None) => {} Err(_) => return Went::Unknown }
        row.out = Some(Err(Fault::new("cancelled")));
        Went::Done
    }
}
