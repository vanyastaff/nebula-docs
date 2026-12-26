//! One stored record for a node, a trigger, a resource and a credential, and one set of upgrade steps over it.
use crate::{Component, Count, Fault, Form, Json, Metadata, Needs, Shape, Slot, bad};
use std::collections::BTreeMap;
#[derive(Clone, Debug, PartialEq)] pub enum SourceKind { Expression(String), Reference { node: String, output: String }, /** The model of the agent fills this place. */ Model { about: String } }
#[derive(Clone, Debug, PartialEq)] pub struct Source { pub place: String, pub kind: SourceKind }
/// `{"to":"credential","id":"cred_7","is":"http.basic"}`. `is` is written by the editor and checked at activation: offline tools need no lookup.
#[derive(Clone, Debug, PartialEq)] pub struct Ref { pub to: &'static str, pub id: String, pub is: String }
impl Ref {
    pub fn resource(id: &str, is: &str) -> Self { Self { to: "resource", id: id.into(), is: is.into() } }
    pub fn credential(id: &str, is: &str) -> Self { Self { to: "credential", id: id.into(), is: is.into() } }
    /// What the scope around this node lends. It names no node: the member stands inside the record of its scope, so a copy needs no repair.
    pub fn scope(is: &str) -> Self { Self { to: "scope", id: String::new(), is: is.into() } }
}
#[derive(Clone, Debug, PartialEq)] pub enum Binding { One(Ref), Many(BTreeMap<String, Ref>) }
impl Binding { pub fn refs(&self) -> Vec<(&str, &Ref)> { match self { Self::One(r) => vec![("", r)], Self::Many(m) => m.iter().map(|(k, r)| (k.as_str(), r)).collect() } } }
#[derive(Clone, Debug, PartialEq)] pub struct Placed { pub uses: String, pub version: (u32, u32), pub data: Json, pub sources: Vec<Source>, pub slots: BTreeMap<String, Binding>, /** Tools of an agent, the body of a loop, the nodes of a scope. */ pub members: Vec<Member> }
/// A node inside a node: an ordinary record under a name that is unique among its neighbours. Copy, move and delete take the whole record.
#[derive(Clone, Debug, PartialEq)] pub struct Member { pub name: String, pub node: Placed, pub about: String, pub approve: bool }
impl Placed {
    pub fn new(uses: &str, version: (u32, u32), data: Json) -> Self { Self { uses: uses.into(), version, data, sources: vec![], slots: BTreeMap::new(), members: vec![] } }
    pub fn with(self, name: &str, node: Placed) -> Self { self.tool(name, "", node, false) }
    pub fn tool(mut self, name: &str, about: &str, node: Placed, approve: bool) -> Self { self.members.push(Member { name: name.into(), node, about: about.into(), approve }); self }
    pub fn member(&self, name: &str) -> Option<&Member> { self.members.iter().find(|m| m.name == name) }
    fn refs_mut(&mut self) -> Vec<&mut Ref> {
        let mut out: Vec<&mut Ref> = self.slots.values_mut().flat_map(|b| match b { Binding::One(r) => vec![r], Binding::Many(m) => m.values_mut().collect() }).filter(|r| r.to != "scope").collect();
        for m in &mut self.members { out.extend(m.node.refs_mut()) } out }
    /// S11. Ids become `?1`, `?2` …, the same id the same mark. Answer: what the other workspace is asked for, once per connection.
    pub fn export(mut self) -> (Self, BTreeMap<String, String>) {
        let (mut marks, mut asks) = (BTreeMap::new(), BTreeMap::new());
        for r in self.refs_mut() { let n = marks.len() + 1; let m = marks.entry(r.id.clone()).or_insert_with(|| format!("?{n}")).clone(); asks.insert(m.clone(), r.is.clone()); r.id = m; }
        (self, asks) }
    pub fn import(mut self, chosen: &BTreeMap<String, String>) -> Result<Self, Fault> { for r in self.refs_mut() { match chosen.get(&r.id) { Some(id) => r.id = id.clone(), None => return bad(format!("nothing was chosen for {} (a `{}`)", r.id, r.is)) } } Ok(self) }
    pub fn bind(mut self, slot: &str, to: Ref) -> Self { self.slots.insert(slot.into(), Binding::One(to)); self }
    pub fn bind_as(mut self, slot: &str, name: &str, to: Ref) -> Self {
        if let Binding::Many(m) = self.slots.entry(slot.into()).or_insert_with(|| Binding::Many(BTreeMap::new())) { m.insert(name.into(), to); } self }
    pub fn source(mut self, place: &str, kind: SourceKind) -> Self { self.data.set(place, Json::Null); self.sources.push(Source { place: place.into(), kind }); self }
}
/// What the catalog knows of a component without an instance of it.
#[derive(Clone, Debug)] pub struct Entry { pub key: &'static str, pub kind: &'static str, pub metadata: Metadata, pub form: Shape, pub slots: &'static [Slot], pub upgrades: Vec<Upgrade>, pub loaders: Vec<crate::Loader> }
/// The one admission, the same for all four families.
pub fn admit<C: Component>() -> Result<Entry, Fault> {
    crate::check_component::<C>();
    let (form, slots, metadata, upgrades) = (C::Config::shape(), <C::Needs as Needs>::SLOTS, C::metadata(), C::upgrades());
    let mut targets = vec![]; crate::form::pick_targets(&form, &mut targets);
    for t in targets { if !slots.iter().any(|s| s.count == Count::Many && s.target == t) { return bad(format!("{}: the form picks a `{t}`, but `Needs` has no `Many` of it", C::KEY)) } }
    let mut loaders = vec![]; C::Config::loaders("", &mut loaders); for l in &loaders { l.check(C::KEY, &form, slots)? }
    for u in &upgrades {
        if u.from >= metadata.version { return bad(format!("{}: an upgrade from {:?} is not from an older version", C::KEY, u.from)) }
        for (i, s) in u.steps.iter().enumerate() { for to in s.needs_written() {
            let moved_on = u.steps[i + 1..].iter().any(|l| l.needs_read().contains(&to));
            if !moved_on && !slots.iter().any(|s| s.name == to) { return bad(format!("{}: an upgrade writes the need `{to}`, which does not exist", C::KEY)) } } }
    }
    Ok(Entry { key: C::KEY, kind: <C::Kind as crate::Kind>::NAME, metadata, form, slots, upgrades, loaders })
}
#[derive(Clone, Debug, PartialEq)] pub enum Step {
    MoveValue(String, String), SetMissing(String, Json), Remove(String), WrapItems(String, String),
    MoveNeed(String, String), JoinNeeds(Vec<String>, String), SplitNeed(String, Vec<(String, String)>), GroupNeed { from: String, group: String, name: String }, DropNeed(String),
}
impl Step {
    fn needs_written(&self) -> Vec<&str> { match self { Self::MoveNeed(_, t) | Self::JoinNeeds(_, t) | Self::GroupNeed { group: t, .. } => vec![t], Self::SplitNeed(_, m) => m.iter().map(|(_, t)| t.as_str()).collect(), _ => vec![] } }
    fn needs_read(&self) -> Vec<&str> { match self { Self::MoveNeed(f, _) | Self::SplitNeed(f, _) | Self::GroupNeed { from: f, .. } | Self::DropNeed(f) => vec![f], Self::JoinNeeds(f, _) => f.iter().map(String::as_str).collect(), _ => vec![] } }
}
/// Upgrades are data, not code: they can be shown before they are applied, and tested without a workflow.
#[derive(Clone, Debug, PartialEq)] pub struct Upgrade { pub from: (u32, u32), pub steps: Vec<Step> }
impl Upgrade {
    pub fn from(major: u32, minor: u32) -> Self { Self { from: (major, minor), steps: vec![] } }
    fn step(mut self, s: Step) -> Self { self.steps.push(s); self }
    pub fn move_value(self, from: &str, to: &str) -> Self { self.step(Step::MoveValue(from.into(), to.into())) }
    pub fn set_missing(self, place: &str, v: impl Into<Json>) -> Self { self.step(Step::SetMissing(place.into(), v.into())) }
    pub fn remove(self, place: &str) -> Self { self.step(Step::Remove(place.into())) }
    pub fn move_need(self, from: &str, to: &str) -> Self { self.step(Step::MoveNeed(from.into(), to.into())) }
    /// Several needs of which at most one is bound become one.
    pub fn join_needs(self, from: &[&str], to: &str) -> Self { self.step(Step::JoinNeeds(from.iter().map(|s| (*s).into()).collect(), to.into())) }
    /// A list of plain values becomes a list of records: `["a"]` → `[{"sql": "a"}]`.
    pub fn wrap_items(self, list: &str, field: &str) -> Self { self.step(Step::WrapItems(list.into(), field.into())) }
    /// One need becomes several; the kind of what is bound decides which one gets it.
    pub fn split_need(self, from: &str, by: &[(&str, &str)]) -> Self { self.step(Step::SplitNeed(from.into(), by.iter().map(|(k, t)| ((*k).into(), (*t).into())).collect())) }
    /// A single need becomes the member `name` of a group.
    pub fn group_need(self, from: &str, group: &str, name: &str) -> Self { self.step(Step::GroupNeed { from: from.into(), group: group.into(), name: name.into() }) }
    pub fn drop_need(self, name: &str) -> Self { self.step(Step::DropNeed(name.into())) }
}
/// The record as this build writes it, and what the steps left alone, with the reason (today's `KeepReason`).
#[derive(Clone, Debug, PartialEq)] pub struct Moved { pub now: Placed, pub kept: Vec<String> }
/// `/to` covers `/to` and `/to/x`, not `/total`.
fn under(place: &str, at: &str) -> Option<String> { place.strip_prefix(at).filter(|r| r.is_empty() || r.starts_with('/')).map(Into::into) }
pub fn upgrade(entry: &Entry, mut p: Placed) -> Result<Moved, Fault> {
    let mut kept = vec![];
    if p.version == entry.metadata.version { return Ok(Moved { now: p, kept }) }
    let Some(u) = entry.upgrades.iter().find(|u| u.from.0 == p.version.0) else {
        return if p.version.0 == entry.metadata.version.0 { p.version = entry.metadata.version; Ok(Moved { now: p, kept }) } else { bad(format!("{}: nothing upgrades version {:?}", entry.key, p.version)) } };
    for s in &u.steps { match s {
        Step::MoveValue(a, b) => {
            let here = p.data.at(a).is_some_and(|v| *v != Json::Null) || p.sources.iter().any(|s| under(&s.place, a).is_some());
            let taken = p.data.at(b).is_some_and(|v| *v != Json::Null) || p.sources.iter().any(|s| under(&s.place, b).is_some());
            if here && taken { kept.push(format!("{a} stays: {b} already has a value")); continue }
            if let Some(v) = p.data.take(a) { p.data.set(b, v); }
            for s in &mut p.sources { if let Some(rest) = under(&s.place, a) { s.place = format!("{b}{rest}") } } }
        Step::SetMissing(a, v) => if p.data.at(a).is_none() { p.data.set(a, v.clone()); },
        Step::Remove(a) => { p.data.take(a); p.sources.retain(|s| under(&s.place, a).is_none()) }
        Step::WrapItems(a, f) => {
            if p.sources.iter().any(|s| s.place == *a) { kept.push(format!("{a} stays: it is computed, whoever computes it must send records with `{f}`")); continue }
            if let Some(Json::List(l)) = p.data.at(a).cloned() { p.data.set(a, Json::List(l.into_iter().map(|x| Json::Map([(f.clone(), x)].into())).collect())); }
            for s in &mut p.sources { if let Some(rest) = under(&s.place, a) { let mut w = rest[1..].splitn(2, '/'); let i = w.next().unwrap_or_default(); s.place = format!("{a}/{i}/{f}{}", w.next().map(|r| format!("/{r}")).unwrap_or_default()) } } }
        Step::MoveNeed(a, b) => if let Some(x) = p.slots.remove(a) { if p.slots.contains_key(b) { kept.push(format!("need {a} stays: `{b}` is bound")); p.slots.insert(a.clone(), x); } else { p.slots.insert(b.clone(), x); } },
        Step::JoinNeeds(from, to) => { let bound: Vec<_> = from.iter().filter(|f| p.slots.contains_key(*f)).collect();
            match bound[..] { [] => {} [one] => if let Some(x) = p.slots.remove(one) { p.slots.insert(to.clone(), x); }, _ => return bad(format!("{}: {bound:?} are bound, and only one of them can become `{to}`", entry.key)) } }
        Step::DropNeed(a) => { p.slots.remove(a); }
        Step::GroupNeed { from, group, name } => if let Some(Binding::One(r)) = p.slots.remove(from) { p = p.bind_as(group, name, r) },
        Step::SplitNeed(a, by) => if let Some(Binding::One(r)) = p.slots.remove(a) {
            let Some((_, to)) = by.iter().find(|(k, _)| *k == r.is) else { return bad(format!("{}: `{a}` holds a `{}`, and the upgrade says nothing about that kind", entry.key, r.is)) };
            p.slots.insert(to.clone(), Binding::One(r)); }
    } }
    p.version = entry.metadata.version; Ok(Moved { now: p, kept })
}
/// Each member moves by the steps of its own component. One that cannot move stays as it is and says why; the rest moves.
pub fn upgrade_all(find: &dyn Fn(&str) -> Option<Entry>, mut p: Placed, at: &str) -> Moved {
    let mut kept = vec![]; let members = std::mem::take(&mut p.members);
    let mut now = match find(&p.uses).map(|e| upgrade(&e, p.clone())) { Some(Ok(m)) => { kept.extend(m.kept.into_iter().map(|k| format!("{at}: {k}"))); m.now } Some(Err(Fault::Bad(m))) => { kept.push(format!("{at}: {m}")); p } _ => { kept.push(format!("{at}: `{}` is not installed", p.uses)); p } };
    now.members = members.into_iter().map(|mut m| { let up = upgrade_all(find, m.node, &format!("{at}.{}", m.name)); kept.extend(up.kept); m.node = up.now; m }).collect();
    Moved { now, kept }
}
