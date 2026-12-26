//! Rehearsal. Two sources, never mixed: `may` comes from the types and is complete; `seen` comes from walking the pure functions
//! with made-up values and is a set of examples. No sealed values: the author's code reads ordinary strings and numbers.
use crate::{contract::*, data::{Probe, abstracted, number, snake}, engine::{Engine, Row, State, load, stop_name}};
use std::{collections::{BTreeMap, BTreeSet}, fmt};

pub enum Source { Connection { path: &'static str, id: &'static str }, Value { path: &'static str, from: &'static str } }
/// A node in a workflow document.
pub struct Doc { pub component: &'static str, pub data: Json, pub sources: Vec<Source> }
/// What the workspace knows about a saved connection: its component, the wire it speaks, the wire it signs.
pub type Workspace = BTreeMap<&'static str, (&'static str, Option<&'static str>, Option<&'static str>)>;

#[derive(Debug, Clone, PartialEq)] pub struct May { pub does: String, pub effect: String, pub on: Vec<String>, pub many: bool, pub seen: bool, pub approver: Option<String>, pub undo: bool }
#[derive(Debug, Clone, PartialEq)] pub struct Seen { pub stop: String, pub does: String, pub on: String, pub with: String, pub times: Option<String> }
#[derive(Debug, Clone, PartialEq, Default)] pub struct Rehearsal { pub may: Vec<May>, /** `stop: operation`, kept with the run to compare with the next build */ pub card: Vec<String>, pub seen: Vec<Seen>, pub ends: BTreeSet<String>, pub decides: BTreeSet<String>, pub places: usize, pub cut: bool }

pub fn shape_at<'s>(shape: &'s Shape, path: &str) -> Option<&'s Shape> {
    path.split('/').skip(1).try_fold(shape, |s, key| { let s = match s { Shape::Maybe(of) => &**of, s => s }; match s {
        Shape::Fields(f) => f.iter().find(|(n, _)| *n == key).map(|(_, s)| s),
        Shape::Cases(c) => c.iter().find(|(n, _)| n == key).map(|(_, s)| s),
        Shape::List(of) | Shape::Named(of) => Some(&**of),
        _ => None,
    } })
}

struct Walk<'a> { node: &'a dyn AnyNode, form: Json, holes: Vec<(&'a str, &'a str)>, start: Option<(Json, Open)> }
const PLACES: usize = 2_000;
const LOOP: usize = 64;
impl Walk<'_> {
    fn forms(&self, probe: &mut Probe) -> Vec<Json> {
        let shape = self.node.shape();
        let mut usual = self.form.clone();
        let mut others = vec![];
        for (path, from) in &self.holes {
            let mut s = shape_at(&shape, path).map_or_else(Vec::new, |s| probe.samples(s, from)).into_iter();
            if let Some(first) = s.next() { usual.put(path, first) }
            others.extend(s.map(|o| (*path, o)));
        }
        [usual.clone()].into_iter().chain(others.into_iter().map(|(p, o)| { let mut f = usual.clone(); f.put(p, o); f })).collect()
    }
    fn answers(&self, stop: &Json, open: &Open, probe: &mut Probe) -> Vec<Json> {
        let place = stop_name(stop);
        let label = |o: &Open| match o { Open::Ask { who, .. } => format!("answer of {who}"), Open::Run { tool, .. } => format!("result of {tool}"), Open::Listen { .. } => "the post".into(), _ => format!("answer of {place}") };
        let Some(shape) = self.node.got(stop) else { return vec![] };
        let Open::Each { items, .. } = open else { return probe.samples(&shape, &label(open)) };
        let Shape::List(of) = &shape else { return vec![] };
        let each: Vec<Vec<Json>> = items.iter().map(|o| if let Open::Known(j) = o { vec![j.clone()] } else { probe.samples(of, &label(o)) }).collect();
        let usual: Vec<Json> = each.iter().map(|s| s[0].clone()).collect();
        let one_other = each.first().into_iter().flat_map(|s| &s[1..]).map(|o| { let mut l = usual.clone(); l[0] = o.clone(); Json::List(l) });
        [Json::List(usual.clone())].into_iter().chain(one_other).collect()
    }
    /// The same choices again from the start: how a value reached this place is found by altering one hole at a time.
    fn play(&self, choices: &[usize], probe: &mut Probe, once: &str) -> (Vec<String>, Result<Moved, Fault>) {
        let pick = |of: Vec<Json>, c: usize| of.get(c).or(of.first()).cloned().unwrap_or(Json::Null);
        let form = pick(self.forms(probe), choices[0]);
        let mut trail = vec![];
        let mut now = match &self.start { None => self.node.step(&form, None, &Once(format!("{once}/1"))), Some((stop, open)) => Ok(Moved::Wait { stop: stop.clone(), open: open.clone(), rows: vec![] }) };
        for (k, c) in choices[1..].iter().enumerate() {
            let Ok(Moved::Wait { stop, open, .. }) = &now else { break };
            trail.push(stop_name(stop));
            let got = pick(self.answers(stop, open, probe), *c);
            now = self.node.step(&form, Some((stop, &got)), &Once(format!("{once}/{}", k + 2)));
        }
        trail.push(match &now { Ok(Moved::Wait { stop, .. }) => stop_name(stop), Ok(Moved::Done { .. }) => "done".into(), Err(_) => "fails".into() });
        (trail, now)
    }
    fn walk(&self) -> Rehearsal {
        let mut r = Rehearsal::default();
        let mut met = BTreeSet::new();
        let mut queue: Vec<Vec<usize>> = (0..self.forms(&mut Probe::default()).len()).map(|i| vec![i]).collect();
        queue.reverse();
        while let Some(path) = queue.pop() {
            if r.places == PLACES { r.cut = true; break }
            let mut probe = Probe::default();
            let (trail, now) = self.play(&path, &mut probe, "run/node");
            let key = match &now { Ok(Moved::Wait { stop, open, .. }) => format!("{} {}", abstracted(stop), abstracted(&open.to_json())), Ok(Moved::Done { out, .. }) => format!("done {}", abstracted(out)), Err(f) => f.text.clone() };
            if !met.insert(key) {
                // a row of a short loop that brings nothing new: only the usual answer is followed, to see what comes after the loop
                if let Ok(Moved::Wait { stop, .. }) = &now && let Some(row) = stop.get("at").map(Json::str).filter(|at| at.contains('/')) {
                    if path.len() > LOOP { r.cut = true } else if met.insert(format!("row {row}")) { queue.push([path.as_slice(), &[0]].concat()) }
                }
                continue
            }
            r.places += 1;
            let altered: Vec<(String, (Vec<String>, Result<Moved, Fault>))> = probe.labels.iter().map(|l| (l.clone(), self.play(&path, &mut Probe { changed: Some(l.clone()), ..Probe::default() }, "run/node"))).collect();
            r.decides.extend(altered.iter().filter(|(_, (t, _))| *t != trail).map(|(l, _)| l.clone()));
            let same = altered.iter().filter(|(_, (t, _))| *t == trail);
            match &now {
                Err(f) => { r.ends.insert(format!("fails: {}", f.text)); }
                Ok(Moved::Done { out, .. }) => { let o: Vec<_> = same.filter_map(|(l, (_, m))| if let Ok(Moved::Done { out, .. }) = m { Some((l.as_str(), Some(out))) } else { None }).collect(); r.ends.insert(format!("gives {}", shown(out, &o))); }
                Ok(Moved::Wait { stop, open, .. }) => {
                    let o: Vec<(&str, &Open)> = same.filter_map(|(l, (_, m))| if let Ok(Moved::Wait { open, .. }) = m { Some((l.as_str(), open)) } else { None }).collect();
                    r.seen.extend(seen(&stop_name(stop), open, &o, None));
                    queue.extend((0..self.answers(stop, open, &mut Probe::default()).len()).rev().map(|c| [path.as_slice(), &[c]].concat()));
                }
            }
        }
        r
    }
}
fn seen(stop: &str, open: &Open, others: &[(&str, &Open)], times: Option<String>) -> Vec<Seen> {
    let line = |does: String, on: &str, with: String| Seen { stop: stop.into(), does, on: on.into(), with, times: times.clone() };
    match open {
        Open::Call { op, version, on, request, after, .. } => {
            let o: Vec<_> = others.iter().map(|(l, o)| (*l, if let Open::Call { request, .. } = o { Some(request) } else { None })).collect();
            vec![line(format!("{op}@{version}"), on, format!("{}{}", shown(request, &o), if *after > 0 { format!(" after {after} s") } else { String::new() }))]
        }
        Open::Ask { who, hours, deliver } => {
            let o: Vec<_> = others.iter().filter_map(|(l, o)| if let Open::Ask { deliver, .. } = o { Some((*l, &**deliver)) } else { None }).collect();
            seen(stop, deliver, &o, times.clone()).into_iter().chain([line("wait for a person".into(), who, format!("at most {hours} h"))]).collect()
        }
        Open::Each { at_most, items } => {
            let by: Vec<&str> = others.iter().filter(|(_, o)| matches!(o, Open::Each { items: i, .. } if i.len() != items.len())).map(|(l, _)| *l).collect();
            let times = if by.is_empty() { format!("× {}, {at_most} at a time", items.len()) } else { format!("× ⟨{}⟩, {at_most} at a time", by.join(" + ")) };
            let mut out: Vec<Seen> = vec![];
            for (i, item) in items.iter().enumerate() {
                let o: Vec<_> = others.iter().filter_map(|(l, o)| if let Open::Each { items, .. } = o { items.get(i).map(|o| (*l, o)) } else { None }).collect();
                for s in seen(stop, item, &o, Some(times.clone())) { if !out.contains(&s) { out.push(s) } }
            }
            out
        }
        Open::Run { tool, component, form, approver } => vec![line(format!("run {tool} ({component})"), "", format!("{form}{}", approver.as_ref().map_or(String::new(), |a| format!(" only if {a} agrees"))))],
        Open::Listen { event, .. } => vec![line("listen for posts".into(), "", event.clone())],
        Open::Sleep { until } => vec![line("sleep".into(), "", format!("until {until}"))],
        Open::Known(_) => vec![],
    }
}
/// Known text stays; a hole is named; a value that moves when a hole moves is marked as computed from it.
fn shown(j: &Json, others: &[(&str, Option<&Json>)]) -> String {
    let below = |key: &str| others.iter().map(|(l, o)| (*l, o.and_then(|o| o.get(key)))).collect::<Vec<_>>();
    match j {
        Json::Map(m) => format!("{{{}}}", m.iter().map(|(k, v)| format!("{k}: {}", shown(v, &below(k)))).collect::<Vec<_>>().join(", ")),
        Json::List(l) => { let mut parts: Vec<String> = l.iter().enumerate().map(|(i, v)| shown(v, &below(&i.to_string()))).collect(); let n = parts.len(); parts.dedup(); format!("[{}{}]", parts.join(", "), if parts.len() < n { ", .." } else { "" }) }
        leaf => {
            let moved: Vec<&str> = others.iter().filter(|(_, o)| *o != Some(leaf)).map(|(l, _)| *l).collect();
            let quoted = matches!(leaf, Json::Str(s) if moved.iter().any(|l| s.contains(&format!("⟨{l}⟩")) || s.contains(&number(l).to_string())));
            let mut text = leaf.to_string();
            for l in &moved { text = text.replace(&number(l).to_string(), &format!("⟨{l}⟩")) }
            let hidden: Vec<&str> = moved.iter().filter(|l| !text.contains(&format!("⟨{l}⟩"))).copied().collect();
            let text = if hidden.is_empty() || quoted { text } else { format!("⟨computed from {}⟩", moved.join(" + ")) };
            text.replace("/ok/", "/")
        }
    }
}

// ───────── before a run ─────────
/// Everything that is missing or does not fit, at once.
fn needs(engine: &Engine, w: &Workspace, shape: &Shape, form: &Json, holes: &[&str], at: &str, found: &mut Vec<(What, String)>, wrong: &mut Vec<String>) {
    if holes.contains(&at) { return }
    match shape {
        Shape::Need(what) => match form {
            Json::Link(l) => {
                let fits = match (w.get(l.id()), what) { (None, _) => { wrong.push(format!("{at}: {} does not exist", l.id())); return } (Some((k, _, _)), What::Component(c)) => k == c, (Some((_, s, _)), What::Speaks(x)) => *s == Some(*x), (Some((_, _, s)), What::Signs(x)) => *s == Some(*x) };
                if fits { found.push((*what, l.id().into())) } else { wrong.push(format!("{at}: {} is {}, {what:?} is needed", l.id(), w[l.id()].0)) }
            }
            _ => wrong.push(format!("{at}: choose a connection ({what:?})")),
        },
        Shape::Maybe(of) => if *form != Json::Null { needs(engine, w, of, form, holes, at, found, wrong) },
        Shape::Fields(f) => for (n, s) in f { needs(engine, w, s, form.get(n).unwrap_or(&Json::Null), holes, &format!("{at}/{n}"), found, wrong) },
        Shape::Cases(c) => match c.iter().find_map(|(n, s)| form.get(n).map(|f| (n, s, f))) { Some((n, s, f)) => needs(engine, w, s, f, holes, &format!("{at}/{n}"), found, wrong), None => wrong.push(format!("{at}: choose one of {}", c.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>().join(", "))) },
        Shape::Named(of) => if let Json::Map(m) = form { for (n, f) in m { needs(engine, w, of, f, holes, &format!("{at}/{n}"), found, wrong) } },
        Shape::Node => {
            let Ok(tool) = Tool::from_json(form) else { wrong.push(format!("{at}: not a tool")); return };
            let Some(node) = engine.node(&tool.component) else { wrong.push(format!("{at}: no component {}", tool.component)); return };
            let open: Vec<String> = tool.open.iter().map(|o| format!("{at}/form{o}")).collect();
            needs(engine, w, &node.shape(), &tool.form, &open.iter().map(String::as_str).collect::<Vec<_>>(), &format!("{at}/form"), found, wrong);
        }
        Shape::Null | Shape::Free => {}
        _ => if *form == Json::Null { wrong.push(format!("{at}: is empty")) },
    }
}
fn may(engine: &Engine, node: &dyn AnyNode, form: &Json, found: &[(What, String)], seen: &[Seen]) -> Vec<May> {
    let mut all: Vec<May> = vec![];
    let mut add = |c: &Card, on: Vec<String>, approver: Option<String>| { let m = May { does: if c.effect.is_some() { format!("{}@{}", c.does, c.version) } else { c.does.clone() }, effect: c.effect.map_or("wait", effect_name).into(), on, many: c.many, approver, undo: c.undo, seen: seen.iter().any(|s| s.does.starts_with(&c.does)) }; if !all.contains(&m) { all.push(m) } };
    for c in node.cards() { add(&c, c.on.map_or(vec![], |w| found.iter().filter(|(f, _)| *f == w).map(|(_, id)| id.clone()).collect::<BTreeSet<_>>().into_iter().collect()), None) }
    fn tools(shape: &Shape, form: &Json, out: &mut Vec<Tool>) { match shape { Shape::Node => out.extend(Tool::from_json(form)), Shape::Named(of) => if let Json::Map(m) = form { for (_, f) in m { tools(of, f, out) } }, Shape::Fields(f) => for (n, s) in f { if let Some(j) = form.get(n) { tools(s, j, out) } }, _ => {} } }
    let mut found_tools = vec![];
    tools(&node.shape(), form, &mut found_tools);
    for t in found_tools { if let Some(n) = engine.node(&t.component) { let on = if let Some(Json::Link(l)) = t.form.get("connection") { vec![l.id().to_owned()] } else { vec![] }; for c in n.cards() { add(&c, on.clone(), t.approver.clone()) } } }
    all
}
use crate::contract::effect_name;
pub fn card_of(node: &dyn AnyNode) -> Vec<String> { node.cards().iter().filter(|c| c.effect.is_some()).map(|c| format!("{}: {}@{}", c.stop, c.does, c.version)).collect() }
pub fn form_of(doc: &Doc) -> Json { let mut f = doc.data.clone(); for s in &doc.sources { if let Source::Connection { path, id } = s { f.put(path, Json::Link(Link::chosen(id, path))) } } f }
pub fn rehearse(engine: &Engine, w: &Workspace, doc: &Doc) -> Result<Rehearsal, Vec<String>> {
    let node = engine.node(doc.component).ok_or_else(|| vec![format!("no component {}", doc.component)])?;
    let form = form_of(doc);
    let holes: Vec<(&str, &str)> = doc.sources.iter().filter_map(|s| if let Source::Value { path, from } = s { Some((*path, *from)) } else { None }).collect();
    let (mut found, mut wrong) = (vec![], vec![]);
    needs(engine, w, &node.shape(), &form, &holes.iter().map(|h| h.0).collect::<Vec<_>>(), "", &mut found, &mut wrong);
    if !wrong.is_empty() { return Err(wrong) }
    let mut r = Walk { node, form: form.clone(), holes, start: None }.walk();
    r.may = may(engine, node, &form, &found, &r.seen);
    r.card = card_of(node);
    Ok(r)
}
impl fmt::Display for Rehearsal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "may (complete)")?;
        for m in &self.may { writeln!(f, "  [{}] {}{}{}{}", m.effect, m.does, if m.on.is_empty() { String::new() } else { format!(" on {}", m.on.join(" or ")) }, m.approver.as_ref().map_or(if m.many { ", many".into() } else { String::new() }, |a| format!(", only if {a} agrees")), if m.undo { ", when cancelled" } else if m.seen { "" } else { "   (not met by a probe)" })? }
        writeln!(f, "seen (examples, {} places{})", self.places, if self.cut { ", cut" } else { "" })?;
        for s in &self.seen { writeln!(f, "  {}: {}{}{} {}", s.stop, s.does, if s.on.is_empty() { String::new() } else { format!(" on {}", s.on) }, s.times.as_ref().map_or(String::new(), |t| format!(" {t}")), s.with)? }
        for e in &self.ends { writeln!(f, "  ends: {e}")? }
        if !self.decides.is_empty() { writeln!(f, "  which way it goes depends on: {}", self.decides.iter().cloned().collect::<Vec<_>>().join(", "))? }
        Ok(())
    }
}

// ───────── when a new build starts ─────────
#[derive(Debug, PartialEq)]
pub enum Verdict { GoesOn { left: usize, new_ahead: Vec<String>, passed_by: Vec<String> }, Held(String) }
/// Nothing is sent and nothing is written: decode the row with this build's types, then walk the pure functions from its stop.
pub fn after_deploy(engine: &Engine, row: &Row) -> Verdict {
    let Some(node) = engine.node(&row.component) else { return Verdict::Held(format!("this build has no {}", row.component)) };
    let form = load(&row.form);
    let Some(stop) = row.stop.as_deref().and_then(Json::parse) else { return Verdict::GoesOn { left: 0, new_ahead: vec![], passed_by: vec![] } };
    if let Err(f) = node.reads(&form, &stop) { return Verdict::Held(format!("this build cannot read it: {}", f.text)) }
    let (name, cards) = (stop_name(&stop), node.cards());
    let opens: Vec<Open> = row.items.iter().filter_map(|i| Json::parse(&i.open).as_ref().and_then(Open::from_json)).collect();
    for o in &opens { if let Open::Call { op, version, .. } = o { if !cards.iter().any(|c| !c.undo && c.stop == name && c.does == *op && c.version == *version) {
        let now: Vec<String> = cards.iter().filter(|c| c.stop == name).map(|c| format!("{}@{}", c.does, c.version)).collect();
        return Verdict::Held(format!("it rests at `{name}` for {op}@{version}, this build waits there for {}", if now.is_empty() { "nothing".into() } else { now.join(", ") }))
    } } }
    let open = if let Some(at_most) = row.many { Open::Each { at_most, items: opens } } else if let Some(o) = opens.first() { o.clone() } else { return Verdict::Held("no request".into()) };
    let r = Walk { node, form, holes: vec![], start: Some((stop, open)) }.walk();
    if let Some(e) = r.ends.iter().find(|e| e.contains(UNREADABLE) || e.contains(INSERTED)) { return Verdict::Held(e.clone()) }
    let ahead: BTreeSet<String> = r.seen.iter().filter(|s| s.stop != name).map(|s| format!("{}: {}", s.stop, s.does)).collect();
    let new: BTreeSet<String> = card_of(node).into_iter().filter(|c| !row.may.contains(c)).collect();
    Verdict::GoesOn { left: row.count(|s| *s == State::Ready), new_ahead: new.intersection(&ahead).cloned().collect(), passed_by: new.difference(&ahead).cloned().collect() }
}

// ───────── when a plugin is admitted ─────────
/// Every value of the form is a hole. What the compiler cannot see and a pure function lets us try.
pub fn admit(engine: &Engine, key: &str) -> Vec<String> {
    let Some(node) = engine.node(key) else { return vec![format!("no component {key}")] };
    let Shape::Fields(fields) = node.shape() else { return vec![] };
    let mut form = Json::Map(vec![]);
    let mut holes = vec![];
    for (n, s) in &fields { if let Shape::Need(_) = s { form.put(&format!("/{n}"), Json::Link(Link::chosen(&format!("<{n}>"), &format!("/{n}")))) } else { holes.push((format!("/{n}"), (*n).to_owned())) } }
    let walk = Walk { node, form, holes: holes.iter().map(|(p, n)| (p.as_str(), n.as_str())).collect(), start: None };
    let mut found = BTreeSet::new();
    let shown = |m: &Result<Moved, Fault>| match m { Ok(Moved::Wait { stop, open, .. }) => format!("{stop} {}", open.to_json()), Ok(Moved::Done { out, .. }) => out.to_string(), Err(f) => f.text.clone() };
    fn keyed(o: &Open, out: &mut Vec<(String, String)>) { match o { Open::Call { op, effect, request, .. } if effect == "keyed" => out.push((op.clone(), request.to_string())), Open::Each { items, .. } => items.iter().for_each(|i| keyed(i, out)), Open::Ask { deliver, .. } => keyed(deliver, out), _ => {} } }
    let (mut queue, mut met, mut reached) = (vec![], BTreeSet::new(), BTreeSet::new());
    queue.extend((0..walk.forms(&mut Probe::default()).len()).map(|i| vec![i]));
    while let Some(path) = queue.pop() {
        if met.len() == PLACES { break }
        let (_, one) = walk.play(&path, &mut Probe::default(), "a");
        let (_, two) = walk.play(&path, &mut Probe::default(), "a");
        let (_, key) = walk.play(&path, &mut Probe::default(), "b");
        if shown(&one) != shown(&two) { found.insert(format!("{key_}: the same place and answer gave two different moves: a clock, a random number or a static", key_ = node.key())); break }
        let Ok(Moved::Wait { stop, open, .. }) = &one else { continue };
        if !met.insert(format!("{} {}", abstracted(stop), abstracted(&open.to_json()))) { continue }
        reached.insert(stop_name(stop));
        if node.cards().iter().any(|c| c.undo && c.stop == stop_name(stop)) && !matches!(node.cancel(&walk.forms(&mut Probe::default())[0], stop, &Once("a".into())), Ok(Some(_))) { found.insert(format!("{}: `{}` declares an undo and `cancel` gives none", node.key(), stop_name(stop))); }
        if let Ok(Moved::Wait { open: other, .. }) = &key {
            let (mut a, mut b) = (vec![], vec![]);
            keyed(open, &mut a);
            keyed(other, &mut b);
            for (x, y) in a.iter().zip(&b) { if x == y { found.insert(format!("{}: says Keyed, but its request does not carry the key", x.0)); } }
        }
        queue.extend((0..walk.answers(stop, open, &mut Probe::default()).len()).map(|c| [path.as_slice(), &[c]].concat()));
    }
    for c in node.cards() { if !reached.contains(&snake(&c.stop)) { found.insert(format!("{}: no probe reaches the stop `{}`", node.key(), c.stop)); } }
    found.into_iter().collect()
}
