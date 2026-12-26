//! The one walk over (shape, data, sources). Check, aliases, defaults, arms, secrets and budgets are answered here and nowhere else.
use crate::{consts::{kind_name, secret}, consts::run::kind_of, kinds::{Dec, File}, node::*, table::*, vault::*, words::{matches, number, rank}};
use serde_json::{Map, Value, json};
use std::{collections::{BTreeMap, BTreeSet}, marker::PhantomData, sync::Arc};

/// `visits` bounds the work and not only the data: a choice inside a choice that nobody has decided is looked at more than once.
#[derive(Clone, Copy)]
pub struct Limits { pub nodes: usize, pub depth: usize, pub text: usize, pub visits: usize }
impl Limits { pub const DEFAULT: Limits = Limits { nodes: 20_000, depth: 64, text: 1 << 20, visits: 100_000 }; }
/// What the walk may ask the server for. Without a vault every kept secret is unknown.
#[derive(Clone, Copy)]
pub struct Env<'e> { pub limits: Limits, pub vault: &'e Vault, pub known: crate::Known, pub(crate) kept: Option<&'e Kept>, pub(crate) want: Option<&'e str> }
impl Env<'_> { pub fn new() -> Env<'static> { Env { limits: Limits::DEFAULT, vault: &EMPTY, known: crate::Known { words: &[], kinds: &[] }, kept: None, want: None } } }
impl Default for Env<'static> { fn default() -> Self { Env::new() } }
#[derive(Clone, Default)]
pub(crate) struct Kept { vault: Vault, /** results that are in the plan already, and the source that gave each */ came: BTreeMap<String, Source> }

/// A finding. It holds addresses, codes and numbers of the form, never a value of the person.
#[derive(Debug, Clone, PartialEq)]
pub struct Note {
    pub at: String, pub code: String, pub args: Value, /** `false`: only a warning */ pub error: bool, /** holds only if this arm is chosen */ pub arm: Option<String>,
    /// The place in the form: `/receivers/*/?target/mail/address`. Labels and translations are filed under it.
    pub place: String, pub label: String,
}
/// What the walk says about a draft.
#[derive(Debug)]
pub struct Report<T> {
    pub notes: Vec<Note>,
    /// Addresses whose value stays in the draft and goes no further, because their place does not apply.
    pub aside: Vec<String>,
    /// Every computed or asked choice and the arms that can still hold. A client that cannot judge a rule reads it here.
    pub cases: BTreeMap<String, Vec<String>>,
    /// Taken out of `draft`: from every arm, chosen or not, and from places nobody can read.
    pub secrets: Vec<Taken>,
    /// The draft as it may be stored and shown; right or wrong, it is sealed.
    pub draft: Draft,
    pub valid: Option<Valid<T>>,
}
/// Proof: every entry was accounted for and nothing is wrong. Something may still wait for the run.
pub struct Valid<T> { proof: Proof, of: PhantomData<fn() -> T> }
struct Proof { shape: Ref, plan: Draft, node: Node, waits: Vec<(String, bool)>, later: Vec<(String, String)>, kept: Kept }
/// Proof: nothing waits.
pub struct Ready<T> { node: Node, of: PhantomData<fn() -> T> }
impl<T> std::fmt::Debug for Valid<T> { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.debug_struct("Valid").field("node", &self.proof.node).field("waits", &self.proof.waits).field("later", &self.proof.later).finish() } }

impl<T> Valid<T> {
    /// What the run has to work out: the address, and whether it is needed on every way.
    pub fn waits(&self) -> &[(String, bool)] { &self.proof.waits }
    /// Limits that nobody could check yet.
    pub fn later(&self) -> &[(String, String)] { &self.proof.later }
    pub fn node(&self) -> &Node { &self.proof.node }
    /// True if the plan has a value or a source at this address. What was set aside is not in the plan.
    pub fn plans(&self, at: &str) -> bool { self.proof.plan.data.pointer(at).is_some() || self.proof.plan.sources.iter().any(|s| s.path() == at) }
    /// Put results in and look again. Results are data: nothing in them is evaluated.
    pub fn fill(self, results: &BTreeMap<String, Value>) -> Report<T> { self.fill_with(results, &Env::new()) }
    pub fn fill_with(self, results: &BTreeMap<String, Value>, env: &Env<'_>) -> Report<T> {
        let mut p = self.proof;
        for (at, v) in results {
            let Some(i) = p.plan.sources.iter().position(|s| s.path() == at && !matches!(s, Source::Use { .. })) else { continue };
            let src = p.plan.sources.remove(i);
            p.kept.came.insert(at.clone(), src.clone());
            let v = match src { Source::Expression { then, .. } => then.into_iter().find(|(from, _)| from == v).map_or_else(|| v.clone(), |p| p.1), _ => v.clone() };
            if let Some(slot) = p.plan.data.pointer_mut(at) { *slot = v }
        }
        run(p.shape, p.plan, &Env { kept: Some(&p.kept), ..*env }).typed()
    }
    pub fn ready(self) -> Result<Ready<T>, Valid<T>> { if self.proof.waits.is_empty() { Ok(Ready { node: self.proof.node, of: PhantomData }) } else { Err(self) } }
}
impl<T: Form> Ready<T> { pub fn take(self) -> Result<T, Defect> { T::take(self.node) } }
impl<T> Ready<T> { pub fn node(self) -> Node { self.node } }

pub fn check<T: Form>(draft: Draft) -> Report<T> { check_with(draft, &Env::new()) }
pub fn check_with<T: Form>(draft: Draft, env: &Env<'_>) -> Report<T> { run(Ref::Const(T::SHAPE), draft, env).typed() }
/// The same for a form without a Rust type.
pub fn check_shape(shape: Ref, draft: Draft) -> Report<()> { run(shape, draft, &Env::new()).typed() }
pub fn check_shape_with(shape: Ref, draft: Draft, env: &Env<'_>) -> Report<()> { run(shape, draft, env).typed() }
/// While somebody edits: a finding that the draft had before, about a value that they did not touch, is a warning. A *new* mistake at an untouched
/// place stays an error. `valid` does not change: activation refuses both. (Kubernetes calls it ratcheting; "new stays an error" is from entrant D.)
pub fn check_edit(shape: Ref, before: &Draft, after: Draft, env: &Env<'_>) -> Report<()> {
    let had = run(shape.clone(), before.clone(), env).notes;
    let mut now = run(shape, after, env);
    let src = |d: &Draft, at: &str| d.sources.iter().filter(|s| s.path() == at || below(s.path(), at)).map(|s| { let mut s = s.clone(); let p = s.path()[at.len()..].to_owned(); *s.path_mut() = p; s }).collect::<Vec<_>>();
    for n in now.notes.iter_mut().filter(|n| n.error) {
        let (v, s) = (now.draft.data.pointer(&n.at), src(&now.draft, &n.at));
        // rows move when one is deleted: the same value at the same place of the form is the same mistake
        n.error = !had.iter().any(|o| o.code == n.code && o.args == n.args && o.place == n.place && (o.at == n.at || v.is_some_and(|v| !v.is_null())) && before.data.pointer(&o.at) == v && src(before, &o.at) == s);
    }
    now.notes.sort_by(|a, b| (!a.error, &a.at).cmp(&(!b.error, &b.at)));
    now.typed()
}

pub(crate) fn esc(k: &str) -> String { k.replace('~', "~0").replace('/', "~1") }
pub(crate) fn below(path: &str, root: &str) -> bool { path.strip_prefix(root).is_some_and(|r| r.starts_with('/')) }

type Scope = Vec<(Str, Node)>;
type Memo = BTreeMap<(usize, String, Outside, bool, String), (Node, Vec<Note>, Vec<(String, String)>)>;
struct Walk<'a> {
    env: &'a Env<'a>, shapes: &'a BTreeMap<String, Value>,
    sources: BTreeMap<&'a str, &'a Source>, used: BTreeSet<&'a str>,
    seen: BTreeSet<String>, /** read without looking inside */ whole: BTreeSet<String>,
    /** `true`: a text at the place of a secret, so it gets an id */ secrets: BTreeMap<String, (bool, Places)>, given: BTreeMap<String, Value>, /** kept secrets of the document */ stay: BTreeMap<String, (String, Places)>, /** the form has secrets somewhere */ private: bool, hides: BTreeMap<usize, bool>, kept: Kept, /** kept secret -> where it is used */ held: BTreeMap<String, String>,
    aside: BTreeSet<String>, cases: BTreeMap<String, Vec<String>>, notes: Vec<Note>, waits: BTreeMap<String, bool>, later: Vec<(String, String)>,
    /** inside an arm that may not hold */ unsure: usize, /** inside a value that was set aside */ quiet: usize, visits: usize, memo: Memo, alive: Vec<Arc<Shape>>, /** the step for people, and the step of the vault */ trail: Vec<(String, Option<String>)>, /** `""` is an answer at this address */ lenient: Option<String>, want: Option<(Ask, Fields)>,
}
pub(crate) struct Raw { pub notes: Vec<Note>, aside: Vec<String>, pub cases: BTreeMap<String, Vec<String>>, secrets: Vec<Taken>, pub stay: BTreeMap<String, (String, Places)>, pub aside_: Vec<String>, draft: Draft, proof: Option<Proof>, pub want: Option<(Ask, Fields)> }
impl Raw { fn typed<T>(self) -> Report<T> { Report { notes: self.notes, aside: self.aside, cases: self.cases, secrets: self.secrets, draft: self.draft, valid: self.proof.map(|proof| Valid { proof, of: PhantomData }) } } }

pub(crate) fn run(shape: Ref, mut draft: Draft, env: &Env<'_>) -> Raw {
    if draft.data.is_null() && matches!(&*shape, Shape::Record(r) if r.items.is_empty() && !r.open) { draft.data = json!({}) } // `()`
    let source_list = std::mem::take(&mut draft.sources);
    let shapes = std::mem::take(&mut draft.seen);
    let mut w = Walk { env, shapes: &shapes, sources: BTreeMap::new(), used: BTreeSet::new(), seen: BTreeSet::new(), whole: BTreeSet::new(), secrets: BTreeMap::new(), given: BTreeMap::new(), stay: BTreeMap::new(), private: hides(&shape), hides: BTreeMap::new(), kept: Kept { came: env.kept.map(|k| k.came.clone()).unwrap_or_default(), ..Kept::default() }, held: BTreeMap::new(), aside: BTreeSet::new(), cases: BTreeMap::new(), notes: vec![],
        waits: BTreeMap::new(), later: vec![], unsure: 0, quiet: 0, visits: 0, memo: BTreeMap::new(), alive: vec![], trail: vec![], lenient: None, want: None };
    let mut n = 0;
    let node = if let Err(code) = size(&draft.data, &env.limits, 0, &mut n).and_then(|()| shapes.values().try_for_each(|v| size(v, &env.limits, 0, &mut n))) { w.note("", code, Value::Null); w.secrets.insert(String::new(), Default::default()); Node::Null } else {
        for s in &source_list { if w.sources.insert(s.path(), s).is_some() { w.note(s.path(), "two_sources", Value::Null) } }
        let node = w.value(&shape, &draft.data, "", Outside::Any, &vec![]);
        if w.visits > env.limits.visits { w.notes.clear(); w.note("", "too_much_work", json!(env.limits.visits)); w.secrets = BTreeMap::from([(String::new(), Default::default())]); w.aside.clear() } else {
            w.balance(&draft.data, "");
            let left: Vec<_> = w.sources.keys().filter(|k| !w.used.contains(*k)).copied().collect();
            for at in left { w.note(at, "source_without_place", Value::Null) }
        }
        node
    };
    let Walk { secrets, aside, mut notes, waits, later, cases, kept, want, mut given, stay, .. } = w;
    let mut had = BTreeSet::new();
    notes.retain(|n| had.insert((n.error, n.at.clone(), n.code.clone(), n.arm.clone())));
    notes.sort_by(|a, b| (!a.error, &a.at).cmp(&(!b.error, &b.at)));
    let proof = notes.iter().all(|n| !n.error).then(|| {
        let mut plan = Draft { data: draft.data.clone(), sources: source_list.clone(), seen: shapes.clone(), ..draft.clone() };
        for at in &aside { remove(&mut plan.data, at); plan.sources.retain(|s| s.path() != at && !below(s.path(), at)); }
        Proof { shape, plan, node, waits: waits.into_iter().collect(), later, kept }
    });
    let mut out = vec![];
    let deep = notes.iter().any(|n| n.code == "too_deep"); // writing it out would be as deep
    for (at, (own, places)) in secrets { if let Some(v) = draft.data.pointer_mut(&at) && !v.is_null() {
        let id = own.then(fresh_id);
        let v = std::mem::replace(v, id.as_ref().map_or(Value::Null, |id| json!({"held": id})));
        let given = given.remove(&at);
        out.push(Taken { at, id, places, given, secret: Secret::new(match v { Value::String(s) => s, _ if deep => String::new(), v => v.to_string() }) });
    } }
    draft.sources = source_list; draft.seen = shapes;
    Raw { notes, aside_: aside.iter().cloned().collect(), aside: aside.into_iter().collect(), cases, secrets: out, stay, draft, proof, want }
}
fn size(v: &Value, l: &Limits, depth: usize, n: &mut usize) -> Result<(), &'static str> {
    *n += 1;
    if *n > l.nodes { return Err("too_many_values") }
    if depth > l.depth { return Err("too_deep") }
    match v {
        Value::String(s) if s.len() > l.text => Err("text_too_long"),
        Value::Array(a) => a.iter().try_for_each(|v| size(v, l, depth + 1, n)), Value::Object(m) => m.values().try_for_each(|v| size(v, l, depth + 1, n)), _ => Ok(()),
    }
}
pub(crate) fn remove(v: &mut Value, at: &str) -> Option<Value> {
    let (up, key) = at.rsplit_once('/')?;
    v.pointer_mut(up)?.as_object_mut()?.remove(&key.replace("~1", "/").replace("~0", "~"))
}
/// Every ask of these items, through the arms.
pub(crate) fn asks<'s>(items: &'s [Item], out: &mut Vec<&'s Ask>) {
    for i in items { match i { Item::Ask(a) => out.push(a), Item::Cases { shape, .. } => if let Shape::Cases { arms, .. } = &**shape { for a in arms.iter() { asks(&a.items, out) } } } }
}
/// Whether a secret can stand anywhere in this shape. Unknown means yes. A type is known by its table and not by its name.
pub(crate) fn hides(s: &Shape) -> bool { hiding(s, &mut vec![]) }
fn hiding(s: &Shape, on: &mut Vec<usize>) -> bool {
    if on.contains(&ptr(s)) { return false }
    on.push(ptr(s));
    let items = |l: &[Item], on: &mut Vec<usize>| { let mut a = vec![]; asks(l, &mut a); a.iter().any(|a| hiding(&a.shape, on)) };
    match s {
        Shape::Secret | Shape::Unknown { .. } => true,
        Shape::Record(r) => items(&r.items, on),
        Shape::Choice { arms, .. } | Shape::Cases { arms, .. } => arms.iter().any(|a| items(&a.items, on)),
        Shape::List { of, .. } | Shape::Map { of, .. } | Shape::Named { over: of, .. } => hiding(of, on),
        Shape::Text | Shape::Bool | Shape::Json | Shape::Float | Shape::Int { .. } | Shape::Use(_) | Shape::File | Shape::Loaded => false,
    }
}
fn dec_json(d: Dec) -> Value { let t = d.to_string(); match serde_json::from_str::<Value>(&t) { Ok(v) if v.to_string() == t => v, _ => json!({"dec": t}) } }
pub(crate) fn lit_json(l: &Lit) -> Value {
    match l { Lit::Null => Value::Null, Lit::Bool(b) => json!(b), Lit::Int(i) => i64::try_from(*i).map(|i| json!(i)).or_else(|_| u64::try_from(*i).map(|i| json!(i))).unwrap_or_else(|_| dec_json(Dec::int(*i))), Lit::Dec(d) => dec_json(*d), Lit::Text(s) | Lit::Arm(s) => json!(&**s), Lit::List(l) => l.iter().map(lit_json).collect() }
}
/// A literal as it is stored in this shape: an arm has the wire of its choice.
pub(crate) fn stored_lit(l: &Lit, s: &Shape) -> Value {
    match (l, s) { (Lit::Arm(k), Shape::Choice { wire: Wire::Tagged, .. }) => json!({"mode": &**k}), (Lit::Arm(k), Shape::Choice { wire: Wire::Outer, .. }) => json!({&**k: {}}), _ => lit_json(l) }
}
/// What a condition says. `Waits`: a source or a repaired answer will tell. `Strange`: nobody here can ever tell, and the form is not usable by this process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tell { No, Yes, Waits, Strange }
impl Cond {
    pub(crate) fn tell(&self, scope: &[(Str, Node)]) -> Tell {
        let b = |b| if b { Tell::Yes } else { Tell::No };
        let fold = |l: &[Cond], end: Tell, all: Tell| { let v: Vec<Tell> = l.iter().map(|c| c.tell(scope)).collect(); if v.contains(&end) { end } else if v.contains(&Tell::Strange) { Tell::Strange } else if v.contains(&Tell::Waits) { Tell::Waits } else { all } };
        match self {
            Cond::Is(is) => b(*is), Cond::Strange(_) => Tell::Strange,
            Cond::Not(c) => match c[0].tell(scope) { Tell::Yes => Tell::No, Tell::No => Tell::Yes, t => t },
            Cond::All(l) => fold(l, Tell::No, Tell::Yes), Cond::Any(l) => fold(l, Tell::Yes, Tell::No),
            Cond::Test { read, op, arg } => {
                let Some((_, n)) = scope.iter().rev().find(|s| s.0 == *read) else { return Tell::Strange };
                if matches!(n, Node::Wait) { return Tell::Waits }
                if matches!(n, Node::Keep) { return Tell::Waits } // the stored value decides, and it is not here: `over(stored, edit)` brings the two together
                let given = !matches!(n, Node::Null | Node::Clear);
                let is = |l: &Lit| match (n.bare(), l) { (Node::Text(a), Lit::Text(b)) => **a == **b, (Node::Bool(a), Lit::Bool(b)) => a == b, (Node::Choice { arm, .. }, Lit::Arm(b)) => arm == b, (_, l) => matches!((rank(n), number(l)), (Some(a), Some(b)) if a == b) };
                let than = |f: fn(Dec, Dec) -> bool| match (rank(n), number(arg)) { (Some(a), Some(c)) => b(f(a, c)), (None, Some(_)) if !given => Tell::No, _ => Tell::Strange };
                match op { // no `_`: a new operator stops the build here
                    Op::Given => b(given),
                    Op::Empty => b(match n.bare() { Node::List(l) => l.is_empty(), Node::Map(l) => l.is_empty(), Node::Text(s) => s.is_empty(), _ => !given }),
                    Op::Eq => b(is(arg)), Op::In => match arg { Lit::List(l) => b(l.iter().any(is)), _ => Tell::Strange },
                    Op::Lt => than(|a, b| a < b), Op::Le => than(|a, b| a <= b), Op::Gt => than(|a, b| a > b), Op::Ge => than(|a, b| a >= b),
                    Op::Contains => match (arg, n.bare()) { (Lit::Text(t), Node::Text(s)) => b(s.contains(&**t)), (Lit::Text(_), Node::List(l)) if l.iter().any(|n| matches!(n, Node::Wait)) && !l.iter().any(|n| matches!((n.bare(), arg), (Node::Text(s), Lit::Text(t)) if **s == **t)) => Tell::Waits,
                        (Lit::Text(t), Node::List(l)) => b(l.iter().any(|n| matches!(n.bare(), Node::Text(s) if **s == **t))), (Lit::Text(_), Node::Null) => Tell::No, _ => Tell::Strange },
                    Op::Matches => match (arg, n.bare()) { (Lit::Text(re), Node::Text(s)) => matches(re, s).map_or(Tell::Strange, b), (Lit::Text(_), Node::Null) => Tell::No, _ => Tell::Strange },
                }
            }
        }
    }
}
/// The arms that can still hold, in order: the first certain one ends the list. And the first arm whose rule nobody here can judge.
pub(crate) fn possible<'s>(arms: &'s [Arm], scope: &[(Str, Node)]) -> (Vec<&'s Arm>, Option<&'s Arm>) {
    let (mut out, mut strange) = (vec![], None);
    for a in arms { match a.when.as_ref().map_or(Tell::Yes, |c| c.tell(scope)) { Tell::No => {} Tell::Waits => out.push(a), Tell::Strange => { out.push(a); strange = strange.or(Some(a)) } Tell::Yes => { out.push(a); break } } }
    (out, strange)
}
/// The answer that stands at `from` as seen from here: a neighbour, a parameter, or a field inside a neighbour (`mail/format`).
fn look(from: &str, scope: &[(Str, Node)]) -> Node {
    let mut way = from.split('/'); let head = way.next().unwrap_or("");
    let Some(mut n) = scope.iter().rev().find(|s| *s.0 == *head).map(|s| &s.1) else { return Node::Wait };
    for k in way { n = match n { Node::Record(f) => match f.get(k) { Some(n) => n, None => return Node::Wait }, Node::Null => return Node::Null, _ => return Node::Wait } }
    n.clone()
}
pub(crate) fn project(reads: &[(Str, Kind)], by: &[(Str, Str)], scope: &[(Str, Node)]) -> Scope { reads.iter().map(|(p, _)| (p.clone(), look(bound(by, p), scope))).collect() }

/// What the ban of a place says about a source.
fn banned(o: Outside, program: bool) -> Option<&'static str> { match (o, program) { (Outside::Any, _) | (Outside::Data, false) => None, (Outside::Nothing, false) => Some("takes_no_data"), (Outside::Data | Outside::Nothing, true) => Some("takes_no_expression") } }
impl<'a> Walk<'a> {
    fn step(&mut self, name: &str, way: Option<&str>) { self.trail.push((name.into(), way.map(Into::into))) }
    fn place(&self) -> String { self.trail.iter().filter_map(|s| s.1.as_ref()).map(|s| format!("/{s}")).collect() }
    /// The result in which this address stands, if a run has put one above it.
    fn came(&self, at: &str) -> Option<&Source> { if self.kept.came.is_empty() { return None } self.kept.came.iter().find(|(p, _)| below(at, p)).map(|p| p.1) }
    fn note(&mut self, at: &str, code: &str, args: Value) { if self.quiet == 0 { let place = self.trail.iter().map(|s| format!("/{}", s.0)).collect(); self.notes.push(Note { at: at.into(), code: code.into(), args, error: true, arm: None, place, label: String::new() }) } }
    /// Books: an entry of the data that no branch has read refuses the proof. (From "Balanced books".)
    fn balance(&mut self, v: &Value, at: &str) {
        if self.whole.contains(at) { return }
        if !self.seen.contains(at) { return self.note(at, "unaccounted", Value::Null) }
        match v { Value::Object(m) => for (k, v) in m { self.balance(v, &format!("{at}/{}", esc(k))) }, Value::Array(l) => for (i, v) in l.iter().enumerate() { self.balance(v, &format!("{at}/{i}")) }, _ => {} }
    }
    fn wrong(&mut self, s: &Shape, v: &Value, at: &str) -> Node {
        let got = match v { Value::Null => "nothing", Value::Bool(_) => "yes or no", Value::Number(_) => "a number", Value::String(_) => "text", Value::Array(_) => "a list", Value::Object(_) => "a record" };
        self.note(at, "wrong_kind", json!({"expected": kind_name(kind_of_any(s)), "got": got}));
        self.close(s, at);
        if self.private && (v.is_object() || v.is_array()) { self.secrets.entry(at.into()).or_default(); } // `{"host": {"token": ".."}}`: somebody has put it in the wrong place
        Node::Null
    }
    /// Nobody looks inside; if a secret may be there, all of it is one.
    fn close(&mut self, s: &Shape, at: &str) { self.whole.insert(at.into()); if hides(s) { self.secrets.entry(at.into()).or_default(); } }
    fn wait(&mut self, at: &str) -> Node { if self.quiet == 0 { let sure = self.unsure == 0; *self.waits.entry(at.into()).or_insert(sure) |= sure } Node::Wait }

    fn value(&mut self, s: &Shape, v: &Value, at: &str, literal: Outside, scope: &Scope) -> Node {
        self.visits += 1;
        if self.visits > self.env.limits.visits { return Node::Null }
        // several arms ask the same thing of the same value: it is walked once
        let again = (self.unsure > 0 && (v.is_object() || v.is_array())).then(|| { let mut k = if scope.is_empty() { String::new() } else { format!("{scope:?}") }; if *self.hides.entry(ptr(s)).or_insert_with(|| hides(s)) { k += &self.place() } (ptr(s), at.to_owned(), literal, self.quiet > 0, k) });
        if let Some(k) = &again && let Some((n, notes, later)) = self.memo.get(k) { self.notes.extend(notes.iter().cloned()); self.later.extend(later.iter().cloned()); return n.clone() }
        let (notes, later) = (self.notes.len(), self.later.len());
        let n = self.value_(s, v, at, literal, scope);
        if let Some(k) = again { self.memo.insert(k, (n.clone(), self.notes[notes..].to_vec(), self.later[later..].to_vec())); }
        n
    }
    fn value_(&mut self, s: &Shape, v: &Value, at: &str, literal: Outside, scope: &Scope) -> Node {
        self.seen.insert(at.into());
        if let Some((path, src)) = self.sources.get_key_value(at).map(|(p, s)| (*p, *s)) {
            self.used.insert(path);
            if !v.is_null() { self.note(at, "both_value_and_source", Value::Null); self.close(s, at); return Node::Null }
            let base = { let mut b = s; while let Shape::Named { over, .. } = b { b = over } b };
            return match (src, base) {
                (Source::Use { id, of, .. }, Shape::Use(want)) if **want == **of => Node::Use { id: id.clone() },
                (Source::Use { .. }, Shape::Use(want)) => { self.note(at, "other_component", json!({"expected": &**want})); Node::Null }
                (Source::Use { .. }, _) => { self.note(at, "takes_no_component", Value::Null); Node::Null }
                (_, b) if matches!(b, Shape::Use(_)) || secret(kind_of(b)) => { self.note(at, "takes_no_expression", Value::Null); Node::Null }
                _ => match banned(literal, src.is_program()) { Some(code) => { self.note(at, code, Value::Null); Node::Null } None => self.wait(at) },
            };
        }
        match (s, v) {
            (Shape::Text, Value::String(t)) => Node::Text(t.clone()),
            (Shape::Bool, Value::Bool(b)) => Node::Bool(*b),
            (Shape::Float, Value::Number(n)) => Node::Float(n.as_f64().unwrap_or(0.0)),
            (Shape::Int { lo, hi }, Value::Number(n)) => {
                let i = n.as_i64().map(i128::from).or(n.as_u64().map(i128::from)).or(n.as_f64().filter(|f| f.fract() == 0.0 && f.abs() < 9e15).map(|f| f as i128)); // 3.0 is 3
                match i { Some(i) if (*lo..=*hi).contains(&i) => Node::Int(i), Some(_) => { self.note(at, "range", lit_json(&Lit::List(vec![Lit::Int(*lo), Lit::Int(*hi)].into()))); Node::Null } None => { self.note(at, "wrong_kind", json!({"expected": "a whole number", "got": "a number"})); Node::Null } }
            }
            (Shape::Json, v) => { let waits = self.inside(v, at, literal); Node::Json { value: v.clone(), waits } }
            (Shape::File, v @ (Value::String(_) | Value::Object(_))) => { self.whole.insert(at.into()); match File::read(v) { Ok(f) => Node::File(f), Err(code) => { self.note(at, code, Value::Null); Node::Null } } }
            (Shape::Loaded, Value::Object(_)) => {
                let Some(doc) = self.shapes.get(at) else { self.note(at, "not_loaded", Value::Null); self.whole.insert(at.into()); return Node::Null };
                let shape = match crate::parse(doc, &self.env.known) { Ok(s) if crate::lint(&s).is_empty() && !hides(&s) => Arc::new(s), _ => { self.note(at, "not_loaded", Value::Null); self.whole.insert(at.into()); return Node::Null } };
                self.alive.push(shape.clone()); // its address is a key of `memo`
                let n = self.value(&shape, v, at, literal, &vec![]);
                Node::Loaded { of: v.as_object().cloned().unwrap_or_default(), waits: n.waits(), seen: crate::digest(&doc.to_string()) }
            }
            // a result never brings a secret, and never the name of a kept one
            (s, _) if secret(kind_of(s)) && self.came(at).is_some() && self.quiet == 0 => { self.note(at, "takes_no_expression", Value::Null); self.close(s, at); Node::Null }
            (Shape::Secret, Value::String(t)) => { let p = self.place(); let e = self.secrets.entry(at.into()).or_default(); e.0 = true; e.1.insert(p); Node::Secret(Secret::new(t.clone())) }
            (Shape::Secret, v) if held(v).is_some() => {
                self.whole.insert(at.into());
                let (id, place) = (held(v).unwrap_or(""), self.place());
                self.stay.entry(at.into()).or_insert_with(|| (id.into(), Places::new())).1.insert(place.clone());
                if self.quiet > 0 { return Node::Null }
                let first = self.held.entry(id.into()).or_insert_with(|| at.into()).clone();
                let got = if first == at { self.env.kept.and_then(|k| k.vault.open(id, &place).ok()).map_or_else(|| self.env.vault.open(id, &place), Ok) } else { Err("secret_twice") };
                match got { Ok(h) => { self.kept.vault.held.insert(id.into(), h.clone()); Node::Secret(h.secret.clone()) } Err(code) => { self.note(at, code, Value::Null); Node::Null } }
            }
            (Shape::List { of, .. }, Value::Array(l)) => { self.step("*", Some("*")); let r = l.iter().enumerate().map(|(i, v)| self.value(of, v, &format!("{at}/{i}"), literal, scope)).collect(); self.trail.pop(); Node::List(r) }
            (Shape::Map { of, .. }, Value::Object(m)) => Node::Map(m.iter().map(|(k, v)| { self.step("*", Some(&esc(k))); let n = self.value(of, v, &format!("{at}/{}", esc(k)), literal, scope); self.trail.pop(); (k.clone(), n) }).collect()),
            (Shape::Record(r), Value::Object(m)) => {
                let mut f = Fields::default();
                self.items(&r.items, m, at, literal, &mut scope.clone(), &mut f);
                let mut known = vec![]; asks(&r.items, &mut known);
                self.unknown(&known, m, at, if r.open { Some(&mut f) } else { None });
                let n = Node::Record(f);
                self.rules(&r.facts, &r.items, &n, m, at);
                n
            }
            (Shape::Choice { wire: Wire::Name, arms, .. }, Value::String(k)) => match arms.iter().find(|a| *a.key == **k) { Some(a) => Node::Choice { arm: a.key.clone(), fields: Fields::default() }, None => { self.unknown_arm(arms, at); Node::Null } },
            (Shape::Choice { wire: wire @ (Wire::Tagged | Wire::Beside), arms, .. }, Value::Object(m)) if m.contains_key("mode") => {
                let beside = *wire == Wire::Beside;
                let (tag, inner) = (format!("{at}/mode"), if beside { at.to_owned() } else { format!("{at}/value") });
                self.seen.extend([tag.clone(), inner.clone()]);
                for k in m.keys().filter(|k| !beside && *k != "mode" && *k != "value") { let p = format!("{at}/{}", esc(k)); self.note(&p, "unknown_field", Value::Null); self.close(s, &p) }
                let empty = Map::new();
                let others: Map<String, Value> = if beside { m.iter().filter(|e| e.0 != "mode").map(|(k, v)| (k.clone(), v.clone())).collect() } else { Map::new() };
                let body = if beside { &others } else { match m.get("value") { None | Some(Value::Null) => &empty, Some(Value::Object(b)) => b, Some(v) => return self.wrong(s, v, &inner) } };
                let arm = match self.sources.get_key_value(tag.as_str()).map(|(p, _)| *p) {
                    Some(p) if m["mode"].is_null() => { self.used.insert(p); if let Some(code) = banned(literal, self.sources[p].is_program()) { self.note(&tag, code, Value::Null) } self.wait(&tag); None }
                    _ => match arms.iter().find(|a| m["mode"].as_str() == Some(&*a.key)) { Some(a) => Some(a), None => { self.unknown_arm(arms, &tag); if !m["mode"].is_string() { self.close(s, &tag) } self.close(s, &inner); return Node::Null } },
                };
                let known: Vec<Vec<&Ask>> = arms.iter().map(|a| { let mut l = vec![]; asks(&a.items, &mut l); l }).collect();
                self.unknown(&known.concat(), body, &inner, None); // `pasword` is unknown on every way
                let one = |w: &mut Self, a: &Arm| { w.step(&a.key, Some(&esc(&a.key))); let mut f = Fields::default(); w.items(&a.items, body, &inner, literal, &mut if beside { scope.clone() } else { vec![] }, &mut f); let n = Node::Record(f); w.rules(&a.facts, &a.items, &n, body, &inner); w.trail.pop(); if let Node::Record(f) = n { f } else { Fields::default() } };
                match arm {
                    Some(a) => {
                        self.cases.insert(at.into(), vec![a.key.to_string()]);
                        // what another arm asks for stays, unread by the code, and is sealed if that arm hides it
                        for (k, v) in body {
                            if arms.iter().zip(&known).any(|(b, l)| ptr_arm(a, b) && l.iter().any(|x| names(x, k))) { continue }
                            for (b, l) in arms.iter().zip(&known) { for x in l.iter().filter(|x| names(x, k)) { self.step(&b.key, Some(&esc(&b.key))); self.set_aside(x, v, &format!("{inner}/{}", esc(k))); self.trail.pop(); } } }
                        Node::Choice { arm: a.key.clone(), fields: one(self, a) }
                    }
                    None => { let all: Vec<_> = arms.iter().collect(); self.cases.insert(at.into(), all.iter().map(|a| a.key.to_string()).collect()); self.ways(at, &all, |w, a| { one(w, a); }); Node::Wait }
                }
            }
            (Shape::Choice { wire: Wire::Outer, arms, .. }, Value::Object(m)) if m.len() == 1 => {
                let Some((k, body)) = m.iter().next() else { return Node::Null };
                let inner = format!("{at}/{}", esc(k));
                match (arms.iter().find(|a| *a.key == **k), body) {
                    (Some(a), Value::Object(body)) => { self.seen.insert(inner.clone()); self.step(&a.key, Some(&esc(&a.key))); let mut f = Fields::default(); self.items(&a.items, body, &inner, literal, &mut vec![], &mut f); let mut known = vec![]; asks(&a.items, &mut known); self.unknown(&known, body, &inner, None); let n = Node::Record(f); self.rules(&a.facts, &a.items, &n, body, &inner); self.trail.pop(); Node::Choice { arm: a.key.clone(), fields: if let Node::Record(f) = n { f } else { Fields::default() } } }
                    _ => { self.unknown_arm(arms, at); self.close(s, &inner); Node::Null }
                }
            }
            (Shape::Named { id, over, admit, unit }, v) => {
                let before = self.notes.len();
                let n = self.value(over, v, at, literal, scope);
                match admit { _ if self.notes.len() > before || n.waits() || self.quiet > 0 => {} None => self.note(at, "unknown_kind", json!(&**id)), // cannot check is not valid
                    Some(f) => match f(&n) { Err(r) => self.note(at, &r.code, lit_json(&r.args)), Ok(Some(rank)) => return Node::Ranked { rank, of: Box::new(n) }, Ok(None) => if !unit.is_empty() { self.note(at, "cannot_tell", json!(&**id)) } } }
                n
            }
            (Shape::Unknown { kind, .. }, _) => { self.note(at, "unknown_kind", json!(&**kind)); self.close(s, at); Node::Null }
            (Shape::Text | Shape::Bool | Shape::Float | Shape::Int { .. } | Shape::Secret | Shape::Use(_) | Shape::List { .. } | Shape::Map { .. } | Shape::Record(_) | Shape::Choice { .. } | Shape::Cases { .. } | Shape::File | Shape::Loaded, v) => self.wrong(s, v, at),
        }
    }
    /// Any JSON: sources may stand at any depth in it.
    fn inside(&mut self, v: &Value, at: &str, literal: Outside) -> bool {
        self.whole.insert(at.into());
        let inner: Vec<_> = self.sources.keys().filter(|p| below(p, at)).copied().collect();
        let mut waits = false;
        for p in inner {
            self.used.insert(p);
            if let Some(code) = banned(literal, self.sources[p].is_program()) { self.note(p, code, Value::Null) } else if matches!(self.sources[p], Source::Use { .. }) { self.note(p, "takes_no_component", Value::Null) } else if v.pointer(&p[at.len()..]) != Some(&Value::Null) { self.note(p, "source_without_place", Value::Null) }
            else { waits = true; self.wait(p); }
        }
        waits
    }
    fn unknown_arm(&mut self, arms: &[Arm], at: &str) { self.note(at, "unknown_choice", arms.iter().map(|a| json!(&*a.key)).collect()) }
    fn unknown(&mut self, known: &[&Ask], m: &Map<String, Value>, at: &str, rest: Option<&mut Fields>) {
        let hiding = self.private;
        let mut rest = rest;
        for (k, v) in m { if !known.iter().any(|a| names(a, k)) {
            let p = format!("{at}/{}", esc(k));
            if let Some(f) = &mut rest { self.inside(v, &p, Outside::Nothing); f.rest.insert(k.clone(), v.clone()); continue }
            self.whole.insert(p.clone());
            self.note(&p, "unknown_field", Value::Null);
            if hiding { self.secrets.entry(p).or_default(); } // `pasword`: a misspelt secret is a secret
        } }
    }
    /// Look at every arm that can still hold. Wrong in all is wrong now; wrong in some is a warning. (The verdict over remaining ways is from "Dialogue".)
    fn ways(&mut self, at: &str, arms: &[&Arm], mut look: impl FnMut(&mut Self, &Arm)) {
        let start = self.notes.len();
        self.unsure += 1;
        let found: Vec<Vec<Note>> = arms.iter().map(|a| { look(self, a); self.notes.split_off(start) }).collect();
        self.unsure -= 1;
        let sets: Vec<BTreeSet<(&str, &str)>> = found.iter().map(|l| l.iter().filter(|n| n.error).map(|n| (n.at.as_str(), n.code.as_str())).collect()).collect();
        let everywhere = |n: &Note| sets.iter().all(|s| s.contains(&(n.at.as_str(), n.code.as_str())));
        if sets.iter().all(|s| !s.is_empty()) && !found[0].iter().any(|n| n.error && everywhere(n)) { self.note(at, "no_arm_fits", arms.iter().map(|a| json!(&*a.key)).collect()) }
        let mut said = BTreeSet::new(); // once for each place, however many arms and levels say it
        for (a, l) in arms.iter().zip(&found) { for n in l { if said.insert((n.at.as_str(), n.code.as_str())) { self.notes.push(if n.error && everywhere(n) { n.clone() } else { Note { error: false, arm: n.arm.clone().or(Some(a.key.to_string())), ..n.clone() } }) } } }
    }
    fn items(&mut self, items: &[Item], m: &Map<String, Value>, at: &str, literal: Outside, scope: &mut Scope, out: &mut Fields) {
        for item in items { match item {
            Item::Ask(a) => {
                let before = self.notes.len();
                let n = self.ask(a, m, at, literal, scope);
                // a wrong answer decides nothing
                scope.push((a.rust.clone(), if self.notes[before..].iter().any(|n| n.error) { Node::Wait } else { n.clone() }));
                out.of.insert(a.key.to_string(), n);
            }
            Item::Cases { rust, by, shape } => {
                let Shape::Cases { reads, arms, .. } = &**shape else { continue };
                let inner = project(reads, by, scope);
                let (can, strange) = possible(arms, &inner);
                let here = format!("{at}/{rust}");
                if let Some(a) = strange { self.step(&format!("?{}", group(rust)), None); self.note(&here, "unknown_rule", json!(&*a.key)); self.trail.pop(); }
                let flat = arms.len() == 1 && arms[0].when.is_none();
                if !flat && self.quiet == 0 { self.cases.insert(here.clone(), can.iter().map(|a| a.key.to_string()).collect()); }
                let mut live = vec![]; for a in &can { asks(&a.items, &mut live) }
                for a in arms.iter().filter(|a| !can.iter().any(|c| c.key == a.key)) {
                    let mut dead = vec![]; asks(&a.items, &mut dead);
                    for d in dead { for (k, v) in m { if names(d, k) && !live.iter().any(|l| names(l, k)) { self.set_aside(d, v, &format!("{at}/{}", esc(k))) } } }
                }
                let look = |w: &mut Self, a: &Arm, s: &mut Scope| {
                    if !flat { w.step(&format!("?{}", group(rust)), None); w.step(&a.key, None) }
                    let mut f = Fields::default(); w.items(&a.items, m, at, literal, s, &mut f);
                    let n = Node::Record(f); w.rules(&a.facts, &a.items, &n, m, at);
                    if !flat { w.trail.pop(); w.trail.pop(); }
                    if let Node::Record(f) = n { f } else { Fields::default() }
                };
                let n = match can[..] {
                    [a] if strange.is_none() => { let mut s = inner; let fields = look(self, a, &mut s); Node::Choice { arm: a.key.clone(), fields } }
                    _ => { self.ways(&here, &can, |w, a| { look(w, a, &mut inner.clone()); }); if inner.iter().any(|s| matches!(s.1, Node::Keep)) { self.wait(&here); } Node::Wait }
                };
                out.computed.insert(rust.to_string());
                out.of.insert(rust.to_string(), n);
            }
        } }
    }
    /// The place does not apply. The same walk reads the value, so its secrets are found and its entries counted; findings and waits are dropped.
    fn set_aside(&mut self, a: &Ask, v: &Value, at: &str) {
        self.quiet += 1; self.step(&a.key, Some(&esc(&a.key)));
        self.value(&a.shape, v, at, Outside::Any, &a.reads.iter().map(|r| (r.0.clone(), Node::Wait)).collect());
        self.quiet -= 1; self.trail.pop();
        let inner: Vec<_> = self.sources.keys().filter(|p| **p == at || below(p, at)).copied().collect(); self.used.extend(inner);
        self.whole.insert(at.into()); if self.quiet == 0 { self.aside.insert(at.into()); }
    }
    fn ask(&mut self, a: &Ask, m: &Map<String, Value>, at: &str, literal: Outside, scope: &Scope) -> Node {
        let before = self.notes.len();
        self.step(&a.key, Some(&esc(&a.key)));
        let (n, here) = self.ask_(a, m, at, literal, scope);
        self.trail.pop();
        if self.notes.len() > before { let label = a.facts.iter().find(|f| f.id() == "label").map(|f| lit_json(&f.arg)); for n in &mut self.notes[before..] { if n.at == here && n.label.is_empty() { n.label = label.as_ref().and_then(Value::as_str).unwrap_or(&a.key).into() } } }
        n
    }
    fn ask_(&mut self, a: &Ask, m: &Map<String, Value>, at: &str, literal: Outside, scope: &Scope) -> (Node, String) {
        let mut here = format!("{at}/{}", esc(&a.key));
        let mut v = m.get(&*a.key);
        for k in a.also.iter() { if let Some(x) = m.get(&**k) {
            let p = format!("{at}/{}", esc(k));
            if v.is_some() { self.note(&p, "given_twice", json!(&*a.key)); self.close(&a.shape, &p) } else { v = Some(x); here = p }
        } }
        if let Some(f) = &a.from && self.env.want == Some(&here) && let Shape::Record(q) = &*f.query {
            let mut l = vec![]; asks(&q.items, &mut l);
            let of = if l.is_empty() { f.by.iter().map(|(p, from)| (p.to_string(), look(from, scope))).collect() } else { l.iter().map(|q| (q.key.to_string(), look(bound(&f.by, &q.rust), scope))).collect() };
            self.want = Some((a.clone(), Fields { of, ..Fields::default() }));
        }
        let (literal, scope) = (literal.max(a.outside), project(&a.reads, &a.by, scope));
        let base = kind_of_any(&a.shape);
        // an untouched box sends `""`; where an answer is needed that is none, unless the field says so
        let void = v.is_some_and(|v| v == "") && a.absent == Absent::Refused && !a.empty && (base == Kind::Text || secret(base)) && self.lenient.as_ref() != Some(&here);
        if a.absent == Absent::Keep && a.empty { self.lenient = Some(format!("{here}/value")) }
        if v.is_some_and(|v| !v.is_null()) && let Some(code) = self.came(&here).and_then(|s| banned(literal, s.is_program())) { self.note(&here, code, Value::Null); self.close(&a.shape, &here); return (Node::Null, here) }
        let mut n = match v {
            Some(v) if !void && (!v.is_null() || self.sources.contains_key(here.as_str()) || base == Kind::Json || a.absent == Absent::Keep) => self.value(&a.shape, v, &here, literal, &scope),
            v => {
                if v.is_some() { self.seen.insert(here.clone()); }
                match &a.absent {
                    Absent::Keep => Node::Keep, Absent::Null => Node::Null,
                    Absent::Empty => if a.kind == Kind::Map { Node::Map(BTreeMap::new()) } else { Node::List(vec![]) },
                    Absent::Fill(l) => self.value(&a.shape, &stored_lit(l, &a.shape), &here, literal, &scope),
                    Absent::Refused if a.kind == Kind::Record => self.value(&a.shape, &json!({}), &here, literal, &scope), // the findings stand at the fields
                    Absent::Refused => { self.note(&here, "required", Value::Null); return (Node::Null, here) }
                }
            }
        };
        if a.absent == Absent::Keep && let Node::Choice { arm, fields } = &mut n { n = match fields.of.remove("value") { Some(x) if **arm == *"set" => Node::Set(Box::new(x)), _ => Node::Clear } }
        let (inner, seat) = match &mut n { Node::Set(x) => (&mut **x, format!("{here}/value")), n => (n, here.clone()) };
        self.facts(&a.facts, inner, &seat);
        if let Node::File(f) = inner { f.owes(&a.facts) }
        if !a.each.is_empty() && let Node::List(rows) = inner { for (i, r) in rows.iter_mut().enumerate() { self.facts(&a.each, r, &format!("{seat}/{i}")); if let Node::File(f) = r { f.owes(&a.each) } } }
        (n, here)
    }
    /// Rules between the fields of a record. A rule sees the fields that its argument names and no others; one that looks for more is refused. (From entrant B.)
    fn rules(&mut self, facts: &[Fact], items: &[Item], n: &Node, m: &Map<String, Value>, at: &str) {
        let Node::Record(all) = n else { return };
        for f in facts {
            let names: BTreeSet<String> = match &f.arg { Lit::List(l) => l.iter().filter_map(|l| match l { Lit::Text(t) => Some(t.to_string()), _ => None }).collect(), Lit::Text(t) => [t.to_string()].into(), _ => BTreeSet::new() };
            let (view, more) = all.only_named(names);
            let before = self.notes.len();
            self.facts(std::slice::from_ref(f), &Node::Record(view), at);
            if more.load(std::sync::atomic::Ordering::Relaxed) { self.notes.truncate(before); self.note(at, "rule_reads_more", json!(f.id())) }
            if f.id() == "given_for" && let Lit::List(l) = &f.arg { self.given_for(l, items, m, at) }
        }
    }
    /// A secret belongs to its neighbours too: whoever may write another address beside it has to know it. (From entrant B.)
    fn given_for(&mut self, names: &[Lit], items: &[Item], m: &Map<String, Value>, at: &str) {
        let mut all = vec![]; asks(items, &mut all);
        let find = |k: &Lit| { let Lit::Text(k) = k else { return None }; let a = *all.iter().find(|a| a.key == *k)?; let key = std::iter::once(&a.key).chain(a.also.iter()).find(|k| m.contains_key(&***k)); Some((a, key.map(|k| (format!("{at}/{}", esc(k)), &m[&**k])))) };
        let Some((secret, Some((mut here, mut v)))) = names.first().and_then(find) else { return };
        if secret.absent == Absent::Keep && let Some(x) = v.get("value") { here += "/value"; v = x }
        // the neighbour as it was written: a result of the run counts as the source that gave it
        let given: Value = names.iter().skip(1).filter_map(find).map(|(a, x)| {
            let Some((p, x)) = x else { return json!([if let Absent::Fill(l) = &a.absent { stored_lit(l, &a.shape) } else { Value::Null }, []]) };
            let mut x = if x.is_null() && let Absent::Fill(l) = &a.absent { stored_lit(l, &a.shape) } else { x.clone() };
            let mut from = vec![];
            for (q, s) in self.kept.came.iter().map(|(q, s)| (q.as_str(), s)).chain(self.sources.iter().map(|(q, s)| (*q, *s))) { if q == p || below(q, &p) { let r = &q[p.len()..]; if let Some(o) = x.pointer_mut(r) { *o = Value::Null } let mut s = s.clone(); *s.path_mut() = r.into(); from.push((r.to_owned(), json!(s))) } }
            from.sort_by(|a, b| a.0.cmp(&b.0));
            json!([x, from.into_iter().map(|f| f.1).collect::<Vec<_>>()])
        }).collect();
        if let Some(id) = held(v) {
            if self.quiet > 0 || self.notes.iter().any(|n| n.at == here && n.error) { return }
            let had = self.env.kept.and_then(|k| k.vault.held.get(id)).or_else(|| self.env.vault.held.get(id)).and_then(|h| h.given.as_ref());
            if had != Some(&given) { self.note(&here, "secret_for_another", names.iter().skip(1).map(lit_json).collect()) }
        } else if v.is_string() { self.given.insert(here, given); }
    }
    fn facts(&mut self, facts: &[Fact], n: &Node, at: &str) {
        if matches!(n, Node::Null | Node::Keep | Node::Clear) { return }
        for f in facts { match &f.word {
            Heard::Known(Word { class: Class::Limit(l), id, .. }) => match (l.test)(&f.arg, n) { Some(true) => {} Some(false) => self.note(at, id, lit_json(&f.arg)), None if n.waits() || matches!(n, Node::File(f) if f.url().is_some()) => if self.quiet == 0 { self.later.push((at.into(), (*id).into())) }, 
                // a part that is wrong has its own finding, and those stand last
                None => if !self.notes.iter().rev().take_while(|n| n.at == at || below(&n.at, at)).any(|n| n.error) { self.note(at, "cannot_tell", json!(id)) } },
            Heard::Unknown { id, limit: true } => self.note(at, "unknown_limit", json!(&**id)),
            _ => {}
        } }
    }
}
fn names(a: &Ask, k: &str) -> bool { *a.key == *k || a.also.iter().any(|x| **x == *k) }
fn ptr_arm(a: &Arm, b: &Arm) -> bool { std::ptr::eq(a, b) }
/// The name of a computed group in a place: `#[when]` on one field makes a group called like the field.
pub(crate) fn group(rust: &str) -> &str { rust.trim_end_matches('?') }
pub(crate) fn kind_of_any(s: &Shape) -> Kind { match s { Shape::Named { over, .. } => kind_of_any(over), s => kind_of(s) } }
/// What the form itself says about its own default.
pub(crate) fn default_faults(a: &Ask) -> Vec<String> {
    let alone = Ask { reads: Seq::S(&[]), by: Seq::S(&[]), from: None, ..a.clone() };
    let s = Shape::Record(Record { name: Str::S(""), reads: Seq::S(&[]), items: vec![Item::Ask(alone)].into(), facts: Seq::S(&[]), gone: Seq::S(&[]), open: false, beyond: false });
    run(Ref::Own(Arc::new(s)), Draft::new(json!({})), &Env::new()).notes.iter().filter(|n| n.error && !n.code.starts_with("unknown_")).map(|n| n.code.clone()).collect()
}

/// What `load` needs of the walk.
pub(crate) struct Walk1;
impl Walk1 {
    pub fn want(form: &Ref, d: &Draft, at: &str, env: &Env<'_>) -> Option<(Ask, Str, Fields)> { let (a, f) = run(form.clone(), d.clone(), &Env { want: Some(at), ..*env }).want?; let id = a.from.as_ref()?.id.clone(); Some((a, id, f)) }
    /// Whether the neighbour is computed, and not only missing.
    pub fn source_at(d: &Draft, at: &str, a: &Ask, q: &Str) -> bool { let up = at.rsplit_once('/').map_or("", |p| p.0); let from = a.from.as_ref().map_or(q, |f| bound(&f.by, q)); let p = format!("{up}/{from}"); d.sources.iter().any(|s| s.path() == p || below(s.path(), &p)) }
    pub fn fits(a: &Ask, v: &Value) -> bool { let r = run(Ref::Own(Arc::new(Shape::Record(Record { name: Str::S(""), reads: Seq::S(&[]), items: vec![Item::Ask(Ask { reads: Seq::S(&[]), by: Seq::S(&[]), from: None, ..a.clone() })].into(), facts: Seq::S(&[]), gone: Seq::S(&[]), open: false, beyond: false }))), Draft::new(json!({&*a.key: v})), &Env::new()); r.proof.is_some() }
}

#[test]
fn books_refuse_what_nobody_read() {
    let v = json!({"a": 1});
    let r = run(Ref::Const(&Shape::Record(Record { name: Str::S("r"), reads: Seq::S(&[]), items: Seq::S(&[]), facts: Seq::S(&[]), gone: Seq::S(&[]), open: false, beyond: false })), Draft::new(v), &Env::new());
    assert_eq!((r.notes[0].at.as_str(), r.notes[0].code.as_str(), r.proof.is_some()), ("/a", "unknown_field", false));
}
