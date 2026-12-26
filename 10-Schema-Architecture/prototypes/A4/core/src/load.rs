//! Values and fields that only a running service knows: spreadsheets, tabs, columns. A source asks for what it needs with a form of its own;
//! the macro binds it to the neighbours by name and rustc compares the types, a chosen connection included.
//! (The bound record is new here; "a source is a typed thing with inputs" is principle P11 of the owner.) The real crate makes `load` async.
use crate::{Gap, consts::lint, node::*, table::*, walk::{Env, Walk1}};
use serde_json::Value;
use std::{any::Any, rc::Rc};

pub trait Source: 'static {
    const ID: &'static str;
    /// What it needs: `struct TabsOf { login: Use<Google>, sheet: String }`.
    type Query: Form;
    fn load(cx: &Cx<'_>, q: Self::Query, page: &Page) -> Result<Got, Refusal>;
}
/// A component that can be opened, and what the code gets.
pub trait Opens: Component { type Live: 'static; }
pub struct Cx<'c> { pub open: &'c dyn Fn(&str, &str) -> Option<Rc<dyn Any>> }
impl Cx<'_> { pub fn open<C: Opens>(&self, u: &Use<C>) -> Result<Rc<C::Live>, Refusal> { (self.open)(C::KEY, &u.id).and_then(|a| a.downcast().ok()).ok_or(Refusal { code: Str::S("no_connection"), args: Lit::Text(u.id.as_str().into()) }) } }
#[derive(Debug, Clone, Default)]
pub struct Page { pub search: String, /** from the last answer */ pub after: Option<String>, pub limit: usize, /** not a list: the label of this stored value */ pub label_of: Option<Value> }
#[derive(Debug, Clone, PartialEq)]
pub struct Opt { pub value: Value, pub label: String }
pub enum Got { Options { rows: Vec<Opt>, next: Option<String> }, /** the fields of a `Loaded` place */ Fields(Vec<Item>) }
/// One line of a plugin's list.
#[derive(Clone, Copy)]
pub struct Source_ { pub id: &'static str, pub query: &'static Shape, load: fn(&Cx<'_>, Node, &Page) -> Result<Got, Refusal> }
impl Source_ {
    pub(crate) const NONE: &'static Shape = &Shape::Record(Record { name: Str::S(""), reads: Seq::S(&[]), items: Seq::S(&[]), facts: Seq::S(&[]), gone: Seq::S(&[]), open: false, beyond: false });
    pub const fn of<S: Source>() -> Source_ { Source_ { id: S::ID, query: S::Query::SHAPE, load: |cx, n, page| { let q = S::Query::take(n).map_err(|d| Refusal { code: Str::S("defect"), args: Lit::Text(d.0.as_str().into()) })?; S::load(cx, q, page) } } }
}
#[derive(Debug)]
pub enum Loaded_ {
    /// `dropped`: rows of the source that the field itself would refuse. Zero, or the source lies.
    Options { rows: Vec<Opt>, next: Option<String>, dropped: usize },
    /// The document of the fields; the client stores it in `seen` beside the answers.
    Fields { seen: Value },
    /// Not yet: these neighbours are missing or wrong, or an expression will give them during the run.
    First { missing: Vec<String>, computed: Vec<String> },
    /// The source did not answer. What is stored stays right: nothing is judged by an absent source.
    Down(Refusal),
}
pub const MOST_ROWS: usize = 200;
/// `at`: the address of the field in the draft, a row of a list included. The query is read from the draft by the one walk, so defaults, aliases and rules hold here too.
pub fn load(form: &Ref, draft: &Draft, at: &str, sources: &[Source_], cx: &Cx<'_>, page: &Page, env: &Env<'_>) -> Result<Loaded_, String> {
    let (ask, id, mut q) = Walk1::want(form, draft, at, env).ok_or_else(|| format!("`{at}` is not loaded from anywhere, or does not apply"))?;
    let s = sources.iter().find(|s| *s.id == *id).ok_or_else(|| format!("nobody here knows the source `{id}`"))?;
    let (mut missing, mut computed) = (vec![], vec![]);
    if let Shape::Record(r) = s.query { let mut l = vec![]; crate::walk::asks(&r.items, &mut l); for a in l { match q.of.get(&*a.key) { Some(n) if n.waits() => if Walk1::source_at(draft, at, &ask, &a.rust) { computed.push(a.rust.to_string()) } else { missing.push(a.rust.to_string()) }, None | Some(Node::Null) if matches!(a.absent, Absent::Refused) => missing.push(a.rust.to_string()), _ => {} } } }
    if !missing.is_empty() || !computed.is_empty() { return Ok(Loaded_::First { missing, computed }) }
    let page = Page { limit: page.limit.clamp(1, MOST_ROWS), ..page.clone() };
    q.rest.clear();
    Ok(match (s.load)(cx, Node::Record(q), &page) {
        Err(r) => Loaded_::Down(r),
        Ok(Got::Options { rows, next }) => {
            let n = rows.len();
            let mut rows: Vec<Opt> = rows.into_iter().filter(|o| Walk1::fits(&ask, &o.value)).collect();
            let dropped = n - rows.len();
            if let Some(v) = &page.label_of { rows.retain(|o| o.value == *v) }
            rows.truncate(page.limit);
            Loaded_::Options { rows, next, dropped }
        }
        Ok(Got::Fields(items)) => {
            let s = Shape::Record(Record { name: Str::S("loaded"), reads: Seq::S(&[]), items: items.into(), facts: Seq::S(&[]), gone: Seq::S(&[]), open: false, beyond: false });
            let bad = lint(&s);
            if !bad.is_empty() || crate::walk::hides(&s) { Loaded_::Down(Refusal { code: Str::S("bad_fields"), args: Lit::List(bad.iter().map(|b| Lit::Text(b.as_str().into())).collect::<Vec<_>>().into()) }) } else { Loaded_::Fields { seen: crate::describe(&s) } }
        }
    })
}
/// The fields as they are today against the ones the person saw: what is refused, what cannot be told, what means something else. Empty: nothing to say.
pub fn since_seen(draft: &Draft, at: &str, today: &Value, known: &crate::Known) -> Result<Vec<Gap>, String> { let was = draft.seen.get(at).ok_or("no fields were seen here")?; Ok(crate::fits(crate::Aim::Stored, &crate::parse(was, known)?, &crate::parse(today, known)?)) }
/// A field that a source names.
pub fn column(key: &str, label: &str, shape: &'static Shape, absent: Absent) -> Item { Item::Ask(Ask { rust: key.into(), key: key.into(), kind: crate::walk::kind_of_any(shape), shape: Ref::Const(shape), absent, reads: Seq::S(&[]), by: Seq::S(&[]), also: Seq::S(&[]), was: Seq::S(&[]), outside: Outside::Any, empty: false, facts: vec![Fact { word: Heard::Known(&crate::words::LABEL), arg: Lit::Text(label.into()) }].into(), each: Seq::S(&[]), from: None }) }
