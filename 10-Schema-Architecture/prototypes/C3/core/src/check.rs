//! Data + sources against a form. One walk: preparation, verdict, what waits, what stands aside.
//! No proof unless every entry of the document was accounted for (from: Balanced books).
use crate::form::*;
use crate::kinds::*;
use crate::tree::{From, *};
use crate::vault::Sealed;
use serde_json::{Value, json};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};

/// Never holds a value, only its place.
#[derive(Clone, Debug, PartialEq)]
pub struct Finding {
    pub path: String,
    pub code: String,
    pub params: Value,
    /// Set when it is wrong in some of the ways that are still open (from: Dialogue).
    pub only_if: Option<String>,
}
#[derive(Clone, Copy, Debug, PartialEq, PartialOrd, Eq, Ord)]
pub enum Account {
    Aside,
    Waits,
    Checked,
    Wrong,
}
#[derive(Clone, Debug, Default)]
pub struct Report {
    pub wrong: Vec<Finding>,
    pub maybe: Vec<Finding>,
    pub waiting: BTreeMap<String, String>,
    pub aside: Vec<String>,
    /// Places where the form answered.
    pub filled: Vec<String>,
    accounts: BTreeMap<String, Account>,
}
impl Report {
    pub fn lines(&self) -> Vec<String> {
        let one = |f: &Finding| match &f.only_if {
            Some(w) => format!("{} {} if {w}", f.path, f.code),
            None => format!("{} {}", f.path, f.code),
        };
        self.wrong.iter().chain(&self.maybe).map(one).collect()
    }
    pub(crate) fn wrong(&mut self, path: &str, code: &str, params: Value) {
        // Two checks of one place may say the same.
        if self
            .wrong
            .iter()
            .rev()
            .take(4)
            .any(|f| f.path == path && f.code == code)
        {
            return;
        }
        let (path, code) = (path.to_owned(), code.to_owned());
        self.accounts
            .entry(path.clone())
            .and_modify(|a| *a = Account::Wrong);
        self.wrong.push(Finding {
            path,
            code,
            params,
            only_if: None,
        })
    }
    fn post(&mut self, path: &str, a: Account) {
        let e = self.accounts.entry(path.into()).or_insert(a);
        *e = (*e).max(a)
    }
    fn post_all(&mut self, path: &str, t: &Tree, a: Account) {
        t.walk(path, &mut |p, _| self.post(p, a))
    }
    /// `join`, and what is wrong there is wrong here.
    fn absorb(&mut self, mut other: Report) {
        let wrong = std::mem::take(&mut other.wrong);
        self.join(other);
        wrong
            .into_iter()
            .for_each(|f| self.wrong(&f.path, &f.code, f.params))
    }
    fn join(&mut self, other: Report) {
        self.waiting.extend(other.waiting);
        self.aside.extend(other.aside);
        self.filled.extend(other.filled);
        other
            .accounts
            .into_iter()
            .for_each(|(p, a)| self.post(&p, a));
        self.maybe.extend(other.maybe);
    }
}

/// The document is right as far as it is known. Only `check` makes it.
#[derive(Clone, Debug)]
pub struct Valid {
    draft: Sealed,
    clean: Tree,
    pub report: Report,
}
/// The document is wrong. What the person wrote comes back, sealed, with everything that is wrong.
#[derive(Clone, Debug)]
pub struct Refused {
    pub draft: Sealed,
    pub report: Report,
}
impl std::ops::Deref for Refused {
    type Target = Report;
    fn deref(&self) -> &Report {
        &self.report
    }
}
/// Nothing waits any more: this is what the code gets. Only `check` and `settle` make it.
#[derive(Clone, Debug)]
pub struct Ready {
    form: FormId,
    clean: Tree,
}
impl Valid {
    pub fn form(&self) -> &str {
        self.draft.form()
    }
    /// What the person wrote, with the secrets sealed; values that do not apply are still here.
    pub fn draft(&self) -> &Sealed {
        &self.draft
    }
    pub fn ready(self) -> Result<Ready, Refused> {
        if self.report.waiting.is_empty() {
            Ok(Ready {
                form: self.draft.form,
                clean: self.clean,
            })
        } else {
            Err(Refused {
                draft: self.draft,
                report: self.report,
            })
        }
    }
}
impl Ready {
    pub fn form(&self) -> &str {
        &self.form
    }
    pub fn tree(&self) -> &Tree {
        &self.clean
    }
    pub fn take<T: crate::Rooted>(self) -> Result<T, crate::Broken> {
        if self.form != T::edition().form.id() {
            return Err(crate::Broken::new("the form of this type"));
        }
        T::take(Some(self.clean))
    }
}

const MAX_ENTRIES: usize = 20_000;
const MAX_DEPTH: usize = 96;
/// All texts of a document together; a file of 512 KiB inside takes 700 000 of it.
const MAX_BYTES: usize = 8 << 20;
/// Work, not size: a choice in a choice whose tags are computed looks at one value many times.
const MAX_VISITS: usize = 100_000;

/// `alone`: a value of one node, for defaults.
pub fn alone(form: &Form, kinds: &Kinds, at: At, v: Value) -> Result<Tree, Report> {
    let (w, tree, mut r) = (Walk::new(form, kinds), Tree::from(v), Report::default());
    let clean = w.node(at, &tree, "", &vec![], &mut r);
    if r.wrong.is_empty() && r.maybe.is_empty() {
        Ok(clean)
    } else {
        Err(r)
    }
}
/// A result as an answer to an older form: sealed, without what stands aside, defaults written down.
/// A result that is wrong there is left as it is; the form of today judges it.
pub(crate) fn answer(form: &Form, kinds: &Kinds, at: At, v: Value) -> Tree {
    let mut tree = Tree::from(v);
    crate::seal::seal(form, at, &mut tree);
    let mut r = Report::default();
    let clean = Walk::new(form, kinds).node(at, &tree, "", &vec![], &mut r);
    if r.wrong.is_empty() { clean } else { tree }
}
pub fn check(form: &Form, kinds: &Kinds, doc: Tree) -> Result<Valid, Refused> {
    let (draft, clean, report) = look_at(form, kinds, doc);
    if report.wrong.is_empty() {
        Ok(Valid {
            draft,
            clean,
            report,
        })
    } else {
        Err(Refused { draft, report })
    }
}
/// The walk without the verdict; `clean` may have holes. For whoever asks about one place (loaders).
pub(crate) fn look_at(form: &Form, kinds: &Kinds, mut doc: Tree) -> (Sealed, Tree, Report) {
    let mut r = Report::default();
    let (mut entries, mut deep, mut bytes) = (0, 0, 0);
    // Nothing said to a record is an empty record: `()` as an input is `null` for many clients.
    if doc.is_null() && matches!(form.node(0).shape, Shape::Record(_)) {
        doc = Tree::object()
    }
    doc.walk("", &mut |p, t| {
        if let Tree::Leaf(Value::String(s)) = t {
            bytes += s.len()
        }
        entries += 1;
        deep = deep.max(p.matches('/').count())
    });
    let empty = |form: &Form, tree| Sealed {
        form: form.id(),
        tree,
        places: BTreeMap::new(),
        aside: vec![],
    };
    if entries > MAX_ENTRIES || deep > MAX_DEPTH || bytes > MAX_BYTES {
        // Not walked, so not sealed, so not shown.
        r.wrong(
            "",
            "too_large",
            json!({"entries": MAX_ENTRIES, "depth": MAX_DEPTH, "bytes": MAX_BYTES}),
        );
        return (empty(form, Tree::object()), Tree::object(), r);
    }
    crate::seal::seal(form, 0, &mut doc);
    let w = Walk::new(form, kinds);
    let mut clean = w.node(0, &doc, "", &vec![], &mut r);
    if w.left.get() == 0 {
        r = Report::default();
        r.wrong("", "too_much_work", json!({"visits": MAX_VISITS}));
        clean = Tree::object()
    } else {
        // The count does not come from the walk.
        let mut forgotten = vec![];
        doc.walk("", &mut |p, _| {
            if !r.accounts.contains_key(p) {
                forgotten.push(p.to_owned())
            }
        });
        forgotten
            .iter()
            .for_each(|p| r.wrong(p, "not_accounted_for", json!(null)));
    }
    let mut draft = empty(form, doc);
    draft.aside = r.aside.clone();
    let mut places = BTreeMap::new();
    draft.tree.walk("", &mut |p, t| {
        if matches!(
            t,
            Tree::Sealed(_)
                | Tree::From(Source {
                    from: From::Held { .. },
                    ..
                })
        ) {
            places.insert(p.to_owned(), crate::vault::place(form, &draft.tree, p).0);
        }
    });
    draft.places = places;
    (draft, clean, r)
}
/// The results have arrived. `late` moves a result that answers an older form.
pub fn settle(
    form: &Form,
    kinds: &Kinds,
    valid: &Valid,
    results: &BTreeMap<String, Value>,
    late: &dyn Fn(&Speaks, Value) -> Result<Tree, String>,
) -> Result<Ready, Refused> {
    let mut doc = valid.draft.tree.clone();
    let mut r = Report::default();
    for path in doc.computed() {
        let Some(slot) = doc.at_mut(&path) else {
            continue;
        };
        let Tree::From(s) = &*slot else { continue };
        let Some(v) = results.get(&path) else {
            r.wrong(&path, "no_result", json!(null));
            continue;
        };
        let v = match (&s.speaks, v) {
            (_, Value::Null) => Ok(s.nothing.clone().unwrap_or(Value::Null).into()),
            (Some(speaks), v) => late(speaks, v.clone()),
            (None, v) => Ok(v.clone().into()),
        };
        match v {
            Ok(v) => *slot = v,
            Err(e) => r.wrong(&path, "result_does_not_move", json!(e)),
        }
    }
    if !r.wrong.is_empty() {
        return Err(Refused {
            draft: valid.draft.clone(),
            report: r,
        });
    }
    check(form, kinds, doc)?.ready()
}

pub(crate) enum Seen {
    Absent,
    Is(Value),
    /// There, but nobody may look at it.
    There,
    Unknown,
}
/// Where a condition reads its answers. The words of the conditions mean the same everywhere,
/// because `decide` is the only one who reads them.
pub(crate) trait Reader {
    fn read(&self, r: &Read) -> Seen;
    fn rank(&self, r: &Read, v: &Value) -> Option<Rank>;
    fn work(&self, _: usize) {}
}
pub(crate) fn decide(c: &Cond, by: &dyn Reader) -> Option<bool> {
    let know = |r: &Read, f: &dyn Fn(&Value) -> bool| match by.read(r) {
        Seen::Unknown => None,
        Seen::Is(v) => Some(f(&v)),
        Seen::Absent | Seen::There => Some(false),
    };
    match c {
        Cond::Is(r, vs) => {
            // A long list is work too.
            by.work(vs.len() / 32);
            know(r, &|v| vs.iter().any(|x| same_value(x, v)))
        }
        Cond::Matches(r, re) => know(r, &|v| match (regex_of(re), v.as_str()) {
            (Ok(re), Some(s)) => re.is_match(s),
            _ => false,
        }),
        Cond::Order(r, than, x) => know(r, &|v| match (by.rank(r, v), by.rank(r, x)) {
            (Some(a), Some(b)) => a.of == b.of && than.holds(a.key.cmp(&b.key)),
            _ => false,
        }),
        Cond::Given(r) => match by.read(r) {
            Seen::Unknown => None,
            seen => Some(!matches!(seen, Seen::Absent)),
        },
        Cond::Not(c) => decide(c, by).map(|b| !b),
        Cond::All(cs) => {
            let all: Vec<_> = cs.iter().map(|c| decide(c, by)).collect();
            if all.contains(&Some(false)) {
                Some(false)
            } else {
                all.into_iter().collect::<Option<Vec<_>>>().map(|_| true)
            }
        }
        Cond::Any(cs) => {
            let any: Vec<_> = cs.iter().map(|c| decide(c, by)).collect();
            if any.contains(&Some(true)) {
                Some(true)
            } else {
                any.into_iter().collect::<Option<Vec<_>>>().map(|_| false)
            }
        }
        Cond::Lost => None,
    }
}
struct InScope<'w, 'a, 't>(&'w Walk<'a>, &'w Scopes<'t>);
impl Reader for InScope<'_, '_, '_> {
    fn read(&self, r: &Read) -> Seen {
        self.0.read(r, self.1)
    }
    fn rank(&self, r: &Read, v: &Value) -> Option<Rank> {
        let scope = self.1[self.1.len().checked_sub(1 + r.up)?].0;
        let places = self.0.form.places(scope);
        let node = places.iter().find(|(p, _)| *p == r.path)?.1.ask.shape;
        self.0.kinds.rank(self.0.form, node, v)
    }
    fn work(&self, n: usize) {
        self.0.left.set(self.0.left.get().saturating_sub(n))
    }
}
type Scopes<'t> = Vec<(At, &'t Tree)>;
type Known = BTreeMap<(At, String, Vec<At>), (Tree, Report)>;
struct Walk<'a> {
    form: &'a Form,
    kinds: &'a Kinds,
    left: Cell<usize>,
    /// How many alternatives are open here. While one is, a place is walked once per shape (from B):
    /// alternatives in each other meet the same content again and again.
    open: Cell<usize>,
    known: RefCell<Known>,
    outer: RefCell<BTreeMap<At, usize>>,
}
/// How a number, a text and so on goes to the code. The conditions read the same thing, so they
/// cannot decide about a value that the code never gets.
fn prepared(shape: &Shape, t: &Tree) -> Option<Tree> {
    Some(match (shape, t) {
        (Shape::Text, Tree::Sealed(s)) if !s.is_junk() => Tree::Leaf(json!(s.reveal())),
        (Shape::Secret, Tree::Sealed(s)) if !s.is_junk() => t.clone(),
        (Shape::Text | Shape::Choice(_), Tree::Leaf(Value::String(_)))
        | (Shape::Bool, Tree::Leaf(Value::Bool(_)))
        | (Shape::Number, Tree::Leaf(Value::Number(_))) => t.clone(),
        (Shape::Int, Tree::Leaf(Value::Number(n))) => match n.as_f64() {
            _ if n.is_i64() || n.is_u64() => t.clone(),
            Some(f) if f.fract() == 0.0 && f.abs() < 9e15 => Tree::Leaf(json!(f as i64)),
            _ => return None,
        },
        _ => return None,
    })
}
impl<'a> Walk<'a> {
    fn new(form: &'a Form, kinds: &'a Kinds) -> Walk<'a> {
        Walk {
            form,
            kinds,
            left: Cell::new(MAX_VISITS),
            open: Cell::default(),
            known: RefCell::default(),
            outer: RefCell::default(),
        }
    }
}
impl Walk<'_> {
    /// `false`: the budget is spent. Then nothing that this walk says counts.
    fn visit(&self) -> bool {
        self.left.set(self.left.get().saturating_sub(1));
        self.left.get() > 0
    }
    /// How many scopes above a node its conditions read. Two walks of one place that differ only
    /// above that say the same.
    fn outer(&self, at: At) -> usize {
        fn go(f: &Form, at: At, seen: &mut BTreeSet<At>) -> usize {
            if !seen.insert(at) {
                return 0;
            }
            let n = f.node(at);
            if !matches!(n.shape, Shape::Record(_)) {
                return n.shape.kids().iter().map(|k| go(f, *k, seen)).max().unwrap_or(0);
            }
            let mut most = 0;
            for (_, p) in f.places(at) {
                let mut reads = vec![];
                p.ask.conds().for_each(|c| c.reads(&mut reads));
                let mine = reads.iter().map(|r| r.up).max().unwrap_or(0);
                let below = if p.group { 0 } else { go(f, p.ask.shape, seen).saturating_sub(1) };
                most = most.max(mine).max(below)
            }
            most
        }
        if let Some(n) = self.outer.borrow().get(&at) {
            return *n;
        }
        let n = go(self.form, at, &mut BTreeSet::new());
        self.outer.borrow_mut().insert(at, n);
        n
    }
    fn node<'t>(
        &self,
        at: At,
        v: &'t Tree,
        path: &str,
        scopes: &Scopes<'t>,
        r: &mut Report,
    ) -> Tree {
        if self.open.get() == 0 || !matches!(v, Tree::Object(_) | Tree::List(_)) {
            return self.look(at, v, path, scopes, r);
        }
        let from = scopes.len().saturating_sub(self.outer(at));
        let above = scopes[from..].iter().map(|s| s.0).collect();
        let key = (at, path.to_owned(), above);
        let known = self.known.borrow().get(&key).cloned();
        let (clean, sub) = known.unwrap_or_else(|| {
            let mut sub = Report::default();
            let clean = self.look(at, v, path, scopes, &mut sub);
            self.known
                .borrow_mut()
                .insert(key, (clean.clone(), sub.clone()));
            (clean, sub)
        });
        r.absorb(sub);
        clean
    }
    fn look<'t>(
        &self,
        at: At,
        v: &'t Tree,
        path: &str,
        scopes: &Scopes<'t>,
        r: &mut Report,
    ) -> Tree {
        if !self.visit() {
            return Tree::Leaf(Value::Null);
        }
        let n = self.form.node(at);
        r.post(path, Account::Checked);
        if let Tree::From(s) = v {
            self.source(n, s, path, r);
            return v.clone();
        }
        let wrong_kind = |r: &mut Report| {
            r.wrong(path, "wrong_kind", json!({"want": plain_name(&n.shape)}));
            r.post_all(path, v, Account::Wrong);
            Tree::Leaf(Value::Null)
        };
        let clean = match (&n.shape, v) {
            (Shape::Open, _) => {
                r.post_all(path, v, Account::Checked);
                v.walk(path, &mut |p, t| {
                    if let Tree::From(s) = t {
                        self.source(n, s, p, r)
                    }
                });
                v.clone()
            }
            (Shape::Cells, Tree::Object(o)) => return self.cells(o, path, r),
            (Shape::Choice(c), Tree::Leaf(Value::String(s))) => {
                if !c.contains(s) {
                    r.wrong(path, "not_an_option", json!({"options": c}))
                }
                v.clone()
            }
            (Shape::List(i), Tree::List(l)) => {
                // In a list the place exists, so `null` is an answer where any JSON may stand.
                let open = self.form.node(*i).shape == Shape::Open;
                let rows = l.iter().enumerate().map(|(n, t)| {
                    let p = format!("{path}/{n}");
                    if t.is_null() && !open {
                        r.post(&p, Account::Wrong);
                        r.wrong(&p, "required", json!(null));
                    }
                    if t.is_null() && !open {
                        t.clone()
                    } else {
                        self.node(*i, t, &p, scopes, r)
                    }
                });
                Tree::List(rows.collect())
            }
            (Shape::Map(i), Tree::Object(o)) => {
                let one = |(k, t): (&String, &'t Tree)| {
                    (
                        k.clone(),
                        self.node(*i, t, &format!("{path}/{}", esc(k)), scopes, r),
                    )
                };
                Tree::Object(o.iter().map(one).collect())
            }
            (Shape::Record(_), Tree::Object(_)) => {
                let mut scopes = scopes.clone();
                scopes.push((at, v));
                self.record(at, v, path, "", &scopes, &[], r)
            }
            (Shape::OneOf(arms), Tree::Object(o)) => return self.one_of(arms, o, path, scopes, r),
            (shape, v) => match prepared(shape, v) {
                Some(v) => v,
                None => return wrong_kind(r),
            },
        };
        self.checks(at, &clean, path, r);
        clean
    }
    /// Cells are judged by the form that they name: the shape that was seen when they were filled in.
    fn cells(&self, o: &BTreeMap<String, Tree>, path: &str, r: &mut Report) -> Tree {
        let (at, values) = (format!("{path}/form"), format!("{path}/value"));
        for (k, t) in o.iter().filter(|(k, _)| *k != "form" && *k != "value") {
            let p = format!("{path}/{}", esc(k));
            r.post_all(&p, t, Account::Wrong);
            r.wrong(&p, "unknown_field", json!({"near": null}))
        }
        let id = o.get("form").map(Tree::json);
        o.get("form")
            .iter()
            .for_each(|t| r.post_all(&at, t, Account::Checked));
        let Some(form) = id
            .as_ref()
            .and_then(Value::as_str)
            .and_then(|id| self.kinds.seen(id))
        else {
            o.get("value")
                .iter()
                .for_each(|t| r.post_all(&values, t, Account::Wrong));
            r.wrong(&at, "shape_not_known", json!({"form": id}));
            return Tree::Leaf(Value::Null);
        };
        let inner = Walk {
            form,
            kinds: self.kinds,
            left: Cell::new(self.left.get()),
            open: Cell::default(),
            known: RefCell::default(),
            outer: RefCell::default(),
        };
        let clean = inner.node(0, o.get("value").unwrap_or(&EMPTY), &values, &vec![], r);
        self.left.set(inner.left.get());
        Tree::Object(
            [
                ("form".into(), Tree::Leaf(json!(id))),
                ("value".into(), clean),
            ]
            .into(),
        )
    }
    fn source(&self, n: &Node, s: &Source, path: &str, r: &mut Report) {
        match (&s.from, &n.shape) {
            (From::Use { of, .. }, Shape::Use(want)) if of == want => {}
            (From::Held { .. }, Shape::Secret) => {}
            (From::Use { .. } | From::Held { .. }, shape) => {
                r.wrong(path, "wrong_kind", json!({"want": plain_name(shape)}))
            }
            (From::Reference { .. }, _) if n.outside == Outside::Nothing => {
                r.wrong(path, "nothing_from_outside", json!(null))
            }
            (from, shape)
                if matches!(shape, Shape::Use(_) | Shape::Secret)
                    || n.outside > Outside::Anything
                        && !matches!(from, From::Reference { .. }) =>
            {
                r.wrong(path, "no_expression", json!(null))
            }
            (From::Template { .. }, Shape::Text | Shape::Open) => self.wait(path, "template", r),
            (From::Template { .. }, _) => r.wrong(path, "template_is_text", json!(null)),
            _ => self.wait(path, "expression", r),
        }
    }
    fn wait(&self, path: &str, why: &str, r: &mut Report) {
        r.waiting.insert(path.into(), why.into());
        r.post(path, Account::Waits)
    }
    /// `others`: keys of the alternatives that were not chosen; an answer to them stands aside.
    #[allow(clippy::too_many_arguments)]
    fn record<'t>(
        &self,
        at: At,
        v: &'t Tree,
        path: &str,
        rel: &str,
        scopes: &Scopes<'t>,
        others: &[&str],
        r: &mut Report,
    ) -> Tree {
        static NONE: BTreeMap<String, Tree> = BTreeMap::new();
        let Shape::Record(asks) = &self.form.node(at).shape else {
            return v.clone();
        };
        let o = if let Tree::Object(o) = v { o } else { &NONE };
        let rest = self.form.node(at).rest;
        let mut clean = BTreeMap::new();
        for a in asks {
            let (p, rel) = (format!("{path}/{}", a.key), format!("{rel}/{}", a.key));
            let v = o.get(&a.key).filter(|t| !t.is_null());
            if let Some(null) = o.get(&a.key).filter(|_| v.is_none()) {
                r.post_all(&p, null, Account::Checked)
            }
            if let (Absent::Unasked, Some(t)) = (&a.absent, v) {
                // Came back from `kept`; the form that asks for it will judge it.
                r.post_all(&p, t, Account::Checked);
                clean.insert(a.key.clone(), t.clone());
                continue;
            }
            let applies = a.when.as_ref().map_or(Some(true), |c| self.eval(c, scopes));
            if self.form.is_group(a) {
                let inner = match v {
                    None | Some(Tree::Object(_)) => {
                        r.post(&p, Account::Checked);
                        self.record(a.shape, v.unwrap_or(&EMPTY), &p, &rel, scopes, &[], r)
                    }
                    Some(t) => self.node(a.shape, t, &p, scopes, r),
                };
                clean.insert(a.key.clone(), inner);
                continue;
            }
            let must = match &a.absent {
                Absent::Must => Some(true),
                Absent::MustWhen(c) if applies != Some(false) => self.eval(c, scopes),
                _ => Some(false),
            };
            let blank = v.is_some_and(|t| self.blank(a.shape, t));
            match (applies, v) {
                (Some(true), Some(t)) if blank && must == Some(true) => {
                    r.post_all(&p, t, Account::Wrong);
                    r.wrong(&p, "required", json!(null))
                }
                (Some(false), Some(t)) => {
                    r.post_all(&p, t, Account::Aside);
                    r.aside.push(p)
                }
                (Some(false), None) => {}
                (Some(true), Some(t)) => {
                    clean.insert(a.key.clone(), self.node(a.shape, t, &p, scopes, r));
                    if blank && must.is_none() {
                        r.waiting.insert(p, "presence".into());
                    }
                }
                (Some(true), None) => match &a.absent {
                    Absent::Must | Absent::MustWhen(_) => match must {
                        Some(true) => {
                            r.wrong(&p, "required", json!(null));
                            r.accounts.insert(p, Account::Wrong);
                        }
                        Some(false) => {}
                        None => drop(r.waiting.insert(p, "presence".into())),
                    },
                    Absent::Nothing | Absent::Unasked => {}
                    Absent::Means(d) => {
                        clean.insert(a.key.clone(), d.clone().into());
                        r.filled.push(p)
                    }
                },
                (None, Some(t)) => {
                    let mut sub = Report::default();
                    clean.insert(a.key.clone(), self.node(a.shape, t, &p, scopes, &mut sub));
                    let given = "its condition holds".to_owned();
                    if blank && must != Some(false) {
                        sub.wrong(&p, "required", json!(null))
                    }
                    let wrong = std::mem::take(&mut sub.wrong);
                    r.maybe.extend(wrong.into_iter().map(|f| Finding {
                        only_if: Some(given.clone()),
                        ..f
                    }));
                    r.join(sub);
                    self.wait(&p, "condition", r)
                }
                (None, None) => {
                    r.waiting.insert(p.clone(), "condition".into());
                    if let Absent::Means(_) = a.absent {
                        r.filled.push(p)
                    }
                }
            }
        }
        for (k, t) in o.iter().filter(|(k, _)| !asks.iter().any(|a| a.key == **k)) {
            let p = format!("{path}/{}", esc(k));
            if rest {
                r.post_all(&p, t, Account::Checked);
                t.walk(&p, &mut |p, t| {
                    if let Tree::From(s) = t {
                        self.source(
                            &Node {
                                outside: self.form.node(at).outside,
                                ..Node::new(Shape::Open)
                            },
                            s,
                            p,
                            r,
                        )
                    }
                });
                clean.insert(k.clone(), t.clone());
            } else if others.contains(&k.as_str()) {
                r.post_all(&p, t, Account::Aside);
                r.aside.push(p)
            } else {
                r.post_all(&p, t, Account::Wrong);
                let near = asks
                    .iter()
                    .map(|a| a.key.as_str())
                    .min_by_key(|a| distance(a, k));
                let near = near.filter(|a| distance(a, k) <= 2);
                r.wrong(&p, "unknown_field", json!({"near": near}))
            }
        }
        Tree::Object(clean)
    }
    fn one_of<'t>(
        &self,
        arms: &[Arm],
        o: &'t BTreeMap<String, Tree>,
        path: &str,
        scopes: &Scopes<'t>,
        r: &mut Report,
    ) -> Tree {
        let (mode_at, value_at) = (format!("{path}/mode"), format!("{path}/value"));
        for (k, t) in o.iter().filter(|(k, _)| *k != "mode" && *k != "value") {
            let p = format!("{path}/{}", esc(k));
            r.post_all(&p, t, Account::Wrong);
            r.wrong(&p, "unknown_field", json!({"near": null}))
        }
        let value = o.get("value").filter(|t| !t.is_null());
        if let Some(null) = o.get("value").filter(|_| value.is_none()) {
            r.post_all(&value_at, null, Account::Checked)
        }
        let tags: Vec<_> = arms.iter().map(|a| &a.tag).collect();
        let mode = match o.get("mode") {
            Some(Tree::Leaf(Value::String(m))) => m,
            Some(Tree::From(s)) if s.is_computed() => {
                self.wait(&mode_at, "expression", r);
                let clean = self.every_way(arms, value, path, scopes, r);
                return Tree::Object(
                    [
                        ("mode".into(), Tree::From(s.clone())),
                        ("value".into(), clean),
                    ]
                    .into(),
                );
            }
            other => {
                let code = if other.is_none_or(Tree::is_null) {
                    "required"
                } else if matches!(other, Some(Tree::Sealed(_))) {
                    // It is no tag, and perhaps somebody pasted a secret here.
                    "not_an_option"
                } else {
                    "wrong_kind"
                };
                r.post(&mode_at, Account::Wrong);
                r.wrong(&mode_at, code, json!({"options": tags}));
                value
                    .iter()
                    .for_each(|t| r.post_all(&value_at, t, Account::Wrong));
                return Tree::Leaf(Value::Null);
            }
        };
        r.post(&mode_at, Account::Checked);
        let Some(arm) = arms.iter().find(|a| a.tag == *mode) else {
            r.wrong(&mode_at, "not_an_option", json!({"options": tags}));
            value
                .iter()
                .for_each(|t| r.post_all(&value_at, t, Account::Wrong));
            return Tree::Leaf(Value::Null);
        };
        let mut clean = BTreeMap::from([("mode".to_owned(), Tree::Leaf(json!(mode)))]);
        if let Some(v) = self.arm(arms, arm, value, path, scopes, r) {
            clean.insert("value".into(), v);
        }
        Tree::Object(clean)
    }
    fn arm<'t>(
        &self,
        arms: &[Arm],
        arm: &Arm,
        value: Option<&'t Tree>,
        path: &str,
        scopes: &Scopes<'t>,
        r: &mut Report,
    ) -> Option<Tree> {
        let p = format!("{path}/value");
        let Some(of) = arm.of else {
            if let Some(t) = value {
                r.post_all(&p, t, Account::Aside);
                r.aside.push(p)
            }
            return None;
        };
        let record = matches!(self.form.node(of).shape, Shape::Record(_));
        match value {
            Some(Tree::Object(_)) | None if record => {
                let v = value.unwrap_or(&EMPTY);
                let others: Vec<&str> = arms
                    .iter()
                    .filter_map(|a| a.of)
                    .filter_map(|of| match &self.form.node(of).shape {
                        Shape::Record(asks) => Some(asks.iter().map(|a| a.key.as_str())),
                        _ => None,
                    })
                    .flatten()
                    .collect();
                if value.is_some() {
                    r.post(&p, Account::Checked)
                }
                let mut scopes = scopes.clone();
                scopes.push((of, v));
                let clean = self.record(of, v, &p, "", &scopes, &others, r);
                self.checks(of, &clean, &p, r);
                Some(clean)
            }
            Some(t) if self.blank(of, t) => {
                r.post_all(&p, t, Account::Wrong);
                r.wrong(&p, "required", json!(null));
                None
            }
            Some(t) => Some(self.node(of, t, &p, scopes, r)),
            None => {
                r.wrong(&p, "required", json!(null));
                None
            }
        }
    }
    /// The alternative is not known yet. Wrong in every one is wrong now; wrong in some is a
    /// warning that names them. Alternatives do not see each other, so nothing multiplies.
    fn every_way<'t>(
        &self,
        arms: &[Arm],
        value: Option<&'t Tree>,
        path: &str,
        scopes: &Scopes<'t>,
        r: &mut Report,
    ) -> Tree {
        let mut ways = vec![];
        self.open.set(self.open.get() + 1);
        for arm in arms {
            let mut sub = Report::default();
            self.arm(arms, arm, value, path, scopes, &mut sub);
            ways.push((arm.tag.clone(), sub));
        }
        self.open.set(self.open.get() - 1);
        value
            .iter()
            .for_each(|t| r.post_all(&format!("{path}/value"), t, Account::Waits));
        let hopeless = ways.iter().all(|(_, w)| !w.wrong.is_empty());
        for (tag, mut w) in ways {
            let wrong = std::mem::take(&mut w.wrong);
            let way = Some(format!("{path}/mode is `{tag}`"));
            r.maybe.extend(wrong.into_iter().map(|f| Finding {
                only_if: way.clone(),
                ..f
            }));
            // What is aside in one alternative is not aside for the document.
            w.aside.clear();
            w.filled.clear();
            r.join(w)
        }
        let mut said = BTreeSet::new();
        r.maybe
            .retain(|f| said.insert((f.path.clone(), f.code.clone(), f.only_if.clone())));
        if hopeless {
            r.wrong(path, "wrong_in_every_alternative", json!(null))
        }
        value.cloned().unwrap_or(Tree::Leaf(Value::Null))
    }

    /// The scope record's rules get the values of their fields; other checks get the value.
    fn checks(&self, at: At, clean: &Tree, path: &str, r: &mut Report) {
        let n = self.form.node(at);
        for c in &n.checks {
            let Some(kind) = self.kinds.of(c) else {
                r.wrong(path, "cannot_check", json!({"id": c.id, "rev": c.rev}));
                continue;
            };
            let named = names(&c.args);
            let eye = match (&n.shape, c.args.get("fields").is_some()) {
                (Shape::Record(_), true) => Eye::Fields(self.parts(at, clean, &named, path, r)),
                (Shape::List(i), true) => {
                    let rows = if let Tree::List(l) = clean { l.as_slice() } else { &[] };
                    let one = |(n, t)| self.parts(*i, t, &named, &format!("{path}/{n}"), r);
                    Eye::Rows(rows.iter().enumerate().map(one).collect())
                }
                // `freeze` lets only the core's own checks stand on a secret; they say no text.
                _ => Eye::One(match clean {
                    Tree::Sealed(s) => Some(json!(s.reveal())),
                    t if t.computed().is_empty() => Some(t.json()),
                    _ => None,
                }),
            };
            // A value that is wrong by itself has no rank and has said so: one word is enough.
            let wrong_already = |f: &str| {
                let at = format!("{path}{f}");
                let under = |w: &str| w.strip_prefix(&at).is_some_and(|w| w.is_empty() || w.starts_with('/'));
                r.wrong.iter().any(|w| under(&w.path))
            };
            if let Eye::Fields(all) = &eye
                && named.iter().zip(all).any(|(f, p)| {
                    matches!(p, Part::Known(Field { rank: None, .. })) && wrong_already(f)
                })
            {
                continue;
            }
            let said = if let Eye::One(Some(Value::String(s))) = &eye { s.clone() } else { String::new() };
            // A stranger may put the value into its words. Text from a sealed place never comes
            // here, all other text stays out of the report too.
            let told = |params: Value| {
                let tells = !said.is_empty()
                    && !c.args.to_string().contains(&said)
                    && params.to_string().contains(&said);
                if tells { json!(null) } else { params }
            };
            match kind.check(&c.args, &Sees::new(&c.args, eye)) {
                Ok(()) => {}
                Err(Stop::Waits) => drop(r.waiting.insert(path.into(), format!("rule {}", c.id))),
                Err(Stop::Wrong(Fault { code, params })) => r.wrong(path, &code, told(params)),
                Err(Stop::Perhaps(Fault { code, params })) => r.maybe.push(Finding {
                    path: path.into(),
                    code,
                    params: told(params),
                    only_if: Some("it is not what it seems, once it is fetched".into()),
                }),
                Err(Stop::Unnamed(f)) => {
                    let params = json!({"id": c.id, "reads": f});
                    r.wrong(path, "reads_what_it_does_not_name", params)
                }
            }
        }
    }
    /// What is known of the named fields of the scope at `path`. A place whose own condition waits
    /// may still go aside, so its value is as open as an expression.
    fn parts(&self, at: At, t: &Tree, fields: &[&str], path: &str, r: &Report) -> Vec<Part> {
        let places = self.form.places(at);
        let computed = |t: &Tree| matches!(t, Tree::From(s) if s.is_computed());
        let one = |f: &&str| {
            if r.waiting.get(&format!("{path}{f}")).is_some_and(|w| w == "condition") {
                return Part::Open;
            }
            // An expression in the place of the row or of a group above.
            let above = f.match_indices('/').filter_map(|(i, _)| t.at(&f[..i]));
            if above.into_iter().any(computed) {
                return Part::Open;
            }
            let known = |value, rank, given| Part::Known(Field { value, rank, given });
            match t.at(f) {
                None => known(Value::Null, None, false),
                Some(t) if computed(t) => Part::Open,
                Some(Tree::From(_) | Tree::Sealed(_)) => known(json!("given"), None, true),
                Some(v) if !v.computed().is_empty() => match v {
                    Tree::Object(o) if o.get("mode").is_some_and(computed) => Part::Open,
                    _ => Part::Given,
                },
                Some(v) => {
                    let v = v.json();
                    let Some(slot) = places.iter().find(|(p, _)| p == f).map(|p| p.1.ask) else {
                        return known(v, None, true);
                    };
                    let rank = self.kinds.rank(self.form, slot.shape, &v);
                    let silence = matches!(&slot.absent, Absent::Means(d) if same_value(d, &v));
                    let given = says_something(&v) && !silence;
                    known(v, rank, given)
                }
            }
        };
        fields.iter().map(one).collect()
    }
    /// An empty text is no answer to a question that is owed, unless the form says `empty`.
    fn blank(&self, at: At, t: &Tree) -> bool {
        let n = self.form.node(at);
        let nothing = match t {
            Tree::Leaf(Value::String(s)) => s.is_empty(),
            Tree::Sealed(s) => !s.is_junk() && s.reveal().is_empty(),
            _ => false,
        };
        nothing && !n.empty && matches!(n.shape, Shape::Text | Shape::Secret)
    }

    fn eval(&self, c: &Cond, scopes: &Scopes<'_>) -> Option<bool> {
        decide(c, &InScope(self, scopes))
    }
    fn read(&self, r: &Read, scopes: &Scopes<'_>) -> Seen {
        if !self.visit() {
            return Seen::Unknown;
        }
        let Some(i) = scopes.len().checked_sub(1 + r.up) else {
            return Seen::Unknown;
        };
        let (mut at, mut t) = (scopes[i].0, Some(scopes[i].1));
        let keys: Vec<_> = r.path.split('/').skip(1).collect();
        for (n, k) in keys.iter().enumerate() {
            let Shape::Record(asks) = &self.form.node(at).shape else {
                return Seen::Unknown;
            };
            let Some(a) = asks.iter().find(|a| a.key == *k) else {
                return Seen::Unknown;
            };
            match a
                .when
                .as_ref()
                .map_or(Some(true), |c| self.eval(c, &scopes[..=i].to_vec()))
            {
                Some(true) => {}
                Some(false) => return Seen::Absent,
                None => return Seen::Unknown,
            }
            t = match t {
                Some(Tree::Object(o)) => o.get(*k).filter(|t| !t.is_null()),
                _ => None,
            };
            at = a.shape;
            if n + 1 < keys.len() {
                if matches!(t, Some(Tree::From(_))) {
                    return Seen::Unknown;
                }
                continue;
            }
            let filled = match (&a.absent, t) {
                (Absent::Means(v), None) => Tree::from(v.clone()),
                (_, None) => return Seen::Absent,
                (_, Some(t)) => t.clone(),
            };
            return match (&self.form.node(at).shape, &filled) {
                (_, Tree::From(s)) if s.is_computed() => Seen::Unknown,
                (_, Tree::From(_) | Tree::Sealed(_)) => Seen::There,
                (Shape::OneOf(_), Tree::Object(o)) => match o.get("mode") {
                    Some(Tree::Leaf(m)) => Seen::Is(m.clone()),
                    _ => Seen::Unknown,
                },
                (shape, t) => Seen::Is(prepared(shape, t).unwrap_or_else(|| t.clone()).json()),
            };
        }
        Seen::Unknown
    }
}
static EMPTY: Tree = Tree::Object(BTreeMap::new());

pub(crate) fn distance(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, x) in a.chars().enumerate() {
        let mut last = i;
        row[0] = i + 1;
        for (j, y) in b.iter().enumerate() {
            let new = (last + (x != *y) as usize)
                .min(row[j] + 1)
                .min(row[j + 1] + 1);
            last = std::mem::replace(&mut row[j + 1], new);
        }
    }
    row[b.len()]
}
/// All addresses of a document, for tests of the count.
pub fn entries(t: &Tree) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    t.walk("", &mut |p, _| {
        out.insert(p.to_owned());
    });
    out
}
