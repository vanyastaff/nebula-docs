//! `plan(from, to)` = carry, then fit.
//!
//! **carry** moves documents to the places of `to` and builds the *image*: a form with the places
//! of `to` and the promises of `from`. **fit** asks whether the image is inside `to`. A route over
//! several editions carries several times and fits once, so only the last form judges.
//!
//! Law: no gap => every document that is right under `from` is right under `to`, its absent
//! answers mean what they meant, and what has no place any more is in `kept`.
use crate::check::{Reader, Seen, check, decide};
use crate::form::*;
use crate::kinds::{Fit, Kinds};
use crate::shelf::Shelf;
use crate::table::{Edition, Moves, TagMove, Take};
use crate::tree::*;
use serde::Serialize;
use serde_json::{Value, json};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Harm {
    /// A right document becomes a wrong one.
    Breaks,
    /// It stays right and says something else to the code.
    Meaning,
    /// Only a document with an expression at this place is touched.
    Computed,
}
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Gap {
    pub at: String,
    pub code: &'static str,
    pub harm: Harm,
    pub what: Value,
    /// The author's own words, from `breaks = ".."`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Goal {
    /// Stored answers to another edition of the same form.
    Upgrade,
    /// The output of one component as the input of another: nobody misses an extra field.
    Connect,
}
#[derive(Clone, Debug)]
pub struct Plan {
    pub gaps: Vec<Gap>,
    pub to: Form,
    pub image: Form,
    carries: Vec<Carry>,
    /// Places whose conditions say the same on both sides.
    steady: BTreeSet<(At, String)>,
}

impl Moves {
    pub fn back(&self) -> Moves {
        let flip = |t: &(Value, Value)| (t.1.clone(), t.0.clone());
        let takes = self
            .takes
            .iter()
            .filter(|t| t.from != t.to || !t.table.is_empty());
        Moves {
            takes: takes
                .map(|t| Take {
                    from: t.to.clone(),
                    to: t.from.clone(),
                    table: t.table.iter().map(flip).collect(),
                    follow: false,
                })
                .collect(),
            tags: self
                .tags
                .iter()
                .map(|t| TagMove {
                    at: t.old_at.clone(),
                    old_at: t.at.clone(),
                    from: t.to.clone(),
                    to: t.from.clone(),
                })
                .collect(),
            drops: vec![],
            apart: self.drops.clone(),
            breaks: BTreeMap::new(),
        }
    }
}
pub fn plan(kinds: &Kinds, from: &Form, to: &Form, moves: &Moves, goal: Goal) -> Plan {
    Plan::along(kinds, from, &[(to, moves)], to, goal)
}

/// One take of a scope: from this place to that one.
#[derive(Clone, Debug)]
struct Step {
    from: String,
    to: String,
    table: Vec<(Value, Value)>,
    old: At,
    new: At,
}
#[derive(Clone, Debug, Default)]
struct Scope {
    steps: Vec<Step>,
    /// Places of the old scope that end here; `true`: a secret lies in it.
    gone: Vec<(String, bool)>,
    /// Old groups that arrive whole under one new group.
    groups: BTreeMap<String, Option<String>>,
}
#[derive(Clone, Debug)]
struct Carry {
    from_id: FormId,
    to_id: FormId,
    from: Form,
    scopes: BTreeMap<(At, At), Scope>,
    /// (old node, new node) -> spelling now.
    tags: BTreeMap<(At, At), BTreeMap<String, String>>,
    children: BTreeMap<(At, At), Vec<(String, At, At)>>,
    changed: BTreeSet<(At, At)>,
    /// Records that keep keys which no form names.
    open: BTreeSet<(At, At)>,
    /// Old places whose condition cannot be said in the new form.
    lost: BTreeSet<(At, String)>,
    address: BTreeMap<At, String>,
}

impl Plan {
    pub(crate) fn along(
        kinds: &Kinds,
        from: &Form,
        way: &[(&Form, &Moves)],
        to: &Form,
        goal: Goal,
    ) -> Plan {
        let (mut image, mut id) = (from.clone(), from.id());
        let (mut carries, mut gaps) = (vec![], vec![]);
        for (layout, moves) in way {
            let mut b = Builder {
                f: &image,
                t: layout,
                fa: flip(image.addresses()),
                ta: flip(layout.addresses()),
                moves,
                goal,
                out: Form::default(),
                memo: BTreeMap::new(),
                used: BTreeSet::new(),
                c: Carry {
                    from_id: id,
                    to_id: layout.id(),
                    from: image.clone(),
                    scopes: BTreeMap::new(),
                    tags: BTreeMap::new(),
                    children: BTreeMap::new(),
                    changed: BTreeSet::new(),
                    open: BTreeSet::new(),
                    lost: BTreeSet::new(),
                    address: flip(image.addresses()),
                },
                gaps: vec![],
                defaults: vec![],
            };
            b.node(0, 0, &mut vec![]);
            b.unused();
            id = b.c.to_id.clone();
            b.c.spread();
            let none = RefCell::new(vec![]);
            for n in &mut b.out.nodes {
                let Shape::Record(asks) = &mut n.shape else {
                    continue;
                };
                for a in asks {
                    if let Absent::Means(v) = &mut a.absent
                        && let Some((_, old, new)) = b.defaults.iter().find(|d| d.0 == a.shape)
                        && let Ok(moved) = b.c.node(*old, *new, v.clone().into(), "", "", &none)
                    {
                        *v = moved.json()
                    }
                }
            }
            gaps.extend(b.gaps);
            carries.push(b.c);
            image = b.out;
        }
        let mut fit = Fitting {
            i: &image,
            t: to,
            ta: flip(to.addresses()),
            kinds,
            goal,
            seen: BTreeSet::new(),
            steady: BTreeSet::new(),
            gaps,
        };
        fit.node(0, 0, "", &mut vec![]);
        let (mut gaps, steady) = (fit.gaps, fit.steady);
        for g in &mut gaps {
            let words = way
                .iter()
                .filter_map(|(_, m)| m.breaks.get(&g.at))
                .next_back();
            g.why = words.cloned()
        }
        // A question, not a finding: whoever has answered it is not asked again.
        gaps.retain(|g| g.code != "perhaps_renamed" || g.why.is_none());
        Plan {
            gaps,
            to: to.clone(),
            image,
            carries,
            steady,
        }
    }
    pub fn is_clean(&self) -> bool {
        self.gaps.is_empty()
    }
    /// Moves a document. It must be right under `from`; what comes out is checked by the caller,
    /// because a gap may or may not bite *this* document.
    pub fn apply(
        &self,
        kinds: &Kinds,
        doc: Tree,
        kept: Vec<Kept>,
    ) -> Result<(Tree, Vec<Kept>), String> {
        // What comes back from `kept` was right long ago. If it is not right now, it stays kept.
        if !kept.is_empty()
            && let Ok(done) = self.run(kinds, doc.clone(), kept.clone(), true)
            && check(&self.to, kinds, done.0.clone()).is_ok_and(|v| v.report.maybe.is_empty())
        {
            return Ok(done);
        }
        self.run(kinds, doc, kept, false)
    }
    fn run(
        &self,
        kinds: &Kinds,
        mut doc: Tree,
        kept: Vec<Kept>,
        restore: bool,
    ) -> Result<(Tree, Vec<Kept>), String> {
        // What counted before the last move and stood aside since then, untouched: it may count again.
        let (notes, kept): (Vec<_>, Vec<_>) = kept.into_iter().partition(|k| k.why == COUNTED);
        let mut counted: Vec<String> = notes
            .into_iter()
            .filter(|k| {
                let same = |t: &Tree| t.json() == k.value && t.sources() == k.sources;
                self.carries.first().is_some_and(|c| c.from_id == k.form) && doc.at(&k.path).is_some_and(same)
            })
            .map(|k| k.path)
            .collect();
        let kept = RefCell::new(kept);
        if let Some(c) = self.carries.first() {
            c.speak_structures(0, &mut doc)
        }
        for c in &self.carries {
            // Who stands aside is asked while the condition can still be read.
            if !c.lost.is_empty() {
                let seen =
                    check(&c.from, kinds, doc.clone()).map_err(|r| format!("{:?}", r.lines()))?;
                for path in &seen.report.aside {
                    if places_on(&c.from, &doc, path)
                        .last()
                        .is_some_and(|p| c.lost.contains(p))
                        && let Some(t) = doc.cut(path)
                    {
                        keep(&kept, &c.from_id, path, "aside", t, None)
                    }
                }
            }
            doc = c.node(0, 0, doc, "", "", &kept)?;
            counted = counted
                .iter()
                .filter_map(|p| Some(c.late(0, 0, p, Tree::Leaf(Value::Null)).ok()?.1))
                .collect();
            if restore {
                c.restore(&mut doc, &kept)
            }
        }
        // The image has the promises of the old form, so it can say what stood aside and what the
        // old form answered.
        let seen = check(&self.image, kinds, doc.clone()).map_err(|r| {
            format!(
                "the moved document is wrong already under its own form: {:?}",
                r.lines()
            )
        })?;
        for path in &seen.report.aside {
            if !self.holds_still(&doc, path)
                && !counted.contains(path)
                && let Some(t) = doc.cut(path)
            {
                let id = self
                    .carries
                    .last()
                    .map(|c| c.to_id.clone())
                    .unwrap_or_default();
                keep(&kept, &id, path, "aside", t, None)
            }
        }
        self.hide(0, 0, &mut doc, "", &kept);
        self.pin(0, 0, &mut doc, "", &seen.report.filled);
        let id = self.to.id();
        for path in crate::check::look_at(&self.to, kinds, doc.clone()).2.aside {
            if !seen.report.aside.contains(&path)
                && let Some(t) = doc.at(&path)
            {
                let mut open = true;
                t.walk("", &mut |_, t| open &= !matches!(t, Tree::Sealed(_)));
                if open {
                    keep(&kept, &id, &path, COUNTED, t.clone(), None)
                }
            }
        }
        Ok((doc, kept.into_inner()))
    }
    /// Is `path`, which stands aside, under the same condition in both forms?
    fn holds_still(&self, doc: &Tree, path: &str) -> bool {
        places_on(&self.to, doc, path)
            .iter()
            .all(|p| self.steady.contains(p))
    }
    /// What was a secret and is not one now is not shown: the person is asked again. No word of the
    /// author changes that.
    fn hide(&self, i: At, t: At, doc: &mut Tree, path: &str, kept: &RefCell<Vec<Kept>>) {
        let (old, new) = (&self.image.node(i).shape, &self.to.node(t).shape);
        if matches!(doc, Tree::Leaf(Value::Null)) {
            return;
        }
        let here = |doc: &mut Tree| {
            let t = std::mem::replace(doc, Tree::Leaf(Value::Null));
            let id = self
                .carries
                .last()
                .map(|c| c.to_id.clone())
                .unwrap_or_default();
            keep(kept, &id, path, "secret", t, None)
        };
        match (old, new, &mut *doc) {
            (Shape::Secret, Shape::Secret, _) => {}
            (Shape::Secret, ..) => here(doc),
            (_, Shape::Open, _) if holds_secret(&self.image, i) => here(doc),
            (Shape::Record(old), Shape::Record(new), Tree::Object(o)) => {
                for n in new {
                    if let (Some(a), Some(t)) =
                        (old.iter().find(|a| a.key == n.key), o.get_mut(&n.key))
                    {
                        self.hide(a.shape, n.shape, t, &format!("{path}/{}", n.key), kept)
                    }
                }
            }
            (Shape::List(i), Shape::List(t), Tree::List(l)) => l
                .iter_mut()
                .enumerate()
                .for_each(|(n, d)| self.hide(*i, *t, d, &format!("{path}/{n}"), kept)),
            (Shape::Map(i), Shape::Map(t), Tree::Object(o)) => o
                .iter_mut()
                .for_each(|(k, d)| self.hide(*i, *t, d, &format!("{path}/{}", esc(k)), kept)),
            (Shape::OneOf(old), Shape::OneOf(new), Tree::Object(o)) => {
                let mode = o.get("mode").map(Tree::json).unwrap_or_default();
                let of = |arms: &[Arm]| arms.iter().find(|a| mode == a.tag.as_str())?.of;
                if let (Some(i), Some(t), Some(d)) = (of(old), of(new), o.get_mut("value")) {
                    self.hide(i, t, d, &format!("{path}/value"), kept)
                }
            }
            _ => {}
        }
    }
    /// Writes down what "absent" meant, where it means something else now.
    fn pin(&self, i: At, t: At, doc: &mut Tree, path: &str, filled: &[String]) {
        match (&self.image.node(i).shape, &self.to.node(t).shape, doc) {
            (Shape::Record(old), Shape::Record(new), Tree::Object(o)) => {
                for n in new {
                    let Some(a) = old.iter().find(|a| a.key == n.key) else {
                        continue;
                    };
                    let p = format!("{path}/{}", n.key);
                    if self.to.is_group(n) && !o.contains_key(&n.key) {
                        o.insert(n.key.clone(), Tree::object());
                    }
                    let empty = o.get(&n.key).is_none_or(Tree::is_null);
                    if let (Absent::Means(v), true) = (&a.absent, a.absent != n.absent) {
                        if empty && filled.contains(&p) {
                            o.insert(n.key.clone(), v.clone().into());
                        } else if let Some(Tree::From(s)) = o.get_mut(&n.key)
                            && s.is_computed()
                            && s.nothing.is_none()
                        {
                            s.nothing = Some(v.clone())
                        }
                    }
                    if let Some(t) = o.get_mut(&n.key) {
                        self.pin(a.shape, n.shape, t, &p, filled)
                    }
                }
            }
            (Shape::List(i), Shape::List(t), Tree::List(l)) => {
                let rows = l.iter_mut().enumerate();
                rows.for_each(|(n, d)| self.pin(*i, *t, d, &format!("{path}/{n}"), filled))
            }
            (Shape::Map(i), Shape::Map(t), Tree::Object(o)) => {
                let rows = o.iter_mut();
                rows.for_each(|(k, d)| self.pin(*i, *t, d, &format!("{path}/{}", esc(k)), filled))
            }
            (Shape::OneOf(old), Shape::OneOf(new), Tree::Object(o)) => {
                let mode = o.get("mode").map(Tree::json).unwrap_or_default();
                let of = |arms: &[Arm]| arms.iter().find(|a| mode == a.tag.as_str())?.of;
                if let (Some(i), Some(t)) = (of(old), of(new)) {
                    let record = matches!(self.to.node(t).shape, Shape::Record(_));
                    if record && o.get("value").is_none_or(Tree::is_null) {
                        o.insert("value".into(), Tree::object());
                    }
                    if let Some(d) = o.get_mut("value") {
                        self.pin(i, t, d, &format!("{path}/value"), filled)
                    }
                }
            }
            _ => {}
        }
    }
    /// The result of an expression that was written for an older form.
    pub fn late(&self, kinds: &Kinds, at: &str, v: Value) -> Result<Tree, String> {
        let old = self
            .carries
            .first()
            .and_then(|c| Some((&c.from, *c.from.addresses().get(at)?)));
        let mut doc = match old {
            Some((form, node)) => crate::check::answer(form, kinds, node, v),
            None => Tree::from(v),
        };
        let mut at = at.to_owned();
        for c in &self.carries {
            (doc, at) = c.late(0, 0, &at, doc)?
        }
        Ok(doc)
    }
}
/// For the test that every plugin has, and for the preflight of an installation: today's type
/// against every released edition. What breaks AND what changes its
/// meaning (a new condition), unless the author has explained it with `breaks`.
pub fn preflight<T: crate::Rooted>(kinds: &Kinds) -> Vec<(FormId, Gap)> {
    let mut all: Vec<Edition> = T::chain().to_vec();
    all.push(T::edition().clone());
    let mut shelf = Shelf::default();
    shelf.chain(&all);
    let now = T::edition().form.id();
    let gaps = |id: &FormId| {
        shelf
            .plan(kinds, id, &now)
            .map(|p| p.gaps)
            .unwrap_or_default()
    };
    let ids = T::chain().iter().map(|e| e.form.id());
    // A check that judges its sealed samples otherwise has another meaning under the old name.
    let words = T::chain().iter().flat_map(|e| {
        let broken = |w: &crate::Witness| {
            let v = kinds.broken_word(w)?;
            let what = json!({"check": w.id, "rev": w.rev, "judges_otherwise": v});
            Some((
                e.form.id(),
                Gap {
                    at: String::new(),
                    code: "another_meaning",
                    harm: Harm::Breaks,
                    what,
                    why: None,
                },
            ))
        };
        e.words.iter().filter_map(broken).collect::<Vec<_>>()
    });
    ids.flat_map(|id| gaps(&id).into_iter().map(move |g| (id.clone(), g)))
        .filter(|(_, g)| g.harm != Harm::Computed && g.why.is_none())
        .chain(words)
        .collect()
}
/// The places that a path of a document goes through: (scope, address in it), without groups.
fn places_on(form: &Form, doc: &Tree, path: &str) -> Vec<(At, String)> {
    let (mut at, mut scope, mut rel, mut t) = (0, 0, String::new(), Some(doc));
    let mut out = vec![];
    for key in path.split('/').skip(1).map(unesc) {
        let here = t;
        t = t.and_then(|t| t.at(&format!("/{}", esc(&key))));
        match &form.node(at).shape {
            Shape::Record(asks) => {
                let Some(a) = asks.iter().find(|a| a.key == key) else {
                    return out;
                };
                rel = format!("{rel}/{key}");
                if !form.is_group(a) {
                    out.push((scope, std::mem::take(&mut rel)));
                    scope = a.shape
                }
                at = a.shape
            }
            Shape::List(i) | Shape::Map(i) => (at, scope, rel) = (*i, *i, String::new()),
            Shape::OneOf(arms) if key == "value" => {
                let mode = here.and_then(|t| t.at("/mode")).map(Tree::json);
                let arm = arms.iter().find(|a| Some(json!(a.tag)) == mode);
                let Some(of) = arm.and_then(|a| a.of) else {
                    return out;
                };
                (at, scope, rel) = (of, of, String::new())
            }
            _ => return out,
        }
    }
    out
}
/// A note on a value that is still at its place: the form before asked for it, this one does not.
const COUNTED: &str = "counted before";
fn flip(m: BTreeMap<String, At>) -> BTreeMap<At, String> {
    let mut out = BTreeMap::new();
    let mut all: Vec<_> = m.into_iter().collect();
    all.sort_by_key(|(p, _)| p.len());
    for (p, at) in all {
        out.entry(at).or_insert(p);
    }
    out
}
fn keep(
    kept: &RefCell<Vec<Kept>>,
    form: &str,
    path: &str,
    why: &str,
    mut t: Tree,
    became: Option<Value>,
) {
    fn erase(t: &mut Tree) -> bool {
        match t {
            Tree::Sealed(_) => {
                *t = Tree::Leaf(Value::Null);
                true
            }
            Tree::List(l) => l.iter_mut().fold(false, |b, t| erase(t) | b),
            Tree::Object(o) => o.values_mut().fold(false, |b, t| erase(t) | b),
            _ => false,
        }
    }
    let why = if erase(&mut t) { "secret, erased" } else { why };
    kept.borrow_mut().push(Kept {
        form: form.into(),
        path: path.into(),
        why: why.into(),
        value: t.json(),
        sources: t.sources(),
        became,
    })
}

// ---------- carry: the image ----------
struct Builder<'a> {
    f: &'a Form,
    t: &'a Form,
    fa: BTreeMap<At, String>,
    ta: BTreeMap<At, String>,
    moves: &'a Moves,
    goal: Goal,
    out: Form,
    memo: BTreeMap<(At, At), At>,
    used: BTreeSet<String>,
    c: Carry,
    gaps: Vec<Gap>,
    /// Defaults are documents too: (image node, old node, new node).
    defaults: Vec<(At, At, At)>,
}
type Pairs = Vec<(At, At)>;
impl Builder<'_> {
    fn gap(&mut self, at: &str, code: &'static str, harm: Harm, what: Value) {
        self.gaps.push(Gap {
            at: at.into(),
            code,
            harm,
            what,
            why: None,
        })
    }
    fn child(&mut self, pair: (At, At), key: &str, old: At, new: At) {
        self.c
            .children
            .entry(pair)
            .or_default()
            .push((key.into(), old, new))
    }
    fn node(&mut self, f: At, t: At, scopes: &mut Pairs) -> At {
        if let Some(at) = self.memo.get(&(f, t)) {
            return *at;
        }
        let at = self.out.nodes.len();
        self.memo.insert((f, t), at);
        let old = self.f.node(f).clone();
        self.out.nodes.push(old.clone());
        let ta = self.ta.get(&t).cloned().unwrap_or_default();
        let shape = match (&old.shape, &self.t.node(t).shape) {
            (Shape::List(a), Shape::List(b)) => {
                self.child((f, t), "*", *a, *b);
                let i = self.node(*a, *b, scopes);
                self.item_rules(at, (*a, *b));
                Shape::List(i)
            }
            (Shape::Map(a), Shape::Map(b)) => {
                self.child((f, t), "*", *a, *b);
                Shape::Map(self.node(*a, *b, scopes))
            }
            (Shape::OneOf(a), Shape::OneOf(b)) => {
                let names = self.names(f, t);
                let mut arms = vec![];
                for arm in a {
                    let tag = names.get(&arm.tag).unwrap_or(&arm.tag).clone();
                    let new = b.iter().find(|n| n.tag == tag).and_then(|n| n.of);
                    let of = arm.of.map(|of| match new {
                        Some(new) => {
                            self.child((f, t), &arm.tag, of, new);
                            self.node(of, new, scopes)
                        }
                        None => self.copy(of),
                    });
                    arms.push(Arm { tag, of })
                }
                Shape::OneOf(arms)
            }
            (Shape::Choice(a), Shape::Choice(_)) => {
                let names = self.names(f, t);
                Shape::Choice(
                    a.iter()
                        .map(|o| names.get(o).unwrap_or(o).clone())
                        .collect(),
                )
            }
            (Shape::Record(_), Shape::Record(_)) => {
                scopes.push((f, t));
                let shape = self.scope(at, f, t, &ta, scopes);
                scopes.pop();
                shape
            }
            _ => {
                let copy = self.copy(f);
                self.out.nodes[at] = self.out.nodes[copy].clone();
                return at;
            }
        };
        self.out.nodes[at].shape = shape;
        at
    }
    /// The old subtree as it is. Its conditions may read what has moved, so they are lost; nobody
    /// needs them, because a subtree without a partner is a gap already.
    fn copy(&mut self, f: At) -> At {
        let base = self.out.nodes.len();
        for n in self.f.nodes.clone() {
            let mut n = n;
            match &mut n.shape {
                Shape::List(i) | Shape::Map(i) => *i += base,
                Shape::Record(asks) => asks.iter_mut().for_each(|a| a.shape += base),
                Shape::OneOf(arms) => arms
                    .iter_mut()
                    .for_each(|a| a.of = a.of.map(|of| of + base)),
                _ => {}
            }
            self.out.nodes.push(n)
        }
        base + f
    }
    /// A new place as `to` has it, for a kept value that comes back and may have to move on.
    fn layout(&mut self, t: At, new: &mut BTreeMap<At, At>) -> At {
        let known = self
            .memo
            .iter()
            .find(|((_, x), _)| *x == t)
            .map(|(_, at)| *at);
        if let Some(at) = new.get(&t).copied().or(known) {
            return at;
        }
        let at = self.out.nodes.len();
        let mut n = self.t.node(t).clone();
        self.out.nodes.push(n.clone());
        new.insert(t, at);
        match &mut n.shape {
            Shape::List(i) | Shape::Map(i) => *i = self.layout(*i, new),
            Shape::Record(asks) => asks
                .iter_mut()
                .for_each(|a| a.shape = self.layout(a.shape, new)),
            Shape::OneOf(arms) => arms
                .iter_mut()
                .for_each(|a| a.of = a.of.map(|of| self.layout(of, new))),
            _ => {}
        }
        self.out.nodes[at] = n;
        at
    }
    fn new_names(&self, f: At, t: At) -> BTreeMap<String, String> {
        let (fa, ta) = (self.fa.get(&f), self.ta.get(&t));
        let all = self
            .moves
            .tags
            .iter()
            .filter(|m| Some(&m.at) == ta && Some(&m.old_at) == fa);
        all.map(|m| (m.from.clone(), m.to.clone())).collect()
    }
    fn names(&mut self, f: At, t: At) -> BTreeMap<String, String> {
        let names = self.new_names(f, t);
        let has = |form: &Form, at: At, tag: &str| match &form.node(at).shape {
            Shape::OneOf(arms) => arms.iter().any(|a| a.tag == tag),
            Shape::Choice(c) => c.iter().any(|o| o == tag),
            _ => false,
        };
        for (from, to) in &names {
            if has(self.f, f, from) && has(self.t, t, to) {
                self.used.insert(format!("{}={from}", self.ta[&t]));
            }
        }
        if !names.is_empty() {
            self.c.changed.insert((f, t));
            self.c.tags.insert((f, t), names.clone());
        }
        names
    }
    fn item_rules(&mut self, at: At, item: (At, At)) {
        let scope = self.c.scopes.get(&item).cloned().unwrap_or_default();
        let record = matches!(self.f.node(item.0).shape, Shape::Record(_));
        if record {
            self.out.nodes[at].checks.retain_mut(|c| rewrite(c, &scope))
        }
    }
    fn scope(&mut self, at: At, f: At, t: At, ta: &str, scopes: &mut Pairs) -> Shape {
        let fa = self.fa.get(&f).cloned().unwrap_or_default();
        let (olds, news) = (self.f.places(f), self.t.places(t));
        let old = |p: &str| olds.iter().find(|(q, _)| q == p).map(|(_, p)| *p);
        // 1. what the moves say
        let mut said: BTreeMap<String, (String, Vec<(Value, Value)>, bool)> = BTreeMap::new();
        let mut taken = BTreeSet::new();
        for m in &self.moves.takes {
            let Some(to) = inside(&m.to, ta).filter(|to| news.iter().any(|(p, _)| p == to)) else {
                continue;
            };
            let from = inside(&m.from, &fa).filter(|p| old(p).is_some());
            self.used.insert(m.to.clone());
            match from {
                Some(from) if taken.insert(from.to_owned()) => {
                    said.insert(to.into(), (from.into(), m.table.clone(), m.follow));
                }
                Some(_) => self.gap(&m.to, "taken_twice", Harm::Breaks, json!(m.from)),
                None => self.gap(&m.to, "no_such_old_place", Harm::Breaks, json!(m.from)),
            }
        }
        let dropped: Vec<String> = self
            .moves
            .drops
            .iter()
            .filter_map(|d| inside(d, &fa))
            .filter(|p| old(p).is_some())
            .map(str::to_owned)
            .collect();
        self.used
            .extend(dropped.iter().map(|d| format!("-{fa}{d}")));
        // 2. the rest stays under its key, unless it was taken or dropped
        let mut source: BTreeMap<String, String> = BTreeMap::new();
        let mut scope = Scope::default();
        let mut follows = vec![];
        for (p, place) in &news {
            let (parent, key) = p.rsplit_once('/').unwrap_or(("", p));
            let own = match parent {
                "" => Some(format!("/{key}")),
                _ => source.get(parent).map(|s| format!("{s}/{key}")),
            };
            let from = match said.get(p) {
                Some((from, ..)) => Some(from.clone()),
                None => own.filter(|o| {
                    let here = format!("{ta}{p}");
                    !self.moves.apart.iter().any(|a| inside(&here, a).is_some())
                        && old(o).is_some()
                        && !taken.contains(o)
                        && !dropped.iter().any(|d| inside(o, d).is_some())
                }),
            };
            // A group cannot take what was one value: its fields would have two homes.
            // And what was only a group becomes a value of its own only if it is a record there.
            let record = matches!(self.t.node(place.ask.shape).shape, Shape::Record(_));
            let one_value = |f: &String| {
                old(f)
                    .is_some_and(|w| !w.group && place.group || w.group && !place.group && !record)
            };
            if let Some(f) = from.as_ref().filter(|f| one_value(f)) {
                if said.contains_key(p) {
                    self.gap(
                        &format!("{ta}{p}"),
                        "other_kind",
                        Harm::Breaks,
                        json!({"was": f, "is": "group"}),
                    )
                }
                continue;
            }
            let Some(from) = from else { continue };
            source.insert(p.clone(), from.clone());
            let Some(was) = old(&from) else { continue };
            if was.group && place.group {
                continue;
            }
            let (table, follow) = said.get(p).map(|s| (s.1.clone(), s.2)).unwrap_or_default();
            if follow {
                follows.push((from.clone(), p.clone()))
            }
            scope.steps.push(Step {
                from,
                to: p.clone(),
                table,
                old: was.ask.shape,
                new: place.ask.shape,
            });
        }
        // Whoever leaves a group goes before the group.
        scope.steps.sort_by_key(|s| std::cmp::Reverse(s.from.len()));
        // 3. what is left over
        for (p, place) in olds.iter().filter(|(_, p)| !p.group) {
            let covered = scope.steps.iter().any(|s| inside(p, &s.from).is_some());
            if covered {
                continue;
            }
            scope
                .gone
                .push((p.clone(), holds_secret(self.f, place.ask.shape)));
            let said = dropped.iter().any(|d| inside(p, d).is_some());
            if !said && self.goal == Goal::Upgrade && place.ask.absent != Absent::Unasked {
                self.gap(&format!("{fa}{p}"), "left_over", Harm::Breaks, json!(null))
            }
        }
        // 4. a group as a whole: only an expression that yields all of it cares
        for (g, _) in olds.iter().filter(|(_, p)| p.group) {
            let under = |s: &&Step| inside(&s.from, g).is_some();
            let mut homes = scope
                .steps
                .iter()
                .filter(under)
                .map(|s| s.to.strip_suffix(&s.from[g.len()..]));
            let first = homes
                .next()
                .flatten()
                .filter(|h| !h.is_empty())
                .map(str::to_owned);
            let whole = first
                .filter(|h| homes.all(|x| x == Some(h)))
                .filter(|_| !scope.gone.iter().any(|(p, _)| inside(p, g).is_some()));
            let whole = whole.filter(|h| news.iter().any(|(p, x)| p == h && x.group));
            if whole.is_none() && self.goal == Goal::Upgrade {
                self.gap(
                    &format!("{fa}{g}"),
                    "group_is_split",
                    Harm::Computed,
                    json!(null),
                )
            }
            scope.groups.insert(g.clone(), whole);
        }
        let moved = scope
            .steps
            .iter()
            .any(|s| s.from != s.to || !s.table.is_empty());
        let (open, closed) = (self.f.node(f).rest, !self.t.node(t).rest);
        if open && !closed {
            self.c.open.insert((f, t));
        }
        // A forgotten rename whose old name went to somebody wider plans clean. It can only be
        // guessed: the place has another shape, and a newcomer has exactly its old one.
        if self.goal == Goal::Upgrade && self.moves.apart.is_empty() {
            let mut asked = vec![];
            for s in scope
                .steps
                .iter()
                .filter(|s| s.table.is_empty() && !said.contains_key(&s.to))
            {
                let was = self.f.print(s.old, &mut vec![]);
                if was == self.t.print(s.new, &mut vec![]) {
                    continue;
                }
                let newcomer = news.iter().find(|(p, n)| {
                    !source.contains_key(p)
                        && !n.group
                        && self.t.print(n.ask.shape, &mut vec![]) == was
                });
                asked.extend(newcomer.map(|(p, _)| (s.to.clone(), p.clone())))
            }
            for (to, now) in asked {
                self.gap(
                    &format!("{ta}{to}"),
                    "perhaps_renamed",
                    Harm::Meaning,
                    json!({"has_the_old_shape_now": format!("{ta}{now}")}),
                )
            }
        }
        if moved || !scope.gone.is_empty() || open && closed {
            self.c.changed.insert((f, t));
        }
        self.c.scopes.insert((f, t), scope.clone());
        // 5. a default that changes under a condition or a rule changes more than itself
        let mut read = BTreeSet::new();
        for n in &self.f.nodes {
            let fields = |c: &Check| c.args["fields"].as_array().cloned().unwrap_or_default();
            read.extend(
                n.checks
                    .iter()
                    .flat_map(fields)
                    .filter_map(|f| f.as_str().map(str::to_owned)),
            );
            if let Shape::Record(asks) = &n.shape {
                let mut r = vec![];
                asks.iter()
                    .flat_map(Slot::conds)
                    .for_each(|c| c.reads(&mut r));
                read.extend(r.into_iter().map(|r| r.path.clone()))
            }
        }
        for (from, to) in &follows {
            if read.contains(from) {
                self.gap(
                    &format!("{ta}{to}"),
                    "follow_decides",
                    Harm::Breaks,
                    json!(from),
                )
            }
        }
        // 6. the image
        let mut asks: BTreeMap<String, Vec<Slot>> = BTreeMap::new();
        for (p, place) in news.iter().rev() {
            let (parent, key) = p.rsplit_once('/').unwrap_or(("", p));
            let ask = if place.group && !scope.steps.iter().any(|s| s.to == *p) {
                let mut kids = asks.remove(p).unwrap_or_default();
                kids.reverse();
                let shape = self.out.nodes.len();
                self.out.nodes.push(Node::new(Shape::Record(kids)));
                Slot {
                    key: key.into(),
                    shape,
                    absent: Absent::Must,
                    when: None,
                }
            } else if let Some(s) = scope.steps.iter().find(|s| s.to == *p) {
                let Some(was) = old(&s.from) else { continue };
                let mut shape = self.node(s.old, s.new, scopes);
                let mut absent = was.ask.absent.clone();
                if was.group {
                    // Nobody wrote the group, and still it was there.
                    absent = Absent::Means(json!({}))
                }
                if !s.table.is_empty() {
                    let done = tabled(self.f, s.old, &s.table);
                    if done.is_none() {
                        self.gap(
                            &format!("{ta}{p}"),
                            "table_is_mixed",
                            Harm::Breaks,
                            json!(s.table),
                        )
                    }
                    let mut node = done.unwrap_or(Node::new(Shape::Open));
                    if let Shape::OneOf(arms) = &mut node.shape {
                        arms.iter_mut().for_each(|a| a.of = None)
                    }
                    node.outside = self.f.node(s.old).outside;
                    shape = self.out.nodes.len();
                    self.out.nodes.push(node);
                    for (i, (a, b)) in s.table.iter().enumerate() {
                        if s.table[..i].iter().any(|(x, y)| x == a && y != b) {
                            self.gap(
                                &format!("{ta}{p}"),
                                "one_to_many",
                                Harm::Meaning,
                                json!([a, "is more than", b]),
                            )
                        }
                    }
                    if let Absent::Means(v) = &mut absent {
                        *v = through(&s.table, v)
                    }
                } else if let Absent::Means(_) = absent {
                    self.defaults.push((shape, s.old, s.new))
                }
                if follows.iter().any(|(_, to)| to == p) && absent != Absent::Unasked {
                    absent = place.ask.absent.clone()
                }
                if let Absent::MustWhen(c) = &mut absent {
                    *c = self.condition(c, scopes)
                }
                let when = was.ask.when.as_ref().map(|c| self.condition(c, scopes));
                if when.as_ref().is_some_and(is_lost) {
                    self.c.lost.insert((f, s.from.clone()));
                }
                Slot {
                    key: key.into(),
                    shape,
                    absent,
                    when,
                }
            } else {
                if place.group {
                    continue;
                }
                let shape = self.layout(place.ask.shape, &mut BTreeMap::new());
                Slot {
                    key: key.into(),
                    shape,
                    absent: Absent::Unasked,
                    when: None,
                }
            };
            asks.entry(parent.into()).or_default().push(ask)
        }
        self.out.nodes[at].checks.retain_mut(|c| rewrite(c, &scope));
        let mut top = asks.remove("").unwrap_or_default();
        top.reverse();
        Shape::Record(top)
    }
    /// The same condition at the new addresses, or `Lost`.
    fn condition(&self, c: &Cond, scopes: &Pairs) -> Cond {
        let step = |r: &Read| {
            let pair = scopes.get(scopes.len().checked_sub(1 + r.up)?)?;
            let s = self
                .c
                .scopes
                .get(pair)?
                .steps
                .iter()
                .find(|s| s.from == r.path)?
                .clone();
            Some((
                Read {
                    up: r.up,
                    path: s.to.clone(),
                },
                s,
            ))
        };
        let all = |cs: &[Cond]| cs.iter().map(|c| self.condition(c, scopes)).collect();
        match c {
            Cond::Is(r, vs) => match step(r) {
                Some((r, s)) if s.table.is_empty() => {
                    let names = self.new_names(s.old, s.new);
                    let name = |v: &Value| {
                        let new = v.as_str().and_then(|v| names.get(v));
                        new.map(|n| json!(n)).unwrap_or(v.clone())
                    };
                    Cond::Is(r, vs.iter().map(name).collect())
                }
                Some((r, s)) => {
                    // Right only if the table keeps the two sides of the condition apart.
                    let Some(domain) = finite(self.f, s.old) else {
                        return Cond::Lost;
                    };
                    let all =
                        |v: &Value| outputs(&s.table, v).iter().map(key_of).collect::<Vec<_>>();
                    let yes: Vec<Value> = vs.iter().flat_map(all).collect();
                    let no = domain.iter().filter(|v| !vs.contains(v)).flat_map(all);
                    let mixed = no.into_iter().any(|v| yes.contains(&v));
                    if mixed { Cond::Lost } else { Cond::Is(r, yes) }
                }
                None => Cond::Lost,
            },
            Cond::Matches(r, re) => match step(r) {
                Some((r, s)) if s.table.is_empty() => Cond::Matches(r, re.clone()),
                _ => Cond::Lost,
            },
            Cond::Order(r, than, v) => match step(r) {
                Some((r, s)) if s.table.is_empty() => Cond::Order(r, *than, v.clone()),
                _ => Cond::Lost,
            },
            Cond::Given(r) => step(r).map_or(Cond::Lost, |(r, _)| Cond::Given(r)),
            Cond::Not(c) => Cond::Not(Box::new(self.condition(c, scopes))),
            Cond::All(cs) => Cond::All(all(cs)),
            Cond::Any(cs) => Cond::Any(all(cs)),
            Cond::Lost => Cond::Lost,
        }
    }
    fn unused(&mut self) {
        for t in &self.moves.takes {
            if !self.used.contains(&t.to) {
                let (at, from) = (t.to.clone(), json!(t.from));
                self.gap(&at, "no_such_place", Harm::Breaks, from)
            }
        }
        for m in &self.moves.tags {
            if !self.used.contains(&format!("{}={}", m.at, m.from)) {
                self.gap(&m.at, "no_such_option", Harm::Breaks, json!([m.from, m.to]))
            }
        }
        for d in &self.moves.drops {
            if !self.used.contains(&format!("-{d}")) {
                self.gap(d, "no_such_old_place", Harm::Breaks, json!("dropped"))
            }
        }
    }
}
fn is_lost(c: &Cond) -> bool {
    match c {
        Cond::Lost => true,
        Cond::Not(c) => is_lost(c),
        Cond::All(cs) | Cond::Any(cs) => cs.iter().any(is_lost),
        _ => false,
    }
}
/// `/a/b` seen from `/a` is `/b`; `None` if it does not lie there.
fn inside<'a>(path: &'a str, at: &str) -> Option<&'a str> {
    path.strip_prefix(at)
        .filter(|r| r.is_empty() || r.starts_with('/'))
}
fn rewrite(c: &mut Check, scope: &Scope) -> bool {
    let Some(fields) = c.args.get_mut("fields").and_then(Value::as_array_mut) else {
        return true;
    };
    fields.iter_mut().all(|f| {
        let step = scope
            .steps
            .iter()
            .find(|s| *f == *s.from && s.table.is_empty());
        step.map(|s| *f = json!(s.to)).is_some()
    })
}
fn through(table: &[(Value, Value)], v: &Value) -> Value {
    table
        .iter()
        .find(|(a, _)| a == v)
        .map_or(v, |(_, b)| b)
        .clone()
}
/// All spellings that a value can get. More than one: a table on its way back, where `kept` knows.
fn outputs(table: &[(Value, Value)], v: &Value) -> Vec<Value> {
    let all: Vec<_> = table
        .iter()
        .filter(|(a, _)| a == v)
        .map(|(_, b)| b.clone())
        .collect();
    if all.is_empty() { vec![v.clone()] } else { all }
}
/// What a condition sees of a value: the tag of an alternative.
fn key_of(v: &Value) -> Value {
    v.get("mode").unwrap_or(v).clone()
}
fn finite(f: &Form, at: At) -> Option<Vec<Value>> {
    match &f.node(at).shape {
        Shape::Bool => Some(vec![json!(false), json!(true)]),
        Shape::Choice(c) => Some(c.iter().map(|s| json!(s)).collect()),
        Shape::OneOf(arms) if arms.iter().all(|a| a.of.is_none()) => {
            Some(arms.iter().map(|a| json!({"mode": a.tag})).collect())
        }
        _ => None,
    }
}
/// The shape of the values after the table, or `None` if they are of two kinds.
fn tabled(f: &Form, at: At, table: &[(Value, Value)]) -> Option<Node> {
    let mut all: Vec<Value> = table.iter().map(|(_, b)| b.clone()).collect();
    match finite(f, at) {
        Some(d) => all = d.iter().flat_map(|v| outputs(table, v)).collect(),
        None if f.node(at).shape == Shape::Text && all.iter().all(Value::is_string) => {
            return Some(Node::new(Shape::Text));
        }
        None => return None,
    }
    let texts = |all: &[Value]| -> Vec<String> {
        let mut s: Vec<_> = all
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect();
        s.sort();
        s.dedup();
        s
    };
    if all.iter().all(Value::is_string) {
        return Some(Node::new(Shape::Choice(texts(&all))));
    }
    if all.iter().all(Value::is_boolean) {
        return Some(Node::new(Shape::Bool));
    }
    let tags: Option<Vec<Value>> = all
        .iter()
        .map(|v| {
            v.get("mode")
                .filter(|_| v.as_object().is_some_and(|o| o.len() == 1))
                .cloned()
        })
        .collect();
    let arms = texts(&tags?)
        .into_iter()
        .map(|tag| Arm { tag, of: None })
        .collect();
    Some(Node::new(Shape::OneOf(arms)))
}
pub(crate) fn holds(f: &Form, at: At, want: &dyn Fn(&Shape) -> bool) -> bool {
    fn go(f: &Form, at: At, want: &dyn Fn(&Shape) -> bool, seen: &mut BTreeSet<At>) -> bool {
        let s = &f.node(at).shape;
        want(s)
            || seen.insert(at)
                && s.kids().iter().any(|i| go(f, *i, want, seen))
    }
    go(f, at, want, &mut BTreeSet::new())
}
fn holds_secret(f: &Form, at: At) -> bool {
    holds(f, at, &Shape::is_secret)
}

// ---------- carry: the documents ----------
impl Carry {
    /// `changed` also means: something below is changed.
    fn spread(&mut self) {
        for (pair, s) in &self.scopes {
            let kids = s.steps.iter().map(|s| (s.to.clone(), s.old, s.new));
            self.children.entry(*pair).or_default().extend(kids)
        }
        loop {
            let up = |(p, kids): (&(At, At), &Vec<(String, At, At)>)| {
                let hit = !self.changed.contains(p)
                    && kids
                        .iter()
                        .any(|(_, a, b)| self.changed.contains(&(*a, *b)));
                hit.then_some(*p)
            };
            let more: Vec<_> = self.children.iter().filter_map(up).collect();
            if more.is_empty() {
                return;
            }
            self.changed.extend(more)
        }
    }
    fn speak(&self, s: &mut Source, at: &str) {
        if s.is_computed() && s.speaks.is_none() {
            s.speaks = Some(Speaks {
                form: self.from_id.clone(),
                at: at.into(),
            })
        }
    }
    /// An expression that yields a list or a record answers with everything that lies in it: old
    /// defaults, old conditions, old keys. So it always says which form it speaks.
    fn speak_structures(&self, at: At, t: &mut Tree) {
        match (&self.from.node(at).shape, t) {
            (
                Shape::List(_) | Shape::Map(_) | Shape::Record(_) | Shape::OneOf(_),
                Tree::From(s),
            ) => self.speak(
                s,
                self.address
                    .get(&at)
                    .map(String::as_str)
                    .unwrap_or_default(),
            ),
            (Shape::List(i), Tree::List(l)) => {
                l.iter_mut().for_each(|t| self.speak_structures(*i, t))
            }
            (Shape::Map(i), Tree::Object(o)) => {
                o.values_mut().for_each(|t| self.speak_structures(*i, t))
            }
            (Shape::Record(asks), Tree::Object(o)) => {
                for a in asks {
                    if let Some(t) = o.get_mut(&a.key) {
                        self.speak_structures(a.shape, t)
                    }
                }
            }
            (Shape::OneOf(arms), Tree::Object(o)) => {
                let mode = o.get("mode").map(Tree::json).unwrap_or_default();
                let of = arms
                    .iter()
                    .find(|a| mode == a.tag.as_str())
                    .and_then(|a| a.of);
                if let (Some(of), Some(t)) = (of, o.get_mut("value")) {
                    self.speak_structures(of, t)
                }
            }
            _ => {}
        }
    }
    /// `path`: where the document is now; `at`: its address in the old form.
    fn node(
        &self,
        f: At,
        t: At,
        doc: Tree,
        path: &str,
        new: &str,
        kept: &RefCell<Vec<Kept>>,
    ) -> Result<Tree, String> {
        if !self.changed.contains(&(f, t)) {
            return Ok(doc);
        }
        let address = self.address.get(&f).map(String::as_str).unwrap_or_default();
        let kid = |k: &str| {
            self.children
                .get(&(f, t))?
                .iter()
                .find(|(x, ..)| x == k)
                .map(|(_, a, b)| (*a, *b))
        };
        let shape = &self.from.node(f).shape;
        Ok(match (shape, doc) {
            (_, Tree::From(mut s)) => {
                self.speak(&mut s, address);
                Tree::From(s)
            }
            (Shape::List(_), Tree::List(l)) => {
                let Some((a, b)) = kid("*") else {
                    return Ok(Tree::List(l));
                };
                let rows = l.into_iter().enumerate();
                Tree::List(
                    rows.map(|(i, d)| {
                        self.node(a, b, d, &format!("{path}/{i}"), &format!("{new}/{i}"), kept)
                    })
                    .collect::<Result<_, _>>()?,
                )
            }
            (Shape::Map(_), Tree::Object(o)) => {
                let Some((a, b)) = kid("*") else {
                    return Ok(Tree::Object(o));
                };
                let rows = o.into_iter().map(|(k, d)| {
                    let (p, n) = (format!("{path}/{}", esc(&k)), format!("{new}/{}", esc(&k)));
                    Ok((k, self.node(a, b, d, &p, &n, kept)?))
                });
                Tree::Object(rows.collect::<Result<_, String>>()?)
            }
            (Shape::Choice(_), d @ Tree::Leaf(_)) => Tree::Leaf(self.rename((f, t), d.json())),
            (Shape::OneOf(arms), Tree::Object(mut o)) => {
                let Some(Tree::Leaf(mode)) = o.get("mode").cloned() else {
                    // The mode is computed: the result can be renamed, the content only waits.
                    if let Some(Tree::From(s)) = o.get_mut("mode") {
                        self.speak(s, &format!("{address}/mode"))
                    }
                    let below = self.children.get(&(f, t)).into_iter().flatten();
                    if below
                        .clone()
                        .any(|(_, a, b)| self.changed.contains(&(*a, *b)))
                    {
                        return Err(format!(
                            "{path}: its alternative is computed and its content has moved"
                        ));
                    }
                    return Ok(Tree::Object(o));
                };
                let arm = arms.iter().find(|a| mode == a.tag.as_str());
                if let (Some((a, b)), Some(d)) = (arm.and_then(|a| kid(&a.tag)), o.remove("value"))
                {
                    let d = self.node(
                        a,
                        b,
                        d,
                        &format!("{path}/value"),
                        &format!("{new}/value"),
                        kept,
                    )?;
                    o.insert("value".into(), d);
                }
                o.insert("mode".into(), Tree::Leaf(self.rename((f, t), mode)));
                Tree::Object(o)
            }
            (Shape::Record(_), d @ Tree::Object(_)) => self.scope(f, t, d, path, new, kept)?,
            (_, d) => d,
        })
    }
    fn rename(&self, pair: (At, At), v: Value) -> Value {
        let new = self.tags.get(&pair).and_then(|n| n.get(v.as_str()?));
        new.map(|n| json!(n)).unwrap_or(v)
    }
    fn scope(
        &self,
        f: At,
        t: At,
        mut doc: Tree,
        path: &str,
        new_path: &str,
        kept: &RefCell<Vec<Kept>>,
    ) -> Result<Tree, String> {
        let Some(scope) = self.scopes.get(&(f, t)) else {
            return Ok(doc);
        };
        let base = self.address.get(&f).map(String::as_str).unwrap_or_default();
        let mut new = Tree::object();
        for (g, home) in &scope.groups {
            if let Some(Tree::From(_)) = doc.at(g) {
                let Some(home) = home else {
                    return Err(format!("{path}{g}: a computed group has been split"));
                };
                if let Some(Tree::From(mut s)) = doc.cut(g) {
                    self.speak(&mut s, &format!("{base}{g}"));
                    new.put(home, Tree::From(s));
                }
            }
        }
        for s in &scope.steps {
            let Some(d) = doc.cut(&s.from).filter(|d| !d.is_null()) else {
                continue;
            };
            let (old_at, new_at) = (format!("{path}{}", s.from), format!("{new_path}{}", s.to));
            let d = match d {
                Tree::From(mut src) if !s.table.is_empty() => {
                    self.speak(&mut src, &format!("{base}{}", s.from));
                    Tree::From(src)
                }
                d if s.table.is_empty() => self.node(s.old, s.new, d, &old_at, &new_at, kept)?,
                d => {
                    let v = d.json();
                    // On the way back a spelling that stood for several: the kept one, if any.
                    let back = kept.borrow().iter().position(|k| {
                        k.form == self.to_id && k.path == new_at && k.became.as_ref() == Some(&v)
                    });
                    match back {
                        Some(i) => kept.borrow_mut().remove(i).value.into(),
                        None => {
                            let to = through(&s.table, &v);
                            if s.table.iter().filter(|(_, b)| *b == to).count() > 1 {
                                keep(
                                    kept,
                                    &self.from_id,
                                    &old_at,
                                    "merged",
                                    v.into(),
                                    Some(to.clone()),
                                )
                            }
                            to.into()
                        }
                    }
                }
            };
            new.put(&s.to, d);
        }
        for (p, _) in &scope.gone {
            if let Some(d) = doc.cut(p).filter(|d| !d.is_null()) {
                keep(
                    kept,
                    &self.from_id,
                    &format!("{path}{p}"),
                    "no place",
                    d,
                    None,
                )
            }
        }
        if let (true, Tree::Object(left)) = (self.from.node(f).rest, doc) {
            let named = |k: &str| matches!(&self.from.node(f).shape, Shape::Record(a) if a.iter().any(|a| a.key == k));
            for (k, d) in left.into_iter().filter(|(k, _)| !named(k)) {
                let at = format!("/{}", esc(&k));
                if self.open.contains(&(f, t)) && new.at(&at).is_none() {
                    new.put(&at, d);
                } else {
                    keep(
                        kept,
                        &self.from_id,
                        &format!("{path}{at}"),
                        "no place",
                        d,
                        None,
                    )
                }
            }
        }
        Ok(new)
    }
    /// What an earlier move had to keep comes back to the form it came from.
    fn restore(&self, doc: &mut Tree, kept: &RefCell<Vec<Kept>>) {
        kept.borrow_mut().retain(|k| {
            let ours = k.form == self.to_id && k.became.is_none() && k.why != "secret, erased";
            if !ours || doc.at(&k.path).is_some_and(|d| !d.is_null()) {
                return true;
            }
            match Tree::read(k.value.clone(), k.sources.clone()) {
                Ok(t) => !doc.put(&k.path, t),
                Err(_) => true,
            }
        })
    }
    /// The same walk for one value that arrives late: down by address, then the value itself.
    fn late(&self, f: At, t: At, at: &str, v: Tree) -> Result<(Tree, String), String> {
        let kept = RefCell::new(vec![]);
        if at.is_empty() {
            return Ok((self.node(f, t, v, "", "", &kept)?, String::new()));
        }
        let lost = || format!("the result was written for `{at}`, which is gone");
        if let Some(scope) = self.scopes.get(&(f, t)) {
            if let Some(home) = scope.groups.get(at) {
                let home = home.clone().ok_or_else(lost)?;
                let mut doc = Tree::object();
                doc.put(at, v);
                let mut new = self.scope(f, t, doc, "", "", &kept)?;
                return Ok((new.cut(&home).unwrap_or(Tree::Leaf(Value::Null)), home));
            }
            let step = scope
                .steps
                .iter()
                .find_map(|s| Some((s, inside(at, &s.from)?)));
            let (s, rest) = step.ok_or_else(lost)?;
            if rest.is_empty() && !s.table.is_empty() {
                return Ok((through(&s.table, &v.json()).into(), s.to.clone()));
            }
            let (v, below) = self.late(s.old, s.new, rest, v)?;
            return Ok((v, format!("{}{below}", s.to)));
        }
        if at == "/mode" && matches!(self.from.node(f).shape, Shape::OneOf(_)) {
            return Ok((self.rename((f, t), v.json()).into(), at.into()));
        }
        let end = at[1..].find('/').map_or(at.len(), |i| i + 1);
        let kids = self.children.get(&(f, t));
        match kids.and_then(|k| k.iter().find(|(k, ..)| *k == at[1..end])) {
            Some((k, a, b)) => {
                let (v, below) = self.late(*a, *b, &at[end..], v)?;
                let k = self.rename((f, t), json!(k));
                Ok((v, format!("/{}{below}", k.as_str().unwrap_or_default())))
            }
            None => Ok((v, at.into())),
        }
    }
}

// ---------- fit: is the image inside `to`? ----------
struct Fitting<'a> {
    i: &'a Form,
    t: &'a Form,
    ta: BTreeMap<At, String>,
    kinds: &'a Kinds,
    goal: Goal,
    seen: BTreeSet<(At, At)>,
    steady: BTreeSet<(At, String)>,
    gaps: Vec<Gap>,
}
impl Fitting<'_> {
    fn gap(&mut self, at: &str, code: &'static str, harm: Harm, what: Value) {
        if self.goal == Goal::Connect && harm == Harm::Meaning {
            return;
        }
        self.gaps.push(Gap {
            at: at.into(),
            code,
            harm,
            what,
            why: None,
        })
    }
    fn node(&mut self, i: At, t: At, at: &str, scopes: &mut Pairs) {
        // Forms that come back to themselves: a pair that is being looked at is not looked at twice.
        if !self.seen.insert((i, t)) {
            return;
        }
        let at = self.ta.get(&t).cloned().unwrap_or(at.into());
        let (a, b) = (self.i.node(i).clone(), self.t.node(t).clone());
        let kinds = json!({"was": plain_name(&a.shape), "is": plain_name(&b.shape)});
        if !matches!(a.shape, Shape::Use(_) | Shape::Record(_)) && b.outside > a.outside {
            if a.outside == Outside::Anything {
                self.gap(&at, "no_expression_any_more", Harm::Computed, json!(null))
            }
            if b.outside == Outside::Nothing {
                self.gap(&at, "no_data_any_more", Harm::Computed, json!(null))
            }
        }
        match (&a.shape, &b.shape) {
            (_, Shape::Open) => {
                if holds(self.i, i, &|s| matches!(s, Shape::Secret | Shape::Use(_))) {
                    self.gap(&at, "secret_would_show", Harm::Breaks, kinds)
                }
            }
            (Shape::Text, Shape::Text | Shape::Secret)
            | (Shape::Choice(_), Shape::Text)
            | (Shape::Secret, Shape::Secret)
            | (Shape::Int, Shape::Int | Shape::Number)
            | (Shape::Number, Shape::Number)
            | (Shape::Cells, Shape::Cells)
            | (Shape::Bool, Shape::Bool) => {}
            (Shape::Secret, _) => {
                self.gap(&at, "secret_would_show", Harm::Breaks, kinds);
                return;
            }
            (Shape::Use(x), Shape::Use(y)) if x == y => {}
            (Shape::Choice(x), Shape::Choice(y)) => {
                let gone: Vec<_> = x.iter().filter(|o| !y.contains(o)).collect();
                if !gone.is_empty() {
                    self.gap(&at, "option_gone", Harm::Breaks, json!(gone))
                }
            }
            (Shape::List(x), Shape::List(y)) | (Shape::Map(x), Shape::Map(y)) => {
                self.node(*x, *y, &format!("{at}/*"), scopes)
            }
            (Shape::OneOf(x), Shape::OneOf(y)) => {
                for arm in x {
                    let p = format!("{at}/{}", arm.tag);
                    match (y.iter().find(|n| n.tag == arm.tag).map(|n| n.of), arm.of) {
                        (None, _) => self.gap(&at, "option_gone", Harm::Breaks, json!([arm.tag])),
                        (Some(None), None) => {}
                        (Some(None), Some(_)) => {
                            self.gap(&p, "content_gone", Harm::Meaning, json!(null))
                        }
                        (Some(Some(new)), None) => {
                            let empty = match &self.t.node(new).shape {
                                Shape::Record(_) => {
                                    self.t.places(new).iter().all(|(_, p)| {
                                        p.group
                                            || p.ask.when.is_none()
                                                && matches!(
                                                    p.ask.absent,
                                                    Absent::Nothing | Absent::Means(_)
                                                )
                                    }) && self.t.node(new).checks.is_empty()
                                }
                                _ => false,
                            };
                            if !empty {
                                self.gap(&p, "no_answer", Harm::Breaks, json!(null))
                            }
                        }
                        (Some(Some(new)), Some(old)) => {
                            self.blank(old, new, true, &p);
                            self.node(old, new, &p, scopes)
                        }
                    }
                }
            }
            (Shape::Record(_), Shape::Record(_)) => {
                scopes.push((i, t));
                self.scope(i, t, &at, scopes);
                scopes.pop();
            }
            _ => {
                self.gap(&at, "other_kind", Harm::Breaks, kinds);
                return;
            }
        }
        self.limits(i, t, &a, &b, &at)
    }
    fn limits(&mut self, i: At, t: At, a: &Node, b: &Node, at: &str) {
        let domain = finite(self.i, i).filter(|_| matches!(a.shape, Shape::Choice(_)));
        for c in b.checks.iter().filter(|c| c.id != crate::kinds::GIVEN_FOR) {
            let of_this_name = || a.checks.iter().filter(|o| o.id == c.id && o.rev == c.rev);
            let same = of_this_name().find(|o| *o == c);
            let fits = || {
                of_this_name().find(|o| {
                    self.kinds
                        .of(c)
                        .is_some_and(|k| k.compare(&o.args, &c.args) == Fit::Fits)
                })
            };
            // `None` also for the same name with another revision: that is another check.
            let old = same.or_else(fits).or_else(|| of_this_name().next());
            if old == Some(c) && self.reads_steady(i, t, &b.shape, c) {
                continue;
            }
            let Some(kind) = self.kinds.of(c) else {
                self.gap(
                    at,
                    "cannot_say",
                    Harm::Breaks,
                    json!({"needs": c.id, "rev": c.rev}),
                );
                continue;
            };
            let known = domain.as_ref().filter(|_| c.args.get("fields").is_none());
            let fit = match (known, old) {
                (Some(d), _) => match d.iter().find(|v| !crate::kinds::says_yes(kind, &c.args, v)) {
                    Some(v) => Fit::Narrower(Some(v.clone())),
                    None => Fit::Fits,
                },
                (_, Some(o)) => match kind.compare(&o.args, &c.args) {
                    Fit::Fits if !self.reads_steady(i, t, &b.shape, c) => Fit::CannotSay,
                    f => f,
                },
                (_, None) => Fit::Narrower(None),
            };
            let what = |v: Value| json!({"limit": c.id, "was": old.map(|o| &o.args), "is": c.args, "falls_out": v});
            match fit {
                Fit::Fits => {}
                Fit::Narrower(v) => self.gap(at, "tighter", Harm::Breaks, what(json!(v))),
                Fit::CannotSay => self.gap(at, "cannot_say", Harm::Breaks, what(json!(null))),
            }
        }
    }
    /// A rule that did not change can still see other values than before.
    fn reads_steady(&self, i: At, t: At, shape: &Shape, c: &Check) -> bool {
        let row = |form: &Form, at: At| match (&form.node(at).shape, shape) {
            (Shape::List(i), Shape::List(_)) => *i,
            _ => at,
        };
        let (was, scope) = (row(self.i, i), row(self.t, t));
        // What silence means decides whether something is `given`; only an order of values and
        // the sameness of rows do not ask that.
        let silence = |form: &Form, at: At, f: &str| {
            let places = form.places(at);
            let slot = places.iter().find(|(p, _)| p == f)?.1.ask;
            Some(slot.absent.clone()).filter(|a| matches!(a, Absent::Means(_)))
        };
        if !["ordered", "unique_by"].contains(&c.id.as_str())
            && crate::kinds::names(&c.args)
                .iter()
                .any(|f| silence(self.i, was, f) != silence(self.t, scope, f))
        {
            return false;
        }
        let fields = c.args["fields"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str);
        fields
            .into_iter()
            .all(|f| self.steady.contains(&(scope, f.to_owned())))
    }
    fn scope(&mut self, i: At, t: At, at: &str, scopes: &mut Pairs) {
        let (olds, news) = (self.i.places(i), self.t.places(t));
        let asked = |p: &Place<'_>| p.ask.absent != Absent::Unasked;
        let find = |p: &str| {
            olds.iter()
                .find(|(q, _)| q == p)
                .map(|(_, p)| *p)
                .filter(asked)
        };
        // Conditions first: whether a place is asked decides everything else about it.
        for _ in 0..news.len() {
            let before = self.steady.len();
            for (p, n) in &news {
                let same = match find(p) {
                    Some(o) => {
                        o.group == n.group
                            && self.way(&asked_when(o.ask), &asked_when(n.ask), scopes) == Way::Same
                            && !(o.ask.absent.silent() && !n.ask.absent.silent())
                            && n.ask
                                .when
                                .as_ref()
                                .is_none_or(|c| self.steady_condition(c, scopes))
                    }
                    None => false,
                };
                if same {
                    self.steady.insert((t, p.clone()));
                }
            }
            if self.steady.len() == before {
                break;
            }
        }
        for (p, n) in &news {
            let here = format!("{at}{p}");
            let conditional = n.ask.when.is_some();
            if n.group {
                match find(p) {
                    Some(o) if !o.group => {
                        self.gap(&here, "other_kind", Harm::Breaks, json!({"is": "group"}));
                    }
                    _ => {}
                }
                continue;
            }
            let Some(o) = find(p) else {
                if self.i.node(i).rest && p.matches('/').count() == 1 {
                    // An open record may have it, and then anything may stand there.
                    let must = asks(n.ask);
                    self.gap(&here, "perhaps_there", Harm::Breaks, json!({"must": must}))
                } else if asks(n.ask) {
                    self.gap(
                        &here,
                        "no_answer",
                        Harm::Breaks,
                        json!({"conditional": conditional}),
                    )
                }
                continue;
            };
            let steady =
                self.steady.contains(&(t, p.clone())) || o.ask.when == n.ask.when && !conditional;
            if !steady && o.ask.when.is_some() {
                // While the old condition waits for an expression, nobody knows if the value counted.
                self.gap(
                    &here,
                    "condition_may_be_computed",
                    Harm::Computed,
                    json!(null),
                )
            }
            // Whenever an answer is owed now, it must have been owed (or written down) before.
            let owed = match (duty(o.ask), duty(n.ask)) {
                _ if matches!(n.ask.absent, Absent::Means(_)) => true,
                (_, None) => true,
                (None, Some(_)) => false,
                (Some(was), Some(is)) => {
                    steady && o.ask.absent == n.ask.absent && !matches!(n.ask.absent, Absent::MustWhen(_))
                        || self.steady_condition(&is, scopes)
                            && self.way(&was, &is, scopes) != Way::Other
                }
            };
            if !owed {
                let why = if o.ask.absent.silent() { "optional" } else { "asked under another condition" };
                self.gap(&here, "no_answer", Harm::Breaks, json!({"was": why}))
            }
            if !steady && owed {
                self.gap(
                    &here,
                    "other_condition",
                    Harm::Meaning,
                    json!({"was": o.ask.when, "is": n.ask.when}),
                )
            }
            if asks(n.ask) {
                self.blank(o.ask.shape, n.ask.shape, asks(o.ask), &here)
            }
            match (&o.ask.absent, &n.ask.absent) {
                (Absent::Nothing | Absent::MustWhen(_), Absent::Means(v)) => self.gap(
                    &here,
                    "absent_means_more",
                    Harm::Meaning,
                    json!({"was": null, "is": v}),
                ),
                (Absent::Means(v), new) if *new != o.ask.absent => {
                    // It will be written down, so it must be a right answer.
                    if let Err(r) = crate::check::alone(self.t, self.kinds, n.ask.shape, v.clone())
                    {
                        self.gap(
                            &here,
                            "old_default_is_wrong",
                            Harm::Breaks,
                            json!({"default": v, "why": r.lines()}),
                        )
                    }
                }
                _ => {}
            }
            self.node(o.ask.shape, n.ask.shape, &here, scopes)
        }
        if self.i.node(i).rest && !self.t.node(t).rest && self.goal == Goal::Upgrade {
            self.gap(at, "no_place_for_the_rest", Harm::Breaks, json!(null))
        }
        for (p, _) in olds.iter().filter(|(_, o)| !o.group && asked(o)) {
            if !news.iter().any(|(q, _)| inside(p, q).is_some()) && self.goal == Goal::Upgrade {
                self.gap(&format!("{at}{p}"), "left_over", Harm::Breaks, json!(null))
            }
        }
    }
    /// `""` was an answer and is none now. `owed`: the old place had to be answered too.
    fn blank(&mut self, i: At, t: At, owed: bool, at: &str) {
        let (a, b) = (self.i.node(i), self.t.node(t));
        let text = |n: &Node| matches!(n.shape, Shape::Text | Shape::Secret);
        if !text(b) || b.empty || owed && text(a) && !a.empty {
            return;
        }
        let takes = match &a.shape {
            Shape::Text => crate::check::alone(self.i, self.kinds, i, json!("")).is_ok(),
            Shape::Choice(c) => c.iter().any(String::is_empty),
            Shape::Secret => !a
                .checks
                .iter()
                .any(|c| c.id == "length" && c.args["min"].as_u64() > Some(0)),
            _ => false,
        };
        if takes {
            self.gap(at, "empty_is_no_answer", Harm::Breaks, json!(null))
        }
    }
    /// Two conditions, tried on every answer that a right document of the old form can have. A new
    /// option in the new form is no such answer, so naming it changes nothing for stored ones.
    fn way(&self, was: &Cond, is: &Cond, scopes: &Pairs) -> Way {
        if was == is {
            return Way::Same;
        }
        let mut reads = vec![];
        was.reads(&mut reads);
        is.reads(&mut reads);
        reads.sort();
        reads.dedup();
        let mut all: Vec<BTreeMap<&Read, Option<Value>>> = vec![BTreeMap::new()];
        for r in reads {
            let Some(domain) = self.answers(r, [was, is], scopes) else {
                return Way::Other;
            };
            if all.len() * domain.len() > 2048 {
                return Way::Other;
            }
            all = all
                .iter()
                .flat_map(|m| {
                    domain.iter().map(|v| {
                        let mut m = m.clone();
                        m.insert(r, v.clone());
                        m
                    })
                })
                .collect()
        }
        let mut way = Way::Same;
        for m in &all {
            match (decide(was, &Tried(m)), decide(is, &Tried(m))) {
                (Some(a), Some(b)) if a == b => {}
                (Some(true), Some(false)) => way = Way::Less,
                _ => return Way::Other,
            }
        }
        way
    }
    /// The answers that matter to these conditions; `None` in the list: no answer.
    fn answers(&self, r: &Read, by: [&Cond; 2], scopes: &Pairs) -> Option<Vec<Option<Value>>> {
        let pair = scopes.get(scopes.len().checked_sub(1 + r.up)?)?;
        let places = self.i.places(pair.0);
        let slot = places.iter().find(|(p, _)| *p == r.path)?.1.ask;
        let shape = &self.i.node(slot.shape).shape;
        let mut said = vec![];
        by.iter().for_each(|c| literals(c, r, &mut said));
        let mut all: Vec<Option<Value>> = match shape {
            Shape::Bool => vec![Some(json!(true)), Some(json!(false))],
            Shape::Choice(c) => c.iter().map(|c| Some(json!(c))).collect(),
            Shape::OneOf(a) => a.iter().map(|a| Some(json!(a.tag))).collect(),
            _ if by.iter().any(|c| matches_on(c, r)) => return None,
            Shape::Int | Shape::Number => {
                let near = said.iter().filter_map(|v| v.as_f64()).filter(|f| f.abs() < 1e12);
                near.flat_map(|f| [f - 0.5, f, f + 0.5]).map(|f| Some(json!(f))).collect()
            }
            _ if said.iter().any(|v| !v.is_string()) => return None,
            _ => said
                .into_iter()
                .chain([json!("\u{1}another answer")])
                .map(Some)
                .collect(),
        };
        if all.is_empty() {
            all.push(Some(json!(0)))
        }
        if slot.absent.silent() || slot.when.is_some() {
            all.push(None)
        }
        Some(all)
    }
    fn steady_condition(&self, c: &Cond, scopes: &Pairs) -> bool {
        let mut reads = vec![];
        c.reads(&mut reads);
        *c != Cond::Lost
            && reads.iter().all(|r| {
                let scope = scopes.len().checked_sub(1 + r.up).map(|n| scopes[n].1);
                scope.is_some_and(|s| self.steady.contains(&(s, r.path.clone())))
            })
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Way {
    Same,
    /// Where the new one holds, the old one did too.
    Less,
    Other,
}
fn asks(s: &Slot) -> bool {
    matches!(s.absent, Absent::Must | Absent::MustWhen(_))
}
fn always() -> Cond {
    Cond::All(vec![])
}
fn asked_when(s: &Slot) -> Cond {
    s.when.clone().unwrap_or_else(always)
}
/// When does this place have an answer for certain?
fn duty(s: &Slot) -> Option<Cond> {
    match &s.absent {
        Absent::Must | Absent::Means(_) => Some(asked_when(s)),
        Absent::MustWhen(c) => Some(match &s.when {
            Some(w) => Cond::All(vec![w.clone(), c.clone()]),
            None => c.clone(),
        }),
        Absent::Nothing | Absent::Unasked => None,
    }
}
struct Tried<'a>(&'a BTreeMap<&'a Read, Option<Value>>);
impl Reader for Tried<'_> {
    fn read(&self, r: &Read) -> Seen {
        match self.0.get(r) {
            Some(Some(v)) => Seen::Is(v.clone()),
            Some(None) => Seen::Absent,
            None => Seen::Unknown,
        }
    }
    fn rank(&self, _: &Read, v: &Value) -> Option<crate::Rank> {
        crate::kinds::number(v)
    }
}
fn literals(c: &Cond, r: &Read, out: &mut Vec<Value>) {
    match c {
        Cond::Is(x, vs) if x == r => out.extend(vs.iter().cloned()),
        Cond::Order(x, _, v) if x == r => out.push(v.clone()),
        Cond::Not(c) => literals(c, r, out),
        Cond::All(cs) | Cond::Any(cs) => cs.iter().for_each(|c| literals(c, r, out)),
        _ => {}
    }
}
fn matches_on(c: &Cond, r: &Read) -> bool {
    match c {
        Cond::Matches(x, _) => x == r,
        Cond::Not(c) => matches_on(c, r),
        Cond::All(cs) | Cond::Any(cs) => cs.iter().any(|c| matches_on(c, r)),
        _ => false,
    }
}
