//! The law of `plan`, tried on forms that nobody wrote. `cargo test -p nebula-form law`.
//!
//! A model of a form with an identity for every field is changed at random; the identities give the
//! moves, sometimes with a mistake of the author on purpose. Then: no gap => every document goes
//! over right, says the same, and loses nothing. The oracle uses the identities, not the plan.
use crate::*;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

pub struct Rng(pub(crate) u64);
impl Rng {
    pub(crate) fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545F4914F6CDD1D) >> 16
    }
    pub(crate) fn below(&mut self, n: usize) -> usize {
        self.next() as usize % n.max(1)
    }
    pub(crate) fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }
}
#[derive(Clone, Debug)]
pub(crate) enum G {
    Text,
    Int(i64, i64),
    Bool,
    Choice(Vec<String>),
    Open,
    Secret,
    List(Box<G>, Option<u32>),
    Map(Box<G>),
    Rec(Vec<F>),
    One(Vec<(u32, String, Option<G>)>),
    /// Back to the nearest alternative above.
    Up,
}
#[derive(Clone, Debug)]
pub(crate) struct F {
    pub(crate) uid: u32,
    pub(crate) key: String,
    pub(crate) g: G,
    pub(crate) absent: Absent,
    pub(crate) when: Option<(u32, Value)>,
    pub(crate) table: Vec<(Value, Value)>,
    pub(crate) follow: bool,
    pub(crate) option: Option<(String, String)>,
    /// Not below this field (`ordered`).
    pub(crate) above: Option<u32>,
}
impl F {
    /// A record that takes other keys too.
    pub(crate) fn rest(&self) -> bool {
        fn secret(g: &G) -> bool {
            match g {
                G::Secret | G::Up => true,
                G::List(g, _) | G::Map(g) => secret(g),
                G::Rec(f) => f.iter().any(|f| secret(&f.g)),
                G::One(a) => a.iter().filter_map(|a| a.2.as_ref()).any(secret),
                _ => false,
            }
        }
        self.uid % 5 == 0 && matches!(self.g, G::Rec(_)) && !secret(&self.g)
    }
}
pub(crate) struct Gen {
    pub(crate) r: Rng,
    pub(crate) uid: u32,
}
const KEYS: [&str; 7] = ["a", "b", "c", "d", "e", "f", "g"];
impl Gen {
    fn id(&mut self) -> u32 {
        self.uid += 1;
        self.uid
    }
    fn g(&mut self, depth: usize, in_one: bool) -> G {
        match self.r.below(if depth == 0 { 7 } else { 12 }) {
            0 | 1 => G::Text,
            2 => G::Int(0, 10),
            3 => G::Bool,
            4 => G::Choice(vec!["x".into(), "y".into(), "z".into()]),
            5 => G::Open,
            6 if in_one && depth < 2 => G::Up,
            6 => G::Secret,
            7 | 8 => {
                let g = if self.r.one_in(3) {
                    self.g(depth - 1, in_one)
                } else {
                    G::Rec(self.fields(depth - 1, in_one))
                };
                let by = match &g {
                    G::Rec(f) => f
                        .iter()
                        .find(|f| matches!(f.g, G::Text) && f.when.is_none())
                        .map(|f| f.uid),
                    _ => None,
                };
                G::List(Box::new(g), by.filter(|_| self.r.one_in(2)))
            }
            9 => G::Map(Box::new(self.g(depth - 1, in_one))),
            10 => G::Rec(self.fields(depth - 1, in_one)),
            _ => {
                let mut arms = vec![(self.id(), "none".to_owned(), None)];
                for tag in ["p", "q"] {
                    arms.push((
                        self.id(),
                        tag.into(),
                        Some(G::Rec(self.fields(depth - 1, true))),
                    ))
                }
                G::One(arms)
            }
        }
    }
    pub(crate) fn fields(&mut self, depth: usize, in_one: bool) -> Vec<F> {
        let mut out: Vec<F> = vec![];
        for key in KEYS.iter().take(1 + self.r.below(4)) {
            let g = self.g(depth, in_one);
            let f = self.field(key, g, &out);
            out.push(f)
        }
        out
    }
    fn field(&mut self, key: &str, g: G, before: &[F]) -> F {
        let mut absent = match (&g, self.r.below(3)) {
            (G::Rec(_), 0) => Absent::Nothing,
            (G::Rec(_), _) => Absent::Must,
            (_, 0) => Absent::Must,
            (G::Secret | G::Up, _) | (_, 1) => Absent::Nothing,
            _ => self.default(&g).map_or(Absent::Nothing, Absent::Means),
        };
        let mut when = None;
        if self.r.one_in(3)
            && let Some(d) = before
                .iter()
                .find(|f| matches!(f.g, G::Bool | G::Choice(_) | G::Int(..)))
        {
            let v = match d.g {
                G::Bool => json!(true),
                G::Int(..) => json!(5),
                _ => json!("x"),
            };
            when = Some((d.uid, v));
            if matches!(g, G::Rec(_)) && absent == Absent::Must {
                absent = Absent::Nothing
            }
        }
        let ints = before
            .iter()
            .rfind(|f| matches!(f.g, G::Int(..)) && f.when.is_none());
        let above = ints
            .filter(|_| when.is_none() && matches!(g, G::Int(..)) && self.r.one_in(2))
            .map(|f| f.uid);
        F {
            above,
            uid: self.id(),
            key: key.into(),
            g,
            absent,
            when,
            table: vec![],
            follow: false,
            option: None,
        }
    }
    fn default(&mut self, g: &G) -> Option<Value> {
        Some(match g {
            G::Text => json!(["", "dflt"][self.r.below(2)]),
            G::Int(a, b) => json!(a + self.r.below((b - a + 1) as usize) as i64),
            G::Bool => json!(self.r.one_in(2)),
            G::Choice(c) => json!(c[self.r.below(c.len())]),
            G::List(..) => json!([]),
            G::Map(_) => json!({}),
            G::One(arms) => json!({"mode": arms.iter().find(|a| a.2.is_none())?.1}),
            _ => return None,
        })
    }

    // ---- what an author does in a release ----
    pub(crate) fn change(&mut self, fields: &mut Vec<F>, depth: usize) {
        if fields.is_empty() {
            return;
        }
        let i = self.r.below(fields.len());
        if depth > 0 && self.r.one_in(2) {
            let mut g = std::mem::replace(&mut fields[i].g, G::Text);
            let tags = |g: &G| {
                if let G::One(a) = g {
                    a.iter().map(|a| a.1.clone()).collect()
                } else {
                    vec![]
                }
            };
            let old = tags(&g);
            self.inside(&mut g, depth - 1);
            for (old, new) in old.into_iter().zip(tags(&g)).filter(|(a, b)| a != b) {
                if fields[i].absent == Absent::Means(json!({"mode": old})) {
                    fields[i].absent = Absent::Means(json!({"mode": new}))
                }
            }
            fields[i].g = g;
            return;
        }
        let used: Vec<String> = fields.iter().map(|f| f.key.clone()).collect();
        let free = KEYS
            .iter()
            .find(|k| !used.contains(&(**k).to_owned()))
            .map(|k| (*k).to_owned());
        match self.r.below(14) {
            // rename; half of the time somebody new takes the old name
            0..=2 => {
                let Some(new) = free else { return };
                let old = std::mem::replace(&mut fields[i].key, new);
                if self.r.one_in(2) {
                    let g = self.g(0, false);
                    let f = self.field(&old, g, &[]);
                    fields.push(f)
                }
            }
            // two fields change names
            3 if i > 0 => {
                let k = fields[0].key.clone();
                fields[0].key = std::mem::replace(&mut fields[i].key, k)
            }
            // move into a new group
            4 | 5 => {
                let Some(key) = free else { return };
                let f = fields.remove(i);
                let uid = self.id();
                fields.push(F {
                    above: None,
                    uid,
                    key,
                    g: G::Rec(vec![f]),
                    absent: Absent::Must,
                    when: None,
                    table: vec![],
                    follow: false,
                    option: None,
                })
            }
            6 => {
                fields.remove(i);
            }
            7 => {
                let Some(key) = free else { return };
                let g = self.g(0, false);
                let f = self.field(&key, g, fields);
                fields.push(f)
            }
            8 => {
                if let Some(v) = self.default(&fields[i].g)
                    && fields[i].absent != Absent::Must
                {
                    fields[i].absent = Absent::Means(v);
                    fields[i].follow = self.r.one_in(4)
                }
            }
            9 => {
                if let G::Int(a, b) = &mut fields[i].g {
                    if self.r.one_in(2) {
                        *b = 5
                    } else {
                        (*a, *b) = (-5, 20)
                    }
                    if let Absent::Means(v) = &fields[i].absent
                        && v.as_i64().is_none_or(|v| v > 5)
                    {
                        fields[i].absent = Absent::Nothing
                    }
                }
            }
            // an option gets another name, and everybody who speaks of it says it
            13 => {
                let G::Choice(c) = &mut fields[i].g else {
                    return;
                };
                let Some(o) = c.iter_mut().find(|o| *o == "x") else {
                    return;
                };
                *o = "x2".into();
                if fields[i].absent == Absent::Means(json!("x")) {
                    fields[i].absent = Absent::Means(json!("x2"))
                }
                fields[i].option = Some(("x".into(), "x2".into()));
                let uid = fields[i].uid;
                for f in fields
                    .iter_mut()
                    .filter_map(|f| f.when.as_mut())
                    .filter(|w| w.0 == uid && w.1 == "x")
                {
                    f.1 = json!("x2")
                }
            }
            // another spelling: one to one, or two that become one
            10 | 11 => {
                let (g, table) = match &fields[i].g {
                    G::Bool if self.r.one_in(2) => (
                        G::Choice(vec!["no".into(), "yes".into()]),
                        vec![(json!(false), json!("no")), (json!(true), json!("yes"))],
                    ),
                    G::Bool => {
                        let arms = ["off", "on"].map(|t| (self.id(), t.to_owned(), None));
                        let t = |s: &str| json!({"mode": s});
                        (
                            G::One(arms.to_vec()),
                            vec![(json!(false), t("off")), (json!(true), t("on"))],
                        )
                    }
                    G::Choice(c) if c.len() == 3 => {
                        let to = if self.r.one_in(2) {
                            ["x", "y", "w"]
                        } else {
                            ["x", "y", "y"]
                        };
                        let mut opts: Vec<String> = to.iter().map(|s| (*s).to_owned()).collect();
                        opts.dedup();
                        (
                            G::Choice(opts),
                            vec![(json!("z"), json!(to[2])), (json!("y"), json!("y"))],
                        )
                    }
                    _ => return,
                };
                if let Absent::Means(v) = &mut fields[i].absent {
                    *v = table
                        .iter()
                        .find(|(a, _)| a == v)
                        .map_or(v.clone(), |(_, b)| b.clone())
                }
                let was = fields[i].uid;
                for f in fields.iter_mut() {
                    if let Some((uid, v)) = &mut f.when
                        && *uid == was
                    {
                        let new = table
                            .iter()
                            .find(|(a, _)| a == v)
                            .map_or(v.clone(), |(_, b)| b.clone());
                        *v = new.get("mode").cloned().unwrap_or(new)
                    }
                }
                fields[i].g = g;
                fields[i].table = table
            }
            _ => {
                if !matches!(fields[i].g, G::Rec(_)) {
                    fields[i].when = match fields[i].when {
                        Some(_) => None,
                        None => fields[..i]
                            .iter()
                            .find(|f| matches!(f.g, G::Bool))
                            .map(|f| (f.uid, json!(true))),
                    }
                }
            }
        }
    }
    fn inside(&mut self, g: &mut G, depth: usize) {
        match g {
            G::Rec(f) => self.change(f, depth),
            G::List(g, _) | G::Map(g) => self.inside(g, depth),
            G::One(arms) => {
                let i = self.r.below(arms.len());
                match (&mut arms[i], self.r.below(3)) {
                    ((_, tag, _), 0) => *tag = format!("{tag}2"),
                    ((_, _, Some(g)), _) => self.inside(g, depth),
                    _ => {}
                }
            }
            _ => {}
        }
    }
}

// ---- model -> form, and where every identity lives ----
#[derive(Default)]
pub(crate) struct Built {
    pub(crate) form: Form,
    /// identity -> (scope identity, address, table, follow)
    pub(crate) at: BTreeMap<u32, (String, Vec<(Value, Value)>, bool)>,
    pub(crate) tags: BTreeMap<u32, (String, String)>,
    pub(crate) options: BTreeMap<u32, (String, String)>,
    pub(crate) rules: Vec<Vec<Check>>,
}
pub(crate) fn build(fields: &[F]) -> Built {
    let mut b = Built::default();
    b.form.nodes.push(Node::new(Shape::Record(vec![])));
    let asks = b.record(fields, "", "", &mut vec![], None);
    b.form.nodes[0].shape = Shape::Record(asks);
    b.form.nodes[0].checks = b.rules.pop().unwrap_or_default();
    b.form = b.form.clone().sorted().unwrap();
    b
}
impl Built {
    /// `home`: identity -> path in this scope.
    fn record(
        &mut self,
        fields: &[F],
        at: &str,
        pre: &str,
        home: &mut Vec<(u32, String)>,
        up: Option<At>,
    ) -> Vec<Slot> {
        fn paths(fields: &[F], pre: &str, out: &mut Vec<(u32, String)>) {
            for f in fields {
                let p = format!("{pre}/{}", f.key);
                out.push((f.uid, p.clone()));
                if let (G::Rec(inner), Absent::Must, None, false) =
                    (&f.g, &f.absent, &f.when, f.rest())
                {
                    paths(inner, &p, out)
                }
            }
        }
        if pre.is_empty() {
            home.clear();
            self.rules.push(vec![]);
            paths(fields, "", home)
        }
        let mut out = vec![];
        for f in fields {
            let (a, p) = (format!("{at}/{}", f.key), format!("{pre}/{}", f.key));
            self.at
                .insert(f.uid, (a.clone(), f.table.clone(), f.follow));
            if let Some(o) = &f.option {
                self.options.insert(f.uid, o.clone());
            }
            let group =
                matches!((&f.g, &f.absent, &f.when), (G::Rec(_), Absent::Must, None)) && !f.rest();
            let path = |u: u32| home.iter().find(|(x, _)| *x == u).map(|(_, p)| p.clone());
            if let Some((low, high)) = f.above.and_then(path).zip(path(f.uid)) {
                let rule = Check::new("ordered", json!({"fields": [low, high]}));
                self.rules.last_mut().unwrap().push(rule)
            }
            let shape = if let (G::Rec(inner), true) = (&f.g, group) {
                let n = self.form.nodes.len();
                self.form.nodes.push(Node::new(Shape::Record(vec![])));
                let asks = self.record(inner, &a, &p, home, up);
                self.form.nodes[n].shape = Shape::Record(asks);
                n
            } else {
                let n = self.node(&f.g, &a, up);
                self.form.nodes[n].rest = f.rest();
                n
            };
            let when = f.when.as_ref().and_then(|(uid, v)| {
                let (_, path) = home.iter().find(|(u, _)| u == uid)?;
                let read = Read {
                    up: 0,
                    path: path.clone(),
                };
                if v.is_number() {
                    let than = [Than::Gt, Than::Gte, Than::Lt, Than::Lte][f.uid as usize % 4];
                    return Some(Cond::Order(read, than, v.clone()));
                }
                let is = Cond::Is(read.clone(), vec![v.clone()]);
                // The same or the opposite, said in other words; every edition says it in the same.
                Some(match f.uid % 6 {
                    0 => Cond::Not(Box::new(is)),
                    1 => Cond::Any(vec![is.clone(), is]),
                    2 => Cond::All(vec![Cond::Given(read), is]),
                    3 => Cond::Not(Box::new(Cond::Not(Box::new(is)))),
                    _ => is,
                })
            });
            // An answer that is owed only sometimes, and `""` as an answer.
            let mut absent = f.absent.clone();
            let decider = fields
                .iter()
                .take_while(|d| d.uid != f.uid)
                .filter(|d| matches!(d.g, G::Bool))
                .min_by_key(|d| d.uid);
            if let (Absent::Nothing, 1, Some(d)) = (&absent, f.uid % 3, decider)
                && let Some(path) = home.iter().find(|(u, _)| *u == d.uid).map(|(_, p)| p.clone())
            {
                absent = Absent::MustWhen(Cond::Is(Read { up: 0, path }, vec![json!(true)]))
            }
            if matches!(f.g, G::Text) {
                self.form.nodes[shape].empty |= f.uid % 5 == 1
            }
            out.push(Slot {
                key: f.key.clone(),
                shape,
                absent,
                when,
            })
        }
        // Rules that count answers, over what may be left out.
        let some: Vec<String> = fields
            .iter()
            .filter(|f| f.absent == Absent::Nothing && f.uid % 4 < 2)
            .map(|f| format!("{pre}/{}", f.key))
            .collect();
        if some.len() > 1 {
            let low = fields.iter().map(|f| f.uid).min().unwrap_or_default();
            let id = ["exactly_one", "at_least_one", "at_most_one"][low as usize % 3];
            let rule = Check::new(id, json!({"fields": some}));
            self.rules.last_mut().unwrap().push(rule)
        }
        out
    }
    fn node(&mut self, g: &G, at: &str, up: Option<At>) -> At {
        let n = self.form.nodes.len();
        self.form.nodes.push(Node::new(Shape::Open));
        let mut checks = vec![];
        let shape = match g {
            G::Text => Shape::Text,
            G::Bool => Shape::Bool,
            G::Open => Shape::Open,
            G::Secret => Shape::Secret,
            G::Choice(c) => Shape::Choice(c.clone()),
            G::Int(min, max) => {
                checks.push(Check::new("range", json!({"min": min, "max": max})));
                Shape::Int
            }
            G::Up => match up {
                Some(at) => {
                    self.form.nodes.pop();
                    return at;
                }
                None => Shape::Text,
            },
            G::List(g, by) => {
                let i = self.node(g, &format!("{at}/*"), up);
                if let (Some(by), G::Rec(f)) = (by, &**g)
                    && let Some(f) = f.iter().find(|f| f.uid == *by)
                {
                    let args = json!({"fields": [format!("/{}", f.key)]});
                    checks.push(Check::new("unique_by", args))
                }
                Shape::List(i)
            }
            G::Map(g) => Shape::Map(self.node(g, &format!("{at}/*"), up)),
            G::Rec(f) => {
                let asks = self.record(f, at, "", &mut vec![], up);
                checks = self.rules.pop().unwrap_or_default();
                Shape::Record(asks)
            }
            G::One(arms) => {
                let mut out = vec![];
                for (uid, tag, g) in arms {
                    self.tags.insert(*uid, (at.into(), tag.clone()));
                    let of = g
                        .as_ref()
                        .map(|g| self.node(g, &format!("{at}/{tag}"), Some(n)));
                    out.push(Arm {
                        tag: tag.clone(),
                        of,
                    })
                }
                Shape::OneOf(out)
            }
        };
        self.form.nodes[n] = Node {
            checks,
            ..Node::new(shape)
        };
        n
    }
}
/// What the author would write. `slip`: one line is forgotten.
pub(crate) fn moves(old: &Built, new: &Built, slip: Option<usize>) -> Moves {
    let mut m = Moves::default();
    for (uid, (to, table, follow)) in &new.at {
        if let Some((from, ..)) = old.at.get(uid)
            && (from != to || !table.is_empty() || *follow)
        {
            m.takes.push(Take {
                from: from.clone(),
                to: to.clone(),
                table: table.clone(),
                follow: *follow,
            })
        }
    }
    for (uid, (at, to)) in &new.tags {
        if let Some((old_at, from)) = old.tags.get(uid)
            && from != to
        {
            m.tags.push(TagMove {
                at: at.clone(),
                old_at: old_at.clone(),
                from: from.clone(),
                to: to.clone(),
            })
        }
    }
    for (uid, (from, to)) in &new.options {
        if let (Some((old_at, ..)), Some((at, ..))) = (old.at.get(uid), new.at.get(uid)) {
            m.tags.push(TagMove {
                at: at.clone(),
                old_at: old_at.clone(),
                from: from.clone(),
                to: to.clone(),
            })
        }
    }
    let mut drops: Vec<String> = old
        .at
        .iter()
        .filter(|(u, _)| !new.at.contains_key(u))
        .map(|(_, (p, ..))| p.clone())
        .collect();
    drops.sort();
    m.drops = drops
        .iter()
        .filter(|d| !drops.iter().any(|p| d.starts_with(&format!("{p}/"))))
        .cloned()
        .collect();
    if let Some(n) = slip {
        let n = n % (m.takes.len() + m.drops.len()).max(1);
        if n < m.takes.len() {
            drop(m.takes.remove(n))
        } else if n - m.takes.len() < m.drops.len() {
            drop(m.drops.remove(n - m.takes.len()))
        }
    }
    m
}

// ---- documents ----
pub(crate) struct Doc<'a> {
    pub(crate) form: &'a Form,
    pub(crate) r: &'a mut Rng,
    pub(crate) results: BTreeMap<String, Value>,
    pub(crate) n: u32,
}
impl Doc<'_> {
    pub(crate) fn node(&mut self, at: At, path: &str, depth: usize) -> Tree {
        let n = self.form.node(at);
        let mut t = match &n.shape {
            Shape::Text => {
                self.n += 1;
                Tree::Leaf(if self.r.one_in(14) {
                    json!("")
                } else {
                    json!(format!("t{}", self.n))
                })
            }
            Shape::Secret => {
                self.n += 1;
                Tree::Sealed(Secret::new(format!("secret{}", self.n)))
            }
            Shape::Int => {
                let a = &n.checks[0].args;
                let (min, max) = (a["min"].as_i64().unwrap(), a["max"].as_i64().unwrap());
                Tree::Leaf(json!(min + self.r.below((max - min + 1) as usize) as i64))
            }
            Shape::Bool => Tree::Leaf(json!(self.r.one_in(2))),
            Shape::Choice(c) => Tree::Leaf(json!(c[self.r.below(c.len())])),
            Shape::Open if self.r.one_in(6) => Tree::from(json!([null, 1])),
            Shape::Open => Tree::from(json!({"mode": "p", "$expr": [1, "{{ x }}"]})),
            Shape::List(i) => {
                let n = if depth > 5 { 0 } else { self.r.below(3) };
                Tree::List(
                    (0..n)
                        .map(|k| self.node(*i, &format!("{path}/{k}"), depth + 1))
                        .collect(),
                )
            }
            Shape::Map(i) => {
                let n = if depth > 5 { 0 } else { self.r.below(3) };
                let one = |k| {
                    (
                        format!("k{k}"),
                        self.node(*i, &format!("{path}/k{k}"), depth + 1),
                    )
                };
                Tree::Object((0..n).map(one).collect())
            }
            Shape::Record(asks) => {
                let mut o = BTreeMap::new();
                for a in asks {
                    let may = a.absent != Absent::Must || a.when.is_some();
                    if (may && (depth > 5 || self.r.one_in(2))) || self.r.one_in(40) {
                        continue;
                    }
                    let p = format!("{path}/{}", a.key);
                    let mut t = self.node(a.shape, &p, depth + 1);
                    // Something that would be wrong if it applied.
                    if a.when.is_some() && self.r.one_in(4) {
                        self.results.retain(|k, _| !k.starts_with(&p));
                        t = Tree::Leaf(json!(99))
                    }
                    o.insert(a.key.clone(), t);
                }
                if n.rest && self.r.one_in(2) {
                    let k = ["x9", "f", "g"][self.r.below(3)];
                    self.n += 1;
                    let extra = json!([format!("t{}", self.n)]);
                    o.entry(k.into()).or_insert_with(|| {
                        if asks.iter().any(|a| a.key == k) {
                            Tree::Leaf(Value::Null)
                        } else {
                            extra.into()
                        }
                    });
                }
                return Tree::Object(o);
            }
            Shape::OneOf(arms) => {
                let arm = if depth > 5 {
                    &arms[0]
                } else {
                    &arms[self.r.below(arms.len())]
                };
                let mut o = BTreeMap::from([("mode".to_owned(), Tree::Leaf(json!(arm.tag)))]);
                if let Some(of) = arm.of {
                    o.insert(
                        "value".into(),
                        self.node(of, &format!("{path}/value"), depth + 1),
                    );
                }
                Tree::Object(o)
            }
            _ => Tree::Leaf(Value::Null),
        };
        if n.outside == Outside::Anything
            && t.computed().is_empty()
            && self.r.one_in(8)
            && !holds_secrets(&t)
            && !path.is_empty()
        {
            let v = if self.r.one_in(6) {
                Value::Null
            } else {
                t.json()
            };
            self.results.insert(path.into(), v);
            t = Tree::From(
                From::Expression {
                    text: format!("$x{path}"),
                }
                .into(),
            )
        }
        t
    }
}
fn holds_secrets(t: &Tree) -> bool {
    let mut any = false;
    t.walk("", &mut |_, t| any |= matches!(t, Tree::Sealed(_)));
    any
}
fn words(v: &Value, out: &mut BTreeSet<String>) {
    match v {
        Value::String(s) if s.starts_with('t') => drop(out.insert(s.clone())),
        Value::Array(a) => a.iter().for_each(|v| words(v, out)),
        Value::Object(o) => o.values().for_each(|v| words(v, out)),
        _ => {}
    }
}

#[derive(Default, Debug)]
struct Count {
    pairs: usize,
    needs_era: usize,
    clean: usize,
    clean_and_moved: usize,
    documents: usize,
    computed: usize,
    ways_back: usize,
    /// Documents whose meaning changed because the author forgot a line and nobody could tell.
    lies: usize,
    /// Pairs with a breaking gap, and how many of them a few random documents could prove.
    broken_pairs: usize,
    proved: usize,
    gaps: BTreeMap<&'static str, usize>,
}
/// One form, one or two releases, some documents.
fn trial(seed: u64, releases: usize, n: &mut Count) -> Result<(), String> {
    let kinds = Kinds::core();
    let mut g = Gen {
        r: Rng(seed.wrapping_mul(0x9E3779B97F4A7C15) | 1),
        uid: 0,
    };
    let mut model = g.fields(2, false);
    let first = build(&model);
    if first.form.clone().freeze(&kinds).is_err() {
        return Ok(());
    }
    let mut chain = vec![Edition {
        form: first.form.clone(),
        look: Look::new(),
        moves: Moves::default(),
        faults: vec![],
        words: vec![],
    }];
    let mut before = build(&model);
    // identity -> table over all releases, for the oracle
    let mut tables: BTreeMap<u32, Vec<Vec<(Value, Value)>>> = BTreeMap::new();
    let mut follows = BTreeSet::new();
    // A forgotten line whose old name was given to a newcomer of a wider kind is a lie that no plan
    // can see: the document goes over right, and `a` is another `a`. Counted, not hidden.
    let mut slipped = false;
    for _ in 0..releases {
        clear(&mut model);
        for _ in 0..1 + g.r.below(3) {
            g.change(&mut model, 2)
        }
        let now = build(&model);
        if now.form.clone().freeze(&kinds).is_err() {
            return Ok(());
        }
        for (uid, (_, t, f)) in &now.at {
            let mut t = t.clone();
            t.extend(now.options.get(uid).map(|(a, b)| (json!(a), json!(b))));
            tables.entry(*uid).or_default().push(t);
            if *f {
                follows.insert(*uid);
            }
        }
        let slip = g.r.one_in(6).then(|| g.r.below(9));
        slipped |= slip.is_some();
        let m = moves(&before, &now, slip);
        // What `lower` refuses without an `era`.
        let id = now.form.id();
        let last = chain.len() - 1;
        if chain
            .iter()
            .enumerate()
            .any(|(i, e)| e.form.id() == id && (i < last || !m.is_still()))
        {
            n.needs_era += 1;
            return Ok(());
        }
        chain.push(Edition {
            form: now.form.clone(),
            look: Look::new(),
            moves: m,
            faults: vec![],
            words: vec![],
        });
        before = now
    }
    let last = before;
    let mut shelf = Shelf::default();
    shelf.chain(&chain);
    let (a, b) = (first.form.id(), last.form.id());
    let up = shelf.plan(&kinds, &a, &b).ok_or("no plan")?;
    let down = shelf.plan(&kinds, &b, &a).ok_or("no plan back")?;
    if std::env::var("ONE").is_ok() {
        println!(
            "{}\n{}\n{}",
            first.form.to_json(),
            last.form.to_json(),
            json!(chain.iter().map(|e| &e.moves).collect::<Vec<_>>())
        );
        println!("UP {:?}\nDOWN {:?}", up.image, down.image)
    }
    n.pairs += 1;
    up.gaps
        .iter()
        .for_each(|g| *n.gaps.entry(g.code).or_default() += 1);
    let breaks = up.gaps.iter().any(|g| g.harm == Harm::Breaks);
    let computed = up.gaps.iter().any(|g| g.harm == Harm::Computed);
    n.clean += up.is_clean() as usize;
    n.clean_and_moved += (up.is_clean() && a != b) as usize;
    n.broken_pairs += breaks as usize;
    let mut bitten = false;
    for k in 0..12 {
        let mut r = Rng(seed ^ (k + 1) * 7919);
        let mut d = Doc {
            form: &first.form,
            r: &mut r,
            results: BTreeMap::new(),
            n: 0,
        };
        let doc = d.node(0, "", 0);
        let results = d.results;
        let late = |_: &Speaks, _| Err("nothing is late yet".to_owned());
        let Ok(valid) = check(&first.form, &kinds, doc) else {
            continue;
        };
        if !valid.report.maybe.is_empty() {
            continue;
        }
        let Ok(ready) = settle(&first.form, &kinds, &valid, &results, &late) else {
            continue;
        };
        let show = || {
            format!(
                "seed {seed}\nfrom {}\nto   {}\nmoves {}\ngaps {:?}\ndoc {} {:?}\nresults {results:?}",
                first.form.to_json(),
                last.form.to_json(),
                json!(chain.iter().map(|e| &e.moves).collect::<Vec<_>>()),
                up.gaps,
                valid.draft().json(),
                valid.draft().sources()
            )
        };
        let has_code = !results.is_empty();
        let moved = up.apply(&kinds, valid.draft().tree().clone(), vec![]);
        // The results stand where their expressions stand now; the texts are their names.
        let over = moved.as_ref().ok().and_then(|(t, _)| {
            let v = check(&last.form, &kinds, t.clone()).ok()?;
            let named: BTreeMap<String, Value> = t
                .sources()
                .iter()
                .filter_map(|p| match &p.source.from {
                    From::Expression { text } => {
                        Some((p.path.clone(), results.get(&text[2..])?.clone()))
                    }
                    _ => None,
                })
                .collect();
            let done = settle_moved(&shelf, &last.form, &kinds, &v, &named).ok()?;
            v.report.maybe.is_empty().then_some((v, done, named))
        });
        if breaks {
            bitten |= over.is_none();
            continue;
        }
        if computed && has_code {
            continue;
        }
        let Ok((tree, kept)) = moved else {
            return Err(format!("{}\napply: {:?}", show(), moved.err()));
        };
        let Some((v2, done, _)) = over else {
            let r = check(&last.form, &kinds, tree.clone());
            return Err(format!(
                "{}\nmoved {} {:?}\nis wrong: {:?}",
                show(),
                tree.json(),
                tree.sources(),
                r.map(|v| v.report.lines()).map_err(|r| r.lines())
            ));
        };
        n.documents += 1;
        n.computed += has_code as usize;
        // Nothing is lost, and no secret is written down.
        let (mut old, mut new) = (BTreeSet::new(), BTreeSet::new());
        words(&valid.draft().json(), &mut old);
        words(&tree.json(), &mut new);
        words(&json!(kept), &mut new);
        if let Some(w) = old.difference(&new).next() {
            return Err(format!(
                "{}\nlost {w}: {} kept {}",
                show(),
                tree.json(),
                json!(kept)
            ));
        }
        if json!(kept).to_string().contains("secret1")
            || tree.json().to_string().contains("secret1")
        {
            return Err(format!("{}\na secret is in clear text", show()));
        }
        // Nobody said `dropped`, so nothing may have lost its place in silence.
        let said = chain.iter().any(|e| !e.moves.drops.is_empty());
        if !said && kept.iter().any(|k| k.why == "no place") {
            return Err(format!("{}\nnobody dropped it: {}", show(), json!(kept)));
        }
        // The code gets the same: every scalar of the outer scope, by identity.
        if up.is_clean() {
            for (uid, (from, ..)) in &first.at {
                let Some((to, ..)) = last
                    .at
                    .get(uid)
                    .filter(|_| !from.contains('*') && !follows.contains(uid))
                else {
                    continue;
                };
                let (x, y) = (ready.tree().at(from), done.tree().at(to));
                let plain = |t: Option<&Tree>| t.map(|t| t.json()).unwrap_or_default();
                let mut want = plain(x);
                if want.is_object() || want.is_array() {
                    continue;
                }
                for t in tables.get(uid).into_iter().flatten() {
                    want = t
                        .iter()
                        .find(|(a, _)| *a == want)
                        .map_or(want.clone(), |(_, b)| b.clone())
                }
                // An alternative may also have a new name; `check` has looked at that.
                let other =
                    !want.is_object() && want != plain(y) && !(want.is_null() && y.is_none());
                if other && slipped {
                    n.lies += 1
                } else if other {
                    return Err(format!(
                        "{}\n{from} said {want}, {to} says {}",
                        show(),
                        plain(y)
                    ));
                }
            }
        }
        // And back.
        if !down.gaps.iter().any(|g| g.harm != Harm::Meaning) && !has_code {
            let back = down.apply(&kinds, v2.draft().tree().clone(), kept.clone());
            let same = back
                .as_ref()
                .ok()
                .and_then(|(t, _)| check(&first.form, &kinds, t.clone()).ok()?.ready().ok());
            let Some(same) = same else {
                return Err(format!("{}\nback: {back:?}\n{:?}", show(), down.gaps));
            };
            // An erased secret does not come back, and `follow` asks for another meaning.
            let whole = follows.is_empty() && !kept.iter().any(|k| k.why == "secret, erased");
            if whole && up.is_clean() && down.is_clean() && same.tree() != ready.tree() {
                return Err(format!(
                    "{}\nback says {} not {}",
                    show(),
                    same.tree().json(),
                    ready.tree().json()
                ));
            }
            n.ways_back += 1
        }
    }
    n.proved += (breaks && bitten) as usize;
    Ok(())
}
pub(crate) fn clear(fields: &mut [F]) {
    for f in fields {
        f.table.clear();
        f.follow = false;
        f.option = None;
        clear_g(&mut f.g)
    }
}
fn clear_g(g: &mut G) {
    match g {
        G::Rec(f) => clear(f),
        G::List(g, _) | G::Map(g) => clear_g(g),
        G::One(a) => a.iter_mut().filter_map(|a| a.2.as_mut()).for_each(clear_g),
        _ => {}
    }
}
fn run(releases: usize, seeds: std::ops::Range<u64>) {
    let mut n = Count::default();
    for seed in seeds {
        if std::env::var("SEED").is_ok() {
            eprintln!("seed {seed}")
        }
        if let Err(e) = trial(seed, releases, &mut n) {
            panic!("{e}\n{n:?}")
        }
    }
    println!("{releases} release(s): {n:?}");
    assert!(n.clean_and_moved > 100 && n.documents > 1000);
}
#[test]
fn one_seed() {
    if let Ok(s) = std::env::var("ONE") {
        std::thread::Builder::new()
            .stack_size(1 << 20)
            .spawn(move || {
                trial(
                    s.parse().unwrap(),
                    std::env::var("N").unwrap().parse().unwrap(),
                    &mut Count::default(),
                )
                .unwrap()
            })
            .unwrap()
            .join()
            .unwrap()
    }
}
#[test]
fn law_of_one_release() {
    run(1, 1..20_000)
}
#[test]
fn law_of_a_skipped_release() {
    run(2, 1..20_000)
}
