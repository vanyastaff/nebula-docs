//! Does every value of `out` pass `into`, and does it mean the same there? For a connection, for two versions of an output, for two versions of a stored form.
//! Computed arms are compared arm by arm, if the same rule chooses them; a type is known by its table, never by its name. Labels are not looked at.
use crate::{consts::secret, table::*, walk::{group, lit_json}};

#[derive(Debug, Clone, PartialEq)]
pub enum Gap {
    /** some value of the producer is refused here */ No { at: String, why: String }, /** cannot be told from the two forms */ Unknown { at: String, why: String },
    /** it passes, and says something else here */ Means { at: String, why: String },
}
/// `Stored`: a document that people filled in, where a field may be left out. `Output`: a node writes every field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Aim { Stored, Output }

pub fn fits(aim: Aim, out: &Shape, into: &Shape) -> Vec<Gap> {
    let mut f = Fit { aim, g: vec![], on: vec![] };
    let own = |s: &Shape| match s { Shape::Record(r) => r.reads.iter().map(|r| (r.0.clone(), format!("own {}", r.0))).collect(), _ => vec![] };
    f.pair(out, into, "", (&own(out), &own(into)));
    f.g
}
/// Which answer a name leads to. `^` = asked in the record above.
type Names = Vec<(Str, String)>;
struct Fit { aim: Aim, g: Vec<Gap>, on: Vec<(usize, usize, String)> }
struct Side<'a> { items: &'a [Item], names: Names }
fn inner(reads: &Reads, by: &[(Str, Str)], names: &Names, up: bool) -> Names {
    reads.iter().map(|(p, _)| { let from = bound(by, p); let (h, t) = from.split_once('/').unwrap_or((from, "")); let n = names.iter().rev().find(|n| *n.0 == *h).map_or("?", |n| n.1.as_str());
        (p.clone(), format!("{}{n}{}{t}", if up && n.matches('^').count() < 6 { "^" } else { "" }, if t.is_empty() { "" } else { "/" })) }).collect()
}
/// A rule with its names resolved: two rules are the same if this text is. (No rule is ever the same as one that nobody here can judge.)
fn said(c: &Cond, n: &Names) -> String { match c { Cond::Test { read, op, arg } => format!("{op:?}({}, {arg:?})", n.iter().find(|x| x.0 == *read).map_or("?", |x| &x.1)), Cond::All(l) => format!("All{:?}", l.iter().map(|c| said(c, n)).collect::<Vec<_>>()), Cond::Any(l) => format!("Any{:?}", l.iter().map(|c| said(c, n)).collect::<Vec<_>>()), Cond::Not(l) => format!("Not({})", said(&l[0], n)), Cond::Is(b) => format!("{b}"), Cond::Strange(s) => format!("Strange({s})") } }
fn takes(a: &Ask, k: &str) -> bool { *a.key == *k || a.also.iter().any(|x| **x == *k) }
/// Fields that every document has a place for; the inside of a `#[flat]` counts.
fn plain<'a>(items: &'a [Item], out: &mut Vec<&'a Ask>) { for i in items { match i { Item::Ask(a) => out.push(a), Item::Cases { shape, .. } => if let Shape::Cases { arms, .. } = &**shape && arms.len() == 1 && arms[0].when.is_none() { plain(&arms[0].items, out) } } } }
fn groups<'a>(items: &'a [Item], names: &Names, out: &mut Vec<(&'a Str, &'a [Arm], Names)>) { for i in items { if let Item::Cases { rust, by, shape } = i && let Shape::Cases { reads, arms, .. } = &**shape { let n = inner(reads, by, names, false); if arms.len() == 1 && arms[0].when.is_none() { groups(&arms[0].items, &n, out) } else { out.push((rust, arms, n)) } } } }
impl Fit {
    fn no(&mut self, at: &str, why: impl Into<String>) { self.g.push(Gap::No { at: at.into(), why: why.into() }) }
    fn dunno(&mut self, at: &str, why: impl Into<String>) { self.g.push(Gap::Unknown { at: at.into(), why: why.into() }) }
    fn means(&mut self, at: &str, why: impl Into<String>) { if self.aim == Aim::Stored { self.g.push(Gap::Means { at: at.into(), why: why.into() }) } }
    fn pair(&mut self, a: &Shape, b: &Shape, at: &str, n: (&Names, &Names)) {
        let key = (ptr(a), ptr(b), format!("{:?}", n));
        let named = matches!((a, b), (Shape::Record(_), Shape::Record(_)) | (Shape::Choice { .. }, Shape::Choice { .. }));
        if named { if self.on.contains(&key) { return } self.on.push(key) } // the same question is open above: it is answered there
        match (a, b) {
            (Shape::Unknown { kind, .. }, _) | (_, Shape::Unknown { kind, .. }) => self.dunno(at, format!("the kind `{kind}` is not known here")),
            (_, Shape::Json) => {}
            (Shape::Named { id, .. }, Shape::Named { id: want, admit, .. }) if id == want => if admit.is_none() { self.dunno(at, format!("nobody here knows the kind `{id}`")) },
            (Shape::Named { over, .. }, b) => self.pair(over, b, at, n),
            (a, Shape::Named { id, over, .. }) => { self.pair(a, over, at, n); self.dunno(at, format!("only the run can tell whether it is a `{id}`")) }
            (Shape::Json, _) => self.dunno(at, "the producer promises nothing about it"),
            (Shape::Text, Shape::Text) | (Shape::Bool, Shape::Bool) | (Shape::Float, Shape::Float) | (Shape::Int { .. }, Shape::Float) | (Shape::Secret, Shape::Secret) | (Shape::File, Shape::File) | (Shape::Loaded, Shape::Loaded) => {}
            (Shape::Int { lo, hi }, Shape::Int { lo: l, hi: h }) => if lo < l || hi > h { self.dunno(at, "a larger number type") },
            (Shape::Float, Shape::Int { .. }) => self.dunno(at, "a number that may have a fraction"),
            (Shape::Use(x), Shape::Use(y)) => if x != y { self.no(at, format!("`{x}` is not `{y}`")) },
            (Shape::List { of: x, .. }, Shape::List { of: y, .. }) | (Shape::Map { of: x, .. }, Shape::Map { of: y, .. }) => self.pair(x, y, &format!("{at}/*"), n),
            (Shape::Record(x), Shape::Record(y)) => { self.fields(Side { items: &x.items, names: n.0.clone() }, x.open, Side { items: &y.items, names: n.1.clone() }, y.open, at); self.rules(&x.facts, &x.items, &y.facts, &y.items, at) }
            (Shape::Choice { arms: x, wire: w, .. }, Shape::Choice { arms: y, wire: v, .. }) => {
                if w != v { self.no(at, "the two choices are written differently"); if named { self.on.pop(); } return }
                for a in x.iter() { let at = format!("{at}/{}", a.key); match y.iter().find(|b| b.key == a.key) { None => self.no(&at, "the consumer has no such choice"), Some(b) => {
                    self.fields(Side { items: &a.items, names: vec![] }, false, Side { items: &b.items, names: vec![] }, false, &at); self.rules(&a.facts, &a.items, &b.facts, &b.items, &at) } } }
                self.strays(&x.iter().map(|a| (a, y.iter().find(|b| b.key == a.key))).collect::<Vec<_>>(), y, at)
            }
            (Shape::Text, Shape::Choice { wire: Wire::Name, .. }) => self.dunno(at, "any text, and the consumer has a list of choices"),
            (Shape::Choice { wire: Wire::Name, .. }, Shape::Text) => {}
            (a, b) => self.no(at, format!("{} is not {}", a.title(), b.title())),
        }
        if named { self.on.pop(); }
    }
    fn fields(&mut self, mut a: Side<'_>, open: bool, mut b: Side<'_>, b_open: bool, at: &str) {
        let (mut xs, mut ys) = (vec![], vec![]); plain(a.items, &mut xs); plain(b.items, &mut ys);
        for x in &xs { a.names.push((x.rust.clone(), format!("k {}", x.key))) }
        for y in &ys { // an answer that may differ on the two sides decides nothing in common
            let same = xs.iter().any(|x| x.key == y.key && x.absent == y.absent);
            b.names.push((y.rust.clone(), if same { format!("k {}", y.key) } else { format!("changed {}", y.key) }))
        }
        let (mut gs, mut hs) = (vec![], vec![]); groups(a.items, &a.names, &mut gs); groups(b.items, &b.names, &mut hs);
        let same_rules = |g: &(&Str, &[Arm], Names), h: &(&Str, &[Arm], Names)| g.1.len() == h.1.len() && g.1.iter().zip(h.1).all(|(p, q)| p.key == q.key && match (&p.when, &q.when) { (None, None) => true, (Some(p), Some(q)) => said(p, &g.2) == said(q, &h.2), _ => false });
        let mut met = vec![false; gs.len()];
        for h in &hs {
            let here = format!("{at}/?{}", group(h.0));
            match gs.iter().position(|g| group(g.0) == group(h.0) && same_rules(g, h)).or_else(|| gs.iter().position(|g| same_rules(g, h))) {
                Some(i) if !met[i] => { met[i] = true; for (p, q) in gs[i].1.iter().zip(h.1) {
                    let here = format!("{here}/{}", q.key);
                    if let Some(c) = &q.when && strange(c) { self.dunno(&here, "nobody here can judge its rule") }
                    self.fields(Side { items: &p.items, names: gs[i].2.clone() }, open, Side { items: &q.items, names: h.2.clone() }, true, &here); self.rules(&p.facts, &p.items, &q.facts, &q.items, &here) }
                    self.strays(&gs[i].1.iter().zip(h.1).map(|(p, q)| (p, Some(q))).collect::<Vec<_>>(), h.1, &here) }
                _ => self.dunno(&here, if gs.iter().any(|g| group(g.0) == group(h.0)) { "another rule chooses the arm" } else { "the consumer asks it only in some cases" }),
            }
        }
        for (g, met) in gs.iter().zip(&met) { if !met { let mut l = vec![]; for a in g.1 { crate::walk::asks(&a.items, &mut l) } for a in l { if ys.iter().any(|y| takes(y, &a.key)) { self.dunno(&format!("{at}/{}", a.key), "asked only in some cases there, and always here") } } } }
        for y in &ys {
            let here = format!("{at}/{}", y.key);
            let need = matches!(y.absent, Absent::Refused);
            let hits: Vec<_> = xs.iter().filter(|x| takes(y, &x.key)).collect();
            if hits.len() > 1 { self.dunno(&here, "two fields of the producer are one field here") }
            match hits.first() {
                None if gs.iter().zip(&met).any(|(g, m)| !m && { let mut l = vec![]; for a in g.1 { crate::walk::asks(&a.items, &mut l) } l.iter().any(|a| takes(y, &a.key)) }) => {}
                None if open => self.dunno(&here, "the producer does not name it, and may send it"),
                None if need && y.kind != Kind::Record => self.no(&here, "needed, and the producer never sends it"),
                None if need => { let e = Shape::Record(Record { name: Str::S(""), reads: Seq::S(&[]), items: Seq::S(&[]), facts: Seq::S(&[]), gone: Seq::S(&[]), open: false, beyond: false }); let n = inner(&y.reads, &y.by, &b.names, true); self.pair(&e, &y.shape, &here, (&vec![], &n)) }
                None => {}
                Some(x) => {
                    let left_out = match x.absent { Absent::Refused => false, Absent::Null | Absent::Keep => true, Absent::Empty | Absent::Fill(_) => self.aim == Aim::Stored };
                    if need && left_out && !(x.kind == Kind::Record && y.kind == Kind::Record && !matches!(x.absent, Absent::Null)) { self.dunno(&here, "needed, and the producer may leave it out") } else if left_out && x.absent != y.absent { self.means(&here, format!("left out it meant {}, and means {} here", absent(&x.absent), absent(&y.absent))) }
                    if y.outside > x.outside && self.aim == Aim::Stored && !(secret(y.kind) || y.kind == Kind::Use) { self.dunno(&here, if y.outside == Outside::Nothing { "data from outside may stand there, and nothing is taken here" } else { "an expression may stand there, and none is taken here" }) }
                    if need && !y.empty && (y.kind == Kind::Text || secret(y.kind)) && x.kind == y.kind && (x.empty || (self.aim == Aim::Stored && !matches!(x.absent, Absent::Refused))) { self.dunno(&here, "an empty text is an answer there, and none here") }
                    let names = (inner(&x.reads, &x.by, &a.names, true), inner(&y.reads, &y.by, &b.names, true));
                    self.pair(&x.shape, &y.shape, &here, (&names.0, &names.1));
                    self.limits(&x.facts, &y.facts, &here); self.limits(&x.each, &y.each, &format!("{here}/*"));
                }
            }
        }
        if !b_open { let mut known = vec![]; crate::walk::asks(b.items, &mut known); let mut sent = vec![]; crate::walk::asks(a.items, &mut sent);
            if open { self.dunno(at, "the producer may send more, and this record is closed") }
            let stored = self.aim == Aim::Stored;
            for x in sent { for k in std::iter::once(&x.key).chain(x.also.iter().filter(|_| stored)) { if !known.iter().any(|b| takes(b, k)) { self.no(&format!("{at}/{k}"), "the consumer has no such field") } } } }
    }
    /// A value of an arm that is not chosen may lie beside the others. It must be known here too, and no arm may read it that did not read it there.
    fn strays(&mut self, pairs: &[(&Arm, Option<&Arm>)], into: &[Arm], at: &str) {
        if self.aim == Aim::Output { return }
        let keys = |a: &Arm| { let mut l = vec![]; crate::walk::asks(&a.items, &mut l); l.iter().map(|a| a.key.clone()).collect::<Vec<_>>() };
        let there: Vec<Vec<Str>> = pairs.iter().map(|p| keys(p.0)).collect();
        for (i, (_, q)) in pairs.iter().enumerate() { let Some(q) = q else { continue }; let mut l = vec![]; crate::walk::asks(&q.items, &mut l); for a in l { if !there[i].iter().any(|k| takes(a, k)) && there.iter().flatten().any(|k| takes(a, k)) { self.dunno(&format!("{at}/{}/{}", q.key, a.key), "it did not apply in this arm there, and is read here") } } }
        let mut known = vec![]; for a in into { crate::walk::asks(&a.items, &mut known) }
        for k in there.iter().flatten() { if !known.iter().any(|a| takes(a, k)) { self.no(&format!("{at}/{k}"), "no arm of the consumer has this field") } }
    }
    fn limits(&mut self, a: &[Fact], b: &[Fact], at: &str) {
        for f in b.iter().filter(|f| f.is_limit()) {
            let ok = match &f.word { Heard::Known(Word { class: Class::Limit(l), .. }) => a.iter().any(|p| p.id() == f.id() && (l.implies)(&p.arg, &f.arg)), _ => false };
            if !ok { self.dunno(at, format!("the producer does not promise the limit `{}`", f.id())) }
        }
    }
    /// A rule between fields holds on both sides only if the fields mean the same on both.
    fn rules(&mut self, a: &[Fact], ai: &[Item], b: &[Fact], bi: &[Item], at: &str) {
        self.limits(a, b, at);
        let (mut x, mut y) = (vec![], vec![]); crate::walk::asks(ai, &mut x); crate::walk::asks(bi, &mut y);
        if b.iter().any(Fact::is_limit) && !(x.len() == y.len() && x.iter().zip(&y).all(|(x, y)| x.key == y.key && x.absent == y.absent && x.kind == y.kind)) { self.dunno(at, "a rule between the fields, and the fields are others") }
    }
}
fn strange(c: &Cond) -> bool { match c { Cond::Strange(_) => true, Cond::All(l) | Cond::Any(l) | Cond::Not(l) => l.iter().any(strange), Cond::Test { .. } | Cond::Is(_) => false } }
fn absent(a: &Absent) -> String { match a { Absent::Refused => "a mistake".into(), Absent::Null => "nothing".into(), Absent::Empty => "an empty one".into(), Absent::Keep => "keep".into(), Absent::Fill(l) => lit_json(l).to_string() } }
/// Where an expression over an output may look: `Known` with its shape, `Open` = the producer promises nothing there, `Nowhere` = a mistake now.
#[derive(Debug, Clone)]
pub enum Reach { Known(Ref), Open, Nowhere(String) }
pub fn reach(out: &Ref, path: &str) -> Reach {
    let mut s = out.clone();
    for (n, k) in path.split('/').skip(1).enumerate() {
        let next = match &*s {
            Shape::Json | Shape::Loaded | Shape::Unknown { .. } => return Reach::Open,
            Shape::Record(r) => { let mut l = vec![]; crate::walk::asks(&r.items, &mut l); match l.iter().find(|a| *a.key == *k) { Some(a) => a.shape.clone(), None if r.open => return Reach::Open, None => return Reach::Nowhere(format!("`{k}` (step {}) is no field of `{}`; there are: {}", n + 1, r.name, l.iter().map(|a| &*a.key).collect::<Vec<_>>().join(", "))) } }
            Shape::List { of, .. } if k.parse::<usize>().is_ok() => of.clone(), Shape::Map { of, .. } => of.clone(),
            _ => return Reach::Nowhere(format!("`{k}` (step {}): there is nothing inside {}", n + 1, s.title())),
        };
        s = next;
    }
    Reach::Known(s)
}
/// An output changes: which stored nodes notice, and at which place. `uses`: the node, the path its expression reads, and what the field there takes.
/// Only what was right before and is not now. ("Name the stored nodes that break": entrant D.)
pub fn broken_by(old: &Ref, new: &Ref, uses: &[(&str, &str, Ref)]) -> Vec<(String, Gap)> {
    uses.iter().flat_map(|(node, path, into)| {
        let had = match reach(old, path) { Reach::Known(s) => fits(Aim::Output, &s, into), _ => vec![] };
        let now = match reach(new, path) { Reach::Known(s) => fits(Aim::Output, &s, into), Reach::Nowhere(why) => vec![Gap::No { at: String::new(), why }], Reach::Open if matches!(reach(old, path), Reach::Known(_)) => vec![Gap::Unknown { at: String::new(), why: "nobody promises it any more".into() }], Reach::Open => vec![] };
        now.into_iter().filter(|g| !had.contains(g)).map(|g| ((*node).to_owned(), g)).collect::<Vec<_>>()
    }).collect()
}
