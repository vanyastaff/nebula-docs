//! The past. The lock is a list of released forms, one row per place. A computed arm is a step of the path (`/options/?tuning/thinking/budget`),
//! so one address may have several rows: that second coordinate is the same in the lock, in labels, in findings and here.
//! A field owns the old place that has its key, unless another field claims that place with `#[was(..)]`. So a release number stands nowhere in the marks.
//! `covers` says that every old place has an owner that can read it, and that every old rule still chooses the same arm or was looked at; rustc runs it
//! for Rust types and the server for forms made at run time. `upgrade` moves a document along the same resolution.
use crate::{consts::*, kinds::Dec, node::*, table::*, vault::held, walk::{Env, Tell, asks, below, esc, group, lit_json, run as walk, stored_lit}};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone)]
pub struct Row {
    /// The path without the steps of computed arms, and with them.
    pub at: Seq<Str>, pub full: Seq<Str>, pub kind: Kind, /** the type; for a computed arm the text of its rule */ pub of: Str, pub absent: Absent, pub limits: Seq<(Str, Lit)>,
    /// A computed arm: its rule, and where the names in it are asked.
    pub when: Option<Cond>, pub reads: Seq<(Str, Str)>,
}
/// `id` is made of the rows: a number may come back with another meaning, an id cannot.
#[derive(Debug, Clone)]
pub struct Release { pub n: u32, pub id: Str, pub rows: Seq<Row> }
/// A form that is stored: it has a name of its own, which is not the name of the Rust type.
pub trait Root: Form { const ID: &'static str; const RELEASES: &'static [Release]; }

const MOST: usize = 600;
const DEEP: usize = 24;
type Ok_ = Result<(), Said>;
#[derive(Clone, Copy)]
pub(crate) struct Pre<'a> { seg: [&'a str; DEEP], n: usize, full: [&'a str; DEEP + 12], m: usize, /** what the records above let in from outside, today */ out: u8 }
impl<'a> Pre<'a> {
    const ROOT: Pre<'a> = Pre { seg: [""; DEEP], n: 0, full: [""; DEEP + 12], m: 0, out: 0 };
    const fn then(mut self, s: &'a str) -> Pre<'a> { self.seg[self.n] = s; self.n += 1; self.full[self.m] = s; self.m += 1; self }
    const fn under(mut self, out: u8) -> Pre<'a> { self.out = out; self }
    const fn arm(mut self, group: &'a str, arm: &'a str) -> Pre<'a> { self.full[self.m] = group; self.full[self.m + 1] = arm; self.m += 2; self }
}
pub(crate) struct Claims<'a, const N: usize> { marked: [&'a str; N], taken: [bool; N], /** an arm of today asks it where that row stood */ read: [bool; N], /** the place a field also names, although it has one of its own */ wish: [usize; N] }
impl<const N: usize> Claims<'_, N> { const NONE: Self = Claims { marked: [""; N], taken: [false; N], read: [false; N], wish: [usize::MAX; N] }; }
#[derive(Clone, Copy)]
pub(crate) struct Ctx<'a> { rows: &'a [Row], isl: Pre<'a>, title: &'a str }
/// `tools?` is the group of the field `tools`.
const fn grp(s: &str) -> &str { let b = s.as_bytes(); if b.len() > 0 && b[b.len() - 1] == b'?' { s.split_at(b.len() - 1).0 } else { s } }
/// `seg` is `?name`.
const fn is_group(seg: &str, name: &str) -> bool { let b = seg.as_bytes(); b.len() > 0 && b[0] == b'?' && eq(seg.split_at(1).1, grp(name)) }

twice! { over konst, run;
{ fn pre_of<'a>(r: &'a Row) -> Pre<'a> { let (mut p, at, full, mut i) = (Pre::ROOT, sq(&r.at), sq(&r.full), 0); while i < at.len() { p.seg[i] = st(&at[i]); i += 1 } p.n = i; i = 0; while i < full.len() { p.full[i] = st(&full[i]); i += 1 } p.m = i; p } }
/// `path` is relative to `pre`, or, with a leading `/`, to the island `isl`: the root, or a row of a list.
{ fn is_at(at: &[Str], pre: &Pre, isl: &Pre, path: &str) -> bool {
    let b = path.as_bytes();
    let (from, mut p) = if b.len() > 0 && b[0] == b'/' { (isl, 1) } else { (pre, 0) };
    if at.len() <= from.n || !starts(at, from) { return false }
    let mut i = from.n;
    while i < at.len() {
        let (s, mut j) = (st(&at[i]).as_bytes(), 0);
        while j < s.len() { if p >= b.len() || b[p] != s[j] { return false } p += 1; j += 1 }
        i += 1;
        if i < at.len() { if p >= b.len() || b[p] != b'/' { return false } p += 1 }
    }
    p == b.len()
} }
{ fn starts(at: &[Str], p: &Pre) -> bool { if at.len() < p.n { return false } let mut i = 0; while i < p.n { if !eq(st(&at[i]), p.seg[i]) { return false } i += 1 } true } }
{ fn starts_full(full: &[Str], p: &Pre) -> bool { if full.len() < p.m { return false } let mut i = 0; while i < p.m { if !eq(st(&full[i]), p.full[i]) { return false } i += 1 } true } }
{ fn place(rows: &[Row], pre: &Pre, isl: &Pre, path: &str) -> Option<usize> { let mut i = 0; while i < rows.len() { if !same(rows[i].kind, Kind::Case) && is_at(sq(&rows[i].at), pre, isl, path) { return Some(i) } i += 1 } None } }
{ fn one_address(a: &Row, b: &Row) -> bool { let (x, y, mut i) = (sq(&a.at), sq(&b.at), 0); if same(a.kind, Kind::Case) || same(b.kind, Kind::Case) || x.len() != y.len() { return false } while i < x.len() { if !eq(st(&x[i]), st(&y[i])) { return false } i += 1 } true } }
/// Whether a computed arm stands between `pre` and the row.
{ fn cased(r: &Row, pre: &Pre) -> bool { let (f, mut i) = (sq(&r.full), 0); if starts_full(f, pre) { i = pre.m } while i < f.len() { if st(&f[i]).as_bytes()[0] == b'?' { return true } i += 1 } false } }
/// The row of the address of `i` that stands in the same arm.
{ fn in_arm(rows: &[Row], i: usize, pre: &Pre) -> Option<usize> { let mut j = 0; while j < rows.len() { if one_address(&rows[i], &rows[j]) && starts_full(sq(&rows[j].full), pre) && !cased(&rows[j], pre) { return Some(j) } j += 1 } None } }
/// The rule of a computed arm; with an empty `arm`, the first rule of the group.
{ fn rule(rows: &[Row], pre: &Pre, g: &str, arm: &str) -> Option<usize> { let mut i = 0; while i < rows.len() { let f = sq(&rows[i].full); if same(rows[i].kind, Kind::Case) && f.len() == pre.m + 2 && starts_full(f, pre) && is_group(st(&f[pre.m]), g) && (eq(arm, "") || eq(st(&f[pre.m + 1]), arm)) { return Some(i) } i += 1 } None } }
/// A row below a list belongs to the island of the row type.
{ fn foreign(at: &[Str], isl: &Pre) -> bool { let mut i = isl.n; while i + 1 < at.len() { if eq(st(&at[i]), "*") { return true } i += 1 } false } }
/// The old place of a field: its own key, if nobody else has claimed that; or the first mark that names a place of this release.
{ fn owner<const N: usize>(c: &Ctx, a: &Ask, pre: &Pre, known: bool, cl: &Claims<N>) -> Option<(usize, Option<usize>)> {
    if known && let Some(i) = place(c.rows, pre, &c.isl, st(&a.key)) && eq(cl.marked[i], "") { return Some((i, None)) }
    let (w, mut k) = (sq(&a.was), 0);
    while k < w.len() {
        if let Was::At(p) | Was::Map(p, _) = &w[k] { let p = st(p); if (known || (p.len() > 0 && p.as_bytes()[0] == b'/')) && let Some(i) = place(c.rows, pre, &c.isl, p) { return Some((i, Some(k))) } }
        k += 1
    }
    None
} }
{ fn old_arm<'a>(c: &Ctx, a: &'a Arm, pre: &Pre) -> Option<&'a str> {
    if place(c.rows, pre, &c.isl, st(&a.key)).is_some() { return Some(st(&a.key)) }
    let (w, mut k) = (sq(&a.was), 0);
    while k < w.len() { if place(c.rows, pre, &c.isl, st(&w[k])).is_some() { return Some(st(&w[k])) } k += 1 }
    None
} }
/// Whether two rules say the same. A name in them is the same if it leads to the same old place; a parameter from outside, if it is called the same.
{ fn one_rule<const N: usize>(c: &Ctx, old: &Cond, new: &Cond, reads: &[(Str, Str)], items: &[Item], by: &[(Str, Str)], pre: &Pre, cl: &Claims<N>) -> bool {
    match (old, new) {
        (Cond::Is(a), Cond::Is(b)) => *a == *b, (Cond::Strange(a), Cond::Strange(b)) => eq(st(a), st(b)),
        (Cond::All(a), Cond::All(b)) | (Cond::Any(a), Cond::Any(b)) | (Cond::Not(a), Cond::Not(b)) => { let (a, b, mut i) = (sq(a), sq(b), 0); if a.len() != b.len() { return false } while i < a.len() { if !one_rule(c, &a[i], &b[i], reads, items, by, pre, cl) { return false } i += 1 } true }
        (Cond::Test { read: r, op: o, arg: x }, Cond::Test { read: s, op: p, arg: y }) => {
            if *o as u8 != *p as u8 || !lit_eq(x, y) { return false }
            let from = bound_to(by, st(s));
            if let Found::Ask(a) = neighbour(from, items, items.len(), &[]) && step(from, 0, st(&a.rust)) == from.len() && let Some((i, _)) = owner(c, a, pre, true, cl) {
                let (at, old) = (sq(&c.rows[i].at), bound_to(reads, st(r)).as_bytes());
                let last = st(&at[at.len() - 1]).as_bytes();
                if old.len() < last.len() { return false }
                let mut k = 0; while k < last.len() { if old[old.len() - last.len() + k] != last[k] { return false } k += 1 }
                return true
            }
            eq(st(r), st(s))
        }
        _ => false,
    }
} }
{ fn cry(c: &Ctx, at: &[Str], what: &[&str]) -> Said {
    let mut p = [""; 90]; p[0] = c.title; p[1] = " has "; let (mut n, mut i) = (2, 0);
    while i < at.len() { p[n] = "/"; p[n + 1] = st(&at[i]); n += 2; i += 1 }
    if at.len() == 0 { p[n] = "/"; n += 1 }
    i = 0; while i < what.len() { p[n] = what[i]; n += 1; i += 1 }
    Said::new(p.split_at(n).0)
} }
/// First pass: who claims a place by a mark. Second pass: compare.
{ fn go<'a, const N: usize>(c: &Ctx<'a>, s: &'a Shape, pre: Pre<'a>, known: bool, second: bool, cl: &mut Claims<'a, N>) -> Ok_ {
    match s {
        Shape::Record(r) => {
            if known && second && !r.beyond { let mut i = 0; while i < c.rows.len() { let at = sq(&c.rows[i].at); if !same(c.rows[i].kind, Kind::Case) && at.len() == pre.n && starts(at, &pre) { tri!(rules(c, &c.rows[i], st(&r.name), sq(&r.facts), "`#[form(beyond(ask))]`", sq(&r.items), &pre, cl)); break } i += 1 } }
            tri!(items(c, sq(&r.items), pre, known, second, false, cl));
            if known && second { gone(c, sq(&r.gone), &pre, cl) }
        }
        Shape::Choice { arms, gone: g, .. } => if known {
            let (arms, mut k) = (sq(arms), 0);
            while k < arms.len() {
                match old_arm(c, &arms[k], &pre) {
                    Some(old) => {
                        if let Some(i) = place(c.rows, &pre, &c.isl, old) { let mut j = 0; while j < c.rows.len() { if one_address(&c.rows[i], &c.rows[j]) { cl.taken[j] = true } j += 1 } if second && sq(&arms[k].was_when).len() == 0 { tri!(rules(c, &c.rows[i], st(&arms[k].key), sq(&arms[k].facts), "`#[was(beyond = ask)]`", sq(&arms[k].items), &pre.then(old), cl)) } }
                        tri!(items(c, sq(&arms[k].items), pre.then(old), true, second, false, cl))
                    }
                    None => tri!(items(c, sq(&arms[k].items), pre, false, second, false, cl)),
                }
                k += 1
            }
            if second { gone(c, sq(g), &pre, cl) }
        },
        Shape::Named { over, .. } => if let Some(o) = far(over) { tri!(go(c, o, pre, known, second, cl)) },
        _ => {}
    }
    Ok(())
} }
{ fn gone<const N: usize>(c: &Ctx, l: &[Str], pre: &Pre, cl: &mut Claims<N>) { let mut g = 0; while g < l.len() { let mut i = 0; while i < c.rows.len() { if !same(c.rows[i].kind, Kind::Case) && is_at(sq(&c.rows[i].at), pre, &c.isl, st(&l[g])) { with_all_below(c, i, cl) } i += 1 } g += 1 } } }
{ fn with_all_below<const N: usize>(c: &Ctx, i: usize, cl: &mut Claims<N>) { let (root, mut j) = (pre_of(&c.rows[i]), 0); while j < c.rows.len() { if starts(sq(&c.rows[j].at), &root) && !same(c.rows[j].kind, Kind::Case) { cl.taken[j] = true; cl.read[j] = true } j += 1 } } }
{ fn items<'a, const N: usize>(c: &Ctx<'a>, l: &'a [Item], pre: Pre<'a>, known: bool, second: bool, in_case: bool, cl: &mut Claims<'a, N>) -> Ok_ {
    let mut i = 0;
    while i < l.len() {
        match &l[i] {
            Item::Ask(a) => tri!(ask(c, a, pre, known, second, in_case, cl)),
            Item::Cases { rust, by, shape } => if let Some(Shape::Cases { arms, gone, .. }) = rf(shape) {
                let (arms, g, mut k, mut last) = (sq(arms), old_group(c, l, st(rust), sq(arms), sq(by), &pre, known, cl), 0, 0);
                let flat = arms.len() == 1 && arms[0].when.is_none();
                let had = known && rule(c.rows, &pre, g, "").is_some();
                while k < arms.len() {
                    let a = &arms[k];
                    if flat { tri!(items(c, sq(&a.items), pre, known, second, in_case, cl)); break }
                    let (w, mut j, mut old) = (sq(&a.was), 0, if known { rule(c.rows, &pre, g, st(&a.key)) } else { None });
                    while j < w.len() && known && old.is_none() { old = rule(c.rows, &pre, g, st(&w[j])); j += 1 }
                    let mine = match old { Some(r) => { let f = sq(&c.rows[r].full); cl.taken[r] = true; pre.arm(st(&f[pre.m]), st(&f[pre.m + 1])) } None => pre.arm("?", "?") };
                    if second && known { match (old, &a.when) {
                        (Some(r), new) => {
                            let row = &c.rows[r];
                            let ok = match (&row.when, new) { (None, None) => true, (Some(x), Some(y)) => one_rule(c, x, y, sq(&row.reads), l, sq(by), &pre, cl), _ => false };
                            if !(ok && r >= last) && !seen_rule(c, row.when.as_ref(), sq(&a.was_when), cl) { return Err(cry(c, sq(&row.full), &[" chosen when ", st(&row.of), ", and `", st(&a.key), "` has another rule or another turn now: stored answers would change their arm.\nIf that is meant, repeat the old rule on the arm: `#[was(when(..))]` (`#[was(when(otherwise))]` for the arm that took the rest)"])) }
                            last = r;
                            if sq(&a.was_when).len() == 0 { tri!(rules(c, row, st(&a.key), sq(&a.facts), "`#[was(when(..))]`", sq(&a.items), &mine, cl)) }
                        }
                        (None, Some(_)) if had && !seen_rule(c, Some(&Cond::Is(false)), sq(&a.was_when), cl) => return Err(cry(c, sq(&c.rows[match rule(c.rows, &pre, g, "") { Some(r) => r, None => 0 }].full), &[" in this choice, but no arm `", st(&a.key), "`: stored answers for which its rule holds would change their arm.\nIf that is meant, write `#[was(when(never))]` on it"])),
                        (None, Some(_)) if !had && !seen_rule(c, Some(&Cond::Is(true)), sq(&a.was_when), cl) => { let (l, mut f) = (sq(&a.items), 0); while f < l.len() { if let Item::Ask(q) = &l[f] && let Some((o, _)) = owner(c, q, &pre, known, cl) { return Err(cry(c, sq(&c.rows[o].full), &[if cased(&c.rows[o], &pre) { " under another rule, and `" } else { " always, and `" }, st(&q.key), "` is asked only under a rule now: stored answers would go aside.\nIf that is meant, write `#[was(when(always))]` on it"])) } f += 1 } }
                        _ => {}
                    } }
                    tri!(items(c, sq(&a.items), mine, known, second, true, cl));
                    k += 1
                }
                if second && known { let (l, mut r) = (sq(gone), 0); while r < c.rows.len() { let f = sq(&c.rows[r].full); if same(c.rows[r].kind, Kind::Case) && !cl.taken[r] && f.len() == pre.m + 2 && starts_full(f, &pre) && is_group(st(&f[pre.m]), g) {
                    let mut x = 0; while x < l.len() { if eq(st(&l[x]), st(&f[pre.m + 1])) { cl.taken[r] = true; let mut q = 0; while q < c.rows.len() { let h = sq(&c.rows[q].full); if h.len() > pre.m + 2 && starts_full(h, &pre) && eq(st(&h[pre.m]), st(&f[pre.m])) && eq(st(&h[pre.m + 1]), st(&l[x])) { cl.read[q] = true } q += 1 } } x += 1 }
                    if !cl.taken[r] { return Err(cry(c, f, &[" chosen when ", st(&c.rows[r].of), ", and no arm is called so now. Write `#[was(\"", st(&f[pre.m + 1]), "\")]` on the arm that takes its place, or `gone(\"", st(&f[pre.m + 1]), "\")` on the type"])) }
                } r += 1 } }
            },
        }
        i += 1
    }
    Ok(())
} }
/// The author has repeated the old rule, so a person has looked at this change. `None`: the old arm took the rest.
{ fn seen_rule<const N: usize>(c: &Ctx, old: Option<&Cond>, l: &[Cond], cl: &Claims<N>) -> bool { let mut i = 0; while i < l.len() { if match (old, &l[i]) { (Some(o), n) => one_rule(c, o, n, &[], &[], &[], &Pre::ROOT, cl), (None, Cond::Is(true)) => true, _ => false } { return true } i += 1 } false } }
/// A group has no name in a document. So one that is called otherwise now is found by its first rule, and `#[when]` on a renamed field by the old name of the field.
{ fn old_group<'a, const N: usize>(c: &Ctx<'a>, l: &[Item], g: &'a str, arms: &'a [Arm], by: &[(Str, Str)], pre: &Pre, known: bool, cl: &Claims<N>) -> &'a str {
    if !known || rule(c.rows, pre, g, "").is_some() || arms.len() == 0 { return g }
    if arms.len() == 2 && sq(&arms[0].items).len() == 1 && let Item::Ask(a) = &sq(&arms[0].items)[0] { let (w, mut k) = (sq(&a.was), 0); while k < w.len() { if let Was::At(p) | Was::Map(p, _) = &w[k] && rule(c.rows, pre, st(p), "").is_some() { return st(p) } k += 1 } }
    let mut i = 0;
    while i < c.rows.len() {
        let f = sq(&c.rows[i].full);
        if same(c.rows[i].kind, Kind::Case) && f.len() == pre.m + 2 && starts_full(f, pre) && eq(st(&f[pre.m + 1]), st(&arms[0].key)) && let (Some(x), Some(y)) = (&c.rows[i].when, &arms[0].when) && one_rule(c, x, y, sq(&c.rows[i].reads), l, by, pre, cl) && !(arms.len() == 2 && no_old(c, &arms[0], pre, cl)) { return st(&f[pre.m]).split_at(1).1 }
        i += 1
    }
    g
} }
/// Every field of the arm is new.
{ fn no_old<const N: usize>(c: &Ctx, a: &Arm, pre: &Pre, cl: &Claims<N>) -> bool { let (l, mut i) = (sq(&a.items), 0); while i < l.len() { if let Item::Ask(q) = &l[i] && owner(c, q, pre, true, cl).is_some() { return false } i += 1 } true } }
/// What the old form let in from outside at this place, by its row and by every row above it.
{ fn old_out(rows: &[Row], at: &[Str]) -> u8 {
    let (mut i, mut out) = (0, 0);
    while i < rows.len() {
        let x = sq(&rows[i].at);
        if x.len() <= at.len() && !same(rows[i].kind, Kind::Case) {
            let (mut k, mut ok) = (0, true); while k < x.len() { if !eq(st(&x[k]), st(&at[k])) { ok = false } k += 1 }
            if ok { let (l, mut j) = (sq(&rows[i].limits), 0); while j < l.len() { if eq(st(&l[j].0), "outside") { let n = match &l[j].1 { Lit::Text(t) if eq(st(t), "nothing") => 2, _ => 1 }; if n > out { out = n } } j += 1 } }
        }
        i += 1
    }
    out
} }
{ fn ask<'a, const N: usize>(c: &Ctx<'a>, a: &'a Ask, pre: Pre<'a>, known: bool, second: bool, in_case: bool, cl: &mut Claims<'a, N>) -> Ok_ {
    let (key, found, out) = (st(&a.key), owner(c, a, &pre, known, cl), if a.outside as u8 > pre.out { a.outside as u8 } else { pre.out });
    let (w, mut k, mut absent, mut beyond) = (sq(&a.was), 0, false, false);
    while k < w.len() { match w[k] { Was::Absent(_) | Was::AbsentAsk => absent = true, Was::Nearest | Was::BeyondAsk => beyond = true, _ => {} } k += 1 }
    let Some((i, mark)) = found else {
        let made = same(a.kind, Kind::Record);
        if second && known && !absent && !made && matches!(a.absent, Absent::Refused) { return Err(cry(c, &[], &[key, " not at all, and now it is required.\nWrite `#[was(\"old name\")]` if it had another name, `#[was(absent = ..)]` for the value that older documents get, or `#[was(absent = ask)]`"])) }
        if made && let Some(s) = rf(&a.shape) { tri!(go(c, s, pre.then(key).under(out), false, second, cl)) }
        return Ok(())
    };
    let row = &c.rows[i];
    if mark.is_some() { if !second { if !eq(cl.marked[i], "") && !eq(cl.marked[i], key) { return Err(cry(c, sq(&row.at), &[", and both `", cl.marked[i], "` and `", key, "` take it"])) } cl.marked[i] = key } }
    else if known { let mut j = 0; while j < w.len() { if let Was::At(p) = &w[j] && let Some(q) = place(c.rows, &pre, &c.isl, st(p)) { cl.wish[i] = q } j += 1 } }
    let mut j = 0;
    while j < c.rows.len() { if one_address(row, &c.rows[j]) { cl.taken[j] = true; if beyond { cl.read[j] = true } } j += 1 }
    if let Some(k) = mark && let Was::Map(_, m) = &w[k] {
        with_all_below(c, i, cl);
        if second && same(row.kind, Kind::Bool) { let (m, mut j, mut t, mut f) = (sq(m), 0, false, false); while j < m.len() { match m[j].0 { Lit::Bool(true) => t = true, Lit::Bool(false) => f = true, _ => {} } j += 1 } if !(t && f) { return Err(cry(c, sq(&row.at), &[" as yes or no; `#[was(..)]` on `", key, "` must say what becomes of `true` and of `false`"])) } }
        return Ok(())
    }
    let own = in_arm(c.rows, i, &pre);
    if second {
        if own.is_none() && !in_case && cased(row, &pre) && matches!(a.absent, Absent::Refused) && !absent { return Err(cry(c, sq(&row.full), &[" only in some cases, and `", key, "` is always required now. Write `#[was(absent = ..)]` or `#[was(absent = ask)]`"])) }
        j = 0; // in the same arm there is one row; a field that comes from elsewhere has to read them all
        while j < c.rows.len() { if match own { Some(o) => o == j, None => one_address(row, &c.rows[j]) } { if own.is_some() || !in_case { cl.read[j] = true } tri!(compare(c, a, &c.rows[j], absent, beyond, out, cl)) } j += 1 }
    }
    if same(row.kind, Kind::Again) || same(a.kind, Kind::Json) {
        // any JSON takes every old value, and shows it
        let (root, mut j) = (pre_of(row), 0);
        while j < c.rows.len() { if second && !same(row.kind, Kind::Again) && secret(c.rows[j].kind) && starts(sq(&c.rows[j].at), &root) { return Err(cry(c, sq(&c.rows[j].at), &[" as a secret, and `", key, "` would show it. Take another name and `gone(..)`"])) } j += 1 }
        with_all_below(c, i, cl); return Ok(())
    }
    let at = match own { Some(o) => o, None => i };
    if let Some(s) = far(&a.shape) { tri!(go(c, s, pre_of(&c.rows[at]).under(if beyond { old_out(c.rows, sq(&c.rows[at].at)) } else { out }), true, second, cl)) }
    Ok(())
} }
{ fn compare<'a, const N: usize>(c: &Ctx<'a>, a: &'a Ask, row: &'a Row, absent: bool, beyond: bool, out: u8, cl: &mut Claims<'a, N>) -> Ok_ {
    let key = st(&a.key);
    if !(same(row.kind, a.kind) || (same(row.kind, Kind::Int) && same(a.kind, Kind::Float)) || same(row.kind, Kind::Again) || (same(a.kind, Kind::Json) && !secret(row.kind))) {
        if secret(row.kind) { return Err(cry(c, sq(&row.at), &[" as a secret, and `", key, "` would show it. Take another name and `gone(..)`"])) }
        if secret(a.kind) { if (!same(row.kind, Kind::Text) || old_out(c.rows, sq(&row.at)) < 2) && !beyond { return Err(cry(c, sq(&row.at), &[" as ", kind_name(row.kind), ", and `", key, "` is a secret: ", if same(row.kind, Kind::Text) { "an expression could stand there, and a secret takes none" } else { "the old values are none" }, ".\nWrite `#[was(beyond = ask)]`"])) } }
        else { return Err(cry(c, sq(&row.at), &[" as ", kind_name(row.kind), ", and `", key, "` is ", kind_name(a.kind), ".\nSay what the old values mean: `#[was(\"", key, "\", old => new, ..)]`"])) }
    }
    if matches!(a.absent, Absent::Refused) && !matches!(row.absent, Absent::Refused | Absent::Fill(_)) && !absent && !(same(a.kind, Kind::Record) && !matches!(row.absent, Absent::Null)) { return Err(cry(c, sq(&row.at), &[" as something that may be absent, and now it is required. Write `#[was(absent = ..)]` or `#[was(absent = ask)]`"])) }
    if matches!(a.absent, Absent::Fill(_)) && matches!(row.absent, Absent::Null) && !absent { return Err(cry(c, sq(&row.at), &[", and left out it meant nothing; `", key, "` left out means its default now.\nWrite `#[was(absent = ..)]` for what older documents get"])) }
    if !beyond { tri!(leaf(c, a, row, key, out, cl)) }
    let took = (same(row.kind, Kind::Text) || secret(row.kind)) && (!matches!(row.absent, Absent::Refused) || has(row, "empty"));
    if took && matches!(a.absent, Absent::Refused) && !a.empty && !absent && !beyond && (same(a.kind, Kind::Text) || secret(a.kind)) { return Err(cry(c, sq(&row.at), &[", and an empty text was an answer there; `", key, "` needs one now.\nWrite `#[ask(empty)]`, `#[was(absent = ..)]` for what an empty one becomes, or `#[was(beyond = ask)]`"])) }
    if let Some(Shape::List { row: r, .. } | Shape::Map { row: r, .. }) = far(&a.shape) && let Some(j) = place(c.rows, &pre_of(row), &c.isl, "*") {
        let star = &c.rows[j];
        cl.taken[j] = true; cl.read[j] = true;
        if !same(star.kind, r.kind) && !same(star.kind, Kind::Again) { return Err(cry(c, sq(&star.at), &[" as ", kind_name(star.kind), ", and now each row is ", kind_name(r.kind)])) }
        if !same(star.kind, Kind::Again) && !eq(st(&star.of), st(&r.name)) && (same(r.kind, Kind::Record) || same(r.kind, Kind::Choice)) { return Err(cry(c, sq(&star.at), &[" as `", st(&star.of), "`, and the type is now called `", st(&r.name), "`.\nWrite `#[form(name = \"", st(&star.of), "\")]` on it"])) }
        if !beyond { tri!(rules(c, star, key, sq(&a.each), "`#[was(beyond = ask)]`", &[], &Pre::ROOT, cl)) }
        if let Some(s) = row_shape(&a.shape) && !same(star.kind, Kind::Again) { tri!(island::<N>(&Ctx { rows: c.rows, isl: pre_of(star), title: c.title }, s)) }
    }
    Ok(())
} }
/// The limits of one place and its type.
{ fn leaf<const N: usize>(c: &Ctx, a: &Ask, row: &Row, key: &str, out: u8, cl: &Claims<N>) -> Ok_ {
    tri!(rules(c, row, key, sq(&a.facts), "`#[was(beyond = nearest)]` or `#[was(beyond = ask)]`", &[], &Pre::ROOT, cl));
    if out > old_out(c.rows, sq(&row.at)) && !secret(a.kind) && !same(a.kind, Kind::Use) { return Err(cry(c, sq(&row.at), &[", and `", key, "` takes ", if out == 2 { "nothing from outside" } else { "no expression" }, " now: stored ones would be refused. Write `#[was(beyond = ask)]`"])) }
    tri!(typed(c, row, key, &a.shape));
    Ok(())
} }
{ fn has(row: &Row, id: &str) -> bool { let (l, mut j) = (sq(&row.limits), 0); while j < l.len() { if eq(st(&l[j].0), id) { return true } j += 1 } false } }
{ fn wider(old: &Lit, new: &Lit) -> bool { if let (Some(a), Some(b)) = (interval(old), interval(new)) { return Dec::order(b.0, a.0) <= 0 && Dec::order(a.1, b.1) <= 0 } lit_eq(old, new) } }
/// Every limit of today was there, as wide or tighter.
{ fn rules<const N: usize>(c: &Ctx, row: &Row, key: &str, facts: &[Fact], cure: &str, items: &[Item], pre: &Pre, cl: &Claims<N>) -> Ok_ {
    let (l, mut i) = (sq(&row.limits), 0);
    while i < facts.len() {
        if let Heard::Known(w) = &facts[i].word && w.is_limit() {
            let (mut j, mut ok) = (0, false);
            while j < l.len() { if eq(st(&l[j].0), w.id) && (wider(&l[j].1, &facts[i].arg) || one_names(c, &l[j].1, &facts[i].arg, items, pre, cl)) { ok = true } j += 1 }
            if !ok { return Err(cry(c, sq(&row.full), &[", and the limit `", w.id, "` of `", key, "` is new or tighter: stored values may break it.\nWrite ", cure])) }
        }
        i += 1
    }
    Ok(())
} }
/// A rule between fields names keys. A field that is only called otherwise now is the same field.
{ fn one_names<const N: usize>(c: &Ctx, old: &Lit, new: &Lit, items: &[Item], pre: &Pre, cl: &Claims<N>) -> bool {
    let (Lit::List(a), Lit::List(b)) = (old, new) else { return false };
    let (a, b, mut i) = (sq(a), sq(b), 0);
    if a.len() != b.len() || a.len() == 0 || items.len() == 0 { return false }
    while i < a.len() {
        let (Lit::Text(x), Lit::Text(y)) = (&a[i], &b[i]) else { return false };
        let Some(q) = stored(items, st(y)) else { return false };
        let Some((o, _)) = owner(c, q, pre, true, cl) else { return false };
        let at = sq(&c.rows[o].at);
        if at.len() == 0 || !eq(st(&at[at.len() - 1]), st(x)) { return false }
        i += 1
    }
    true
} }
{ fn typed(c: &Ctx, row: &Row, key: &str, shape: &Ref) -> Ok_ {
    match rf(shape) {
        Some(Shape::Named { id, .. }) if !eq(st(id), st(&row.of)) => return Err(cry(c, sq(&row.at), &[", and `", key, "` is now a `", st(id), "`: stored values may not be one. Write `#[was(beyond = ask)]`"])),
        Some(Shape::Use(of)) if !eq(st(of), st(&row.of)) => return Err(cry(c, sq(&row.at), &[" as a component `", st(&row.of), "`, and now it is `", st(of), "`"])),
        Some(Shape::Int { lo, hi }) => { let (l, mut j) = (sq(&row.limits), 0); while j < l.len() { if eq(st(&l[j].0), "int") && let Some((a, b)) = interval(&l[j].1) && (Dec::order(Dec::int(*lo), a) > 0 || Dec::order(Dec::int(*hi), b) < 0) { return Err(cry(c, sq(&row.at), &[" in a larger number type than `", key, "`. Write `#[was(beyond = nearest)]` or `#[was(beyond = ask)]`"])) } j += 1 } }
        _ => {}
    }
    Ok(())
} }
/// The row itself was read by nobody, and the record that holds it was.
{ fn left_arm<const N: usize>(rows: &[Row], i: usize, cl: &Claims<N>) -> bool {
    let (me, mut j) = (sq(&rows[i].full), 0);
    while j < rows.len() {
        let up = sq(&rows[j].full);
        if j != i && !cl.read[j] && !same(rows[j].kind, Kind::Case) && !same(rows[j].kind, Kind::Arm) && up.len() < me.len() && up.len() > 0 { let (mut k, mut ok) = (0, true); while k < up.len() { if !eq(st(&up[k]), st(&me[k])) { ok = false } k += 1 } if ok { return false } }
        j += 1
    }
    true
} }
/// The root, or the rows of one list: every place below it has one owner here, and every owner can read it.
{ fn island<const N: usize>(c: &Ctx, s: &Shape) -> Ok_ {
    let (rows, mut cl) = (c.rows, Claims::<N>::NONE);
    tri!(go(c, s, c.isl, true, false, &mut cl));
    tri!(go(c, s, c.isl, true, true, &mut cl));
    let mut i = 0;
    while i < rows.len() {
        let (mut j, mut n, at) = (cl.wish[i], 0, sq(&rows[i].at));
        while j != usize::MAX && n < 8 { if j == i { return Err(cry(c, at, &[", and the fields here only change names among themselves: old and new documents look alike.\nTake a new name for one of them"])) } j = cl.wish[j]; n += 1 }
        if cl.taken[i] && !cl.read[i] && !same(rows[i].kind, Kind::Case) && !same(rows[i].kind, Kind::Arm) && starts(at, &c.isl) && at.len() > c.isl.n && !foreign(at, &c.isl) && cased(&rows[i], &c.isl) && left_arm(rows, i, &cl) {
            let last = st(&at[at.len() - 1]);
            return Err(cry(c, sq(&rows[i].full), &[", and that arm does not ask it any more: stored answers would go aside.\nIf that is meant, write `#[was(beyond = ask)]` on a field `", last, "` that is left"]))
        }
        if !cl.taken[i] && !same(rows[i].kind, Kind::Case) && starts(at, &c.isl) && at.len() > c.isl.n && !foreign(at, &c.isl) && !(at.len() == c.isl.n + 1 && eq(st(&at[c.isl.n]), "*")) {
            let last = st(&at[at.len() - 1]);
            return Err(cry(c, at, &[", and nothing here reads it.\nIf it was renamed, write `#[was(\"", last, "\")]` on what takes its place; if it is gone, `#[form(gone(\"", last, "\"))]` on the type that had it"]))
        }
        i += 1
    }
    Ok(())
} }
}
/// rustc runs this for each released form; the row type of a list checks its own part.
#[track_caller]
pub const fn covers<const N: usize>(title: &str, rows: &'static [Row; N], s: &Shape) {
    const { assert!(N <= MOST, "a released form has more than 600 places") }
    if let Err(e) = konst::island::<N>(&Ctx { rows, isl: Pre::ROOT, title }, s) { e.cry() }
}
/// The same for a form that a person changes: what the change does to answers given under the old form.
pub fn covers_now(title: &str, old: &Release, new: &Shape) -> Result<(), String> { if old.rows.len() > MOST { return Err("too many places".into()) } run::island::<MOST>(&Ctx { rows: &old.rows, isl: Pre::ROOT, title }, new).map_err(|e| e.text()) }

// ---------- the lock as text ----------
fn lit_text(l: &Lit) -> String { match l { Lit::Null => "null".into(), Lit::Bool(b) => b.to_string(), Lit::Int(i) => i.to_string(), Lit::Dec(d) => format!("dec(\"{d}\")"), Lit::Text(s) => format!("{:?}", &**s), Lit::Arm(s) => format!("arm({:?})", &**s), Lit::List(l) => format!("[{}]", l.iter().map(lit_text).collect::<Vec<_>>().join(",")) } }
fn rule_text(c: &Cond) -> String {
    let many = |l: &Seq<Cond>| l.iter().map(rule_text).collect::<Vec<_>>().join(", ");
    match c { Cond::Is(b) => format!("Is({b})"), Cond::Strange(s) => format!("Strange({:?})", &**s), Cond::All(l) => format!("All({})", many(l)), Cond::Any(l) => format!("Any({})", many(l)), Cond::Not(l) => format!("Not({})", many(l)), Cond::Test { read, op, arg } => format!("{op:?}({:?}, {})", &**read, lit_text(arg)) }
}
fn line(r: &Row) -> String {
    let absent = match &r.absent { _ if r.kind == Kind::Case => String::new(), Absent::Refused => "required".into(), Absent::Null => "null".into(), Absent::Empty => "empty".into(), Absent::Keep => "keep".into(), Absent::Fill(l) => format!("={}", lit_text(l)) };
    let mut s = format!("/{}\t{}\t{}\t{absent}", r.full.iter().map(|s| esc(s)).collect::<Vec<_>>().join("/"), format!("{:?}", r.kind).to_lowercase(), &*r.of);
    for (w, l) in r.limits.iter() { s += &format!("\t{w}={}", lit_text(l)) }
    for (n, at) in r.reads.iter() { s += &format!("\t@{n}={at}") }
    s
}
fn limited(facts: &[&[Fact]], s: &Shape, a: Option<&Ask>) -> Seq<(Str, Lit)> {
    let mut l: Vec<(Str, Lit)> = facts.iter().flat_map(|l| l.iter()).filter(|f| f.is_limit()).map(|f| (f.id().into(), f.arg.clone())).collect();
    if let Shape::Record(r) = s { l.extend(r.facts.iter().filter(|f| f.is_limit()).map(|f| (f.id().into(), f.arg.clone()))) }
    if let Some(a) = a { match a.outside { Outside::Any => {} Outside::Data => l.push((Str::S("outside"), Lit::Text(Str::S("data")))), Outside::Nothing => l.push((Str::S("outside"), Lit::Text(Str::S("nothing")))) } if a.empty { l.push((Str::S("empty"), Lit::Bool(true))) } }
    if matches!(s, Shape::Choice { wire: Wire::Beside, .. }) { l.push((Str::S("wire"), Lit::Text(Str::S("beside")))) }
    if let Shape::Int { lo, hi } = s { l.push((Str::S("int"), Lit::List(vec![Lit::Int(*lo), Lit::Int(*hi)].into()))) }
    l.into()
}
fn of(s: &Shape) -> Str { match s { Shape::Record(_) | Shape::Choice { .. } | Shape::Named { .. } | Shape::Unknown { .. } => s.title().into(), Shape::Use(u) => u.clone(), _ => Str::S("") } }
#[derive(Clone, Default)]
struct Way { at: Vec<Str>, full: Vec<Str> }
impl Way {
    fn then(&self, k: &str) -> Way { let mut w = self.clone(); w.at.push(k.into()); w.full.push(k.into()); w }
    fn case(&self, g: &str, k: &str) -> Way { let mut w = self.clone(); w.full.extend([format!("?{}", group(g)).as_str().into(), k.into()]); w }
    fn row(&self, kind: Kind, of: Str, absent: Absent, limits: Seq<(Str, Lit)>) -> Row { Row { at: self.at.clone().into(), full: self.full.clone().into(), kind, of, absent, limits, when: None, reads: Seq::S(&[]) } }
    fn text(&self) -> String { self.at.iter().map(|s| format!("/{}", esc(s))).collect() }
}
type Names = Vec<(Str, String)>;
/// `on`: types that are open above, by their table, with the place where they stand.
fn rows(s: &Shape, each: &[Fact], w: &Way, names: &Names, on: &mut Vec<(usize, String)>, out: &mut Vec<Row>) {
    match s {
        Shape::Record(r) => { on.push((ptr(s), w.text())); item_rows(&r.items, w, &mut names.clone(), on, out); on.pop(); }
        Shape::Choice { arms, .. } => { on.push((ptr(s), w.text())); for a in arms.iter() { let w = w.then(&a.key); out.push(w.row(Kind::Arm, Str::S(""), Absent::Refused, limited(&[&a.facts], &Shape::Json, None))); item_rows(&a.items, &w, &mut vec![], on, out) } on.pop(); }
        Shape::List { of: o, row } | Shape::Map { of: o, row } => { let w = w.then("*"); if let Some((_, p)) = on.iter().find(|x| x.0 == ptr(o)) { out.push(w.row(Kind::Again, p.as_str().into(), Absent::Refused, Seq::S(&[]))) } else { out.push(w.row(row.kind, of(o), Absent::Refused, limited(&[each], o, None))); rows(o, &[], &w, names, on, out) } }
        Shape::Named { over, .. } => rows(over, each, w, names, on, out),
        Shape::Text | Shape::Bool | Shape::Json | Shape::Secret | Shape::Float | Shape::Int { .. } | Shape::Use(_) | Shape::Cases { .. } | Shape::Unknown { .. } | Shape::File | Shape::Loaded => {}
    }
}
fn item_rows(items: &[Item], w: &Way, names: &mut Names, on: &mut Vec<(usize, String)>, out: &mut Vec<Row>) {
    let lead = |names: &Names, reads: &Reads, by: &[(Str, Str)]| -> Names { reads.iter().map(|(p, _)| { let from = bound(by, p); let (h, t) = from.split_once('/').map_or((&**from, String::new()), |(h, t)| (h, format!("/{t}"))); (p.clone(), names.iter().rev().find(|n| *n.0 == *h).map_or_else(|| format!("?{p}"), |n| format!("{}{t}", n.1))) }).collect() };
    for i in items { match i {
        Item::Ask(a) => {
            let w = w.then(&a.key);
            names.push((a.rust.clone(), w.text()));
            if let Some((_, p)) = on.iter().find(|x| x.0 == ptr(&a.shape)) { out.push(w.row(Kind::Again, p.as_str().into(), a.absent.clone(), limited(&[&a.facts], &Shape::Json, Some(a)))); continue }
            out.push(w.row(a.kind, of(&a.shape), a.absent.clone(), limited(&[&a.facts], &a.shape, Some(a))));
            rows(&a.shape, &a.each, &w, &lead(names, &a.reads, &a.by), on, out)
        }
        Item::Cases { rust, by, shape } => if let Shape::Cases { arms, reads, .. } = &**shape {
            let inner = lead(names, reads, by);
            let flat = arms.len() == 1 && arms[0].when.is_none();
            for a in arms.iter() {
                let w = if flat { w.clone() } else { w.case(rust, &a.key) };
                if !flat { out.push(Row { when: a.when.clone(), of: a.when.as_ref().map_or(Str::S("nothing before it holds"), |c| rule_text(c).as_str().into()), reads: inner.iter().map(|(n, p)| (n.clone(), Str::from(p.as_str()))).collect::<Vec<_>>().into(), ..w.row(Kind::Case, Str::S(""), Absent::Refused, limited(&[&a.facts], &Shape::Json, None)) }) }
                item_rows(&a.items, &w, &mut inner.clone(), on, out)
            }
        }
    } }
}
/// A form as it is now, as a release: for the lock, and for a form without a Rust type that is about to change.
pub fn release(n: u32, s: &Shape) -> Release {
    let mut l = vec![Way::default().row(crate::walk::kind_of_any(s), of(s), Absent::Refused, limited(&[], s, None))];
    rows(s, &[], &Way::default(), &vec![], &mut vec![], &mut l);
    Release { n, id: digest(&l.iter().map(line).collect::<Vec<_>>().join("\n")).as_str().into(), rows: l.into() }
}
/// The name of a content (FNV-1a; the real crate takes SHA-256). The macro computes the same over the lock, so an old section that somebody edits is noticed.
pub fn digest(s: &str) -> String { format!("{:016x}", s.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |h, b| (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3))) }
/// One section of `forms.lock`. The release tool appends it when the form has changed, and never takes one away that has gone out.
pub fn lock_text(id: &str, n: u32, s: &Shape) -> String { let r = release(n, s); format!("[{id}@{n} {}]\n{}\n", r.id, r.rows.iter().map(line).collect::<Vec<_>>().join("\n")) }
/// The number and the id of the form as it is now: a released one, or the next number if something changed.
pub fn current(releases: &[Release], s: &Shape) -> (u32, String) { let id = release(0, s).id; (releases.iter().find(|r| r.id == id).map_or_else(|| releases.iter().map(|r| r.n).max().unwrap_or(0) + 1, |r| r.n), id.to_string()) }

// ---------- moving a document ----------
/// Addresses only, never a value.
#[derive(Debug, Clone, PartialEq)]
pub enum Change {
    Moved { from: String, to: String },
    /// The value has the new spelling, or its expression carries the table.
    Mapped { at: String },
    /// Absent meant this under the older form.
    OldDefault { at: String },
    Set { at: String }, Nearest { at: String }, Gone { at: String },
    /// A person has to answer.
    Asks { at: String },
    /// The whole value is computed and its result still has the older form.
    ComputedWhole { at: String },
    /// The older form has no such place. Not carried over.
    Left { at: String },
    /// Under the old rule this arm held, under the new one these can. `was: None`: an expression decides.
    OtherArm { at: String, was: Option<String>, now: Vec<String> },
    /// The value applied under the old form and its place does not apply now. It stays in the draft and goes no further.
    Aside { at: String },
    /// An expression decides which arm holds, and one more arm reads this value now. It stays, because another arm needs it.
    NowRead { at: String },
    /// The value did not apply under the old form, and its place always applies now. Not carried over.
    WasAside { at: String },
    /// A kept secret stands at another place now. `Vault::moved` lets it.
    Held { id: String, from: String, to: String },
}
struct Expect { at: String, was: Option<String>, changed: bool }
struct Up<'a> { c: Ctx<'a>, data: &'a Value, sources: Vec<Option<Source>>, out: Vec<Source>, changes: Vec<Change>, whole: BTreeSet<String>, open: BTreeSet<String>, expect: Vec<Expect>, held: Vec<(String, String, String)>, /** applied under the old rules, by today's address */ lived: BTreeSet<String>, /** did not apply */ dormant: BTreeMap<String, String>, seen: BTreeMap<String, Value>, seen_now: BTreeMap<String, Value>, /** inside a type that holds itself */ folded: usize }
type At<'x, 'a> = (Pre<'a>, &'x str, &'x Claims<'a, MOST>);

pub fn upgrade<T: Root>(d: Draft) -> Result<(Draft, Vec<Change>), String> { upgrade_from(T::RELEASES, &Ref::Const(T::SHAPE), d) }
/// The same for a form without a Rust type: its releases are `release(n, &old)`, its marks stand in its document.
pub fn upgrade_from(releases: &[Release], shape: &Ref, d: Draft) -> Result<(Draft, Vec<Change>), String> {
    let (now, id) = current(releases, shape);
    let same_n: Vec<_> = releases.iter().filter(|r| r.n == d.release).collect();
    let r = match &d.form {
        Some(f) if *f == id => return Ok((d, vec![])),
        Some(f) => releases.iter().find(|r| *r.id == **f).ok_or_else(|| format!("the document answers the form {f} (it was called release {}), which is not in the lock. Was that release withdrawn? Put its section back", d.release))?,
        None if d.release == now && same_n.iter().all(|r| *r.id == *id) => return Ok((d, vec![])),
        None => match same_n[..] { [r] if d.release != now => r, [] => return Err(format!("release {} of this form is not known here (this build has {now})", d.release)), _ => return Err(format!("there are two releases {}, and the document does not say which form it answers", d.release)) },
    };
    let mut up = Up { c: Ctx { rows: &r.rows, isl: Pre::ROOT, title: "" }, data: &d.data, sources: d.sources.into_iter().map(Some).collect(), out: vec![], changes: vec![], whole: BTreeSet::new(), open: BTreeSet::new(), expect: vec![], held: vec![], lived: BTreeSet::new(), dormant: BTreeMap::new(), seen: d.seen, seen_now: BTreeMap::new(), folded: 0 };
    let data = up.island(shape, Pre::ROOT, "", "");
    up.left(&d.data, "");
    let lost: Vec<_> = up.sources.iter().flatten().map(|s| s.path().to_owned()).collect();
    for at in lost { if !up.changes.contains(&Change::Left { at: at.clone() }) && !up.whole.iter().any(|w| *w == at || below(&at, w)) { up.changes.push(Change::Left { at }) } }
    up.out.sort_by(|a, b| a.path().cmp(b.path()));
    let mut changes = up.changes;
    let mut new = Draft { release: now, form: Some(id), data, sources: up.out, seen: up.seen_now };
    if !up.expect.is_empty() || !up.held.is_empty() || !up.lived.is_empty() || !up.dormant.is_empty() {
        let raw = walk(shape.clone(), new.clone(), &Env::new()); // the one judge says which arm holds now, and what the form calls the place of a secret
        let cases = raw.cases;
        for (id, from, to) in up.held { for to in raw.stay.get(&to).into_iter().flat_map(|s| &s.1) { if from != *to { changes.push(Change::Held { id: id.clone(), from: from.clone(), to: to.clone() }) } } }
        for e in up.expect { let now = cases.get(&e.at).cloned().unwrap_or_default(); if now.is_empty() { continue } if match &e.was { Some(w) => now != [w.clone()], None => e.changed } { changes.push(Change::OtherArm { at: e.at, was: e.was, now }) } }
        let up_of = |p: &str| p.rsplit_once('/').map_or(String::new(), |x| x.0.to_owned());
        for at in raw.aside_.iter().filter(|a| up.lived.contains(*a)) { if !changes.iter().any(|c| matches!(c, Change::OtherArm { at: g, .. } if up_of(g) == up_of(at))) { changes.push(Change::Aside { at: at.clone() }) } }
        // what did not apply does not begin to count because the form has changed
        for (at, from) in &up.dormant { if new.data.pointer(at).is_some() && !raw.aside_.iter().any(|a| a == at || below(at, a)) { crate::walk::remove(&mut new.data, at); new.sources.retain(|s| s.path() != at && !below(s.path(), at)); changes.push(Change::WasAside { at: from.clone() }) } }
    }
    Ok((new, changes))
}
/// Every ask with its steps through computed arms.
type Steps = Vec<Vec<String>>;
fn cased_asks<'s>(items: &'s [Item], w: &mut Steps, out: &mut Vec<(Steps, &'s Ask)>) {
    for i in items { match i { Item::Ask(a) => out.push((w.clone(), a)), Item::Cases { shape, .. } => if let Shape::Cases { arms, .. } = &**shape { for a in arms.iter() { let flat = arms.len() == 1 && a.when.is_none(); if !flat { w.push(vec![]); w.push(std::iter::once(&a.key).chain(a.was.iter()).map(|k| k.to_string()).collect()) } cased_asks(&a.items, w, out); if !flat { w.pop(); w.pop(); } } } } }
}
fn cased_row(r: &Row, from: usize) -> bool { r.full[from.min(r.full.len())..].iter().any(|s| s.starts_with('?')) }
impl<'a> Up<'a> {
    fn left(&mut self, v: &Value, at: &str) {
        if self.whole.contains(at) { return }
        if !self.open.contains(at) { self.changes.push(Change::Left { at: at.into() }); return }
        match v { Value::Object(m) => for (k, v) in m { self.left(v, &format!("{at}/{}", esc(k))) }, Value::Array(l) => for (i, v) in l.iter().enumerate() { self.left(v, &format!("{at}/{i}")) }, _ => {} }
    }
    /// A root, or one row of a list.
    fn island(&mut self, s: &Shape, isl: Pre<'a>, ptr: &str, to: &str) -> Value {
        let mut mine = Claims::<MOST>::NONE; // the marks of today's form are borrowed for this call only
        { let mut cl = Claims::<MOST>::NONE; let _ = run::go(&Ctx { rows: self.c.rows, isl, title: "" }, s, isl, true, false, &mut cl); for i in 0..MOST { mine.taken[i] = cl.taken[i]; mine.wish[i] = cl.wish[i]; if !cl.marked[i].is_empty() { mine.marked[i] = "claimed" } } }
        self.value(s, &(isl, ptr, &mine), isl, ptr, to)
    }
    /// The address of a row in this document: arms become their wire.
    fn locate(&self, isl: &Pre<'_>, ptr: &str, at: &[Str]) -> Option<String> {
        let mut p = ptr.to_owned();
        for i in isl.n..at.len() {
            let arm = self.c.rows.iter().any(|r| *r.at == at[..=i] && r.kind == Kind::Arm);
            if !arm { p = format!("{p}/{}", esc(&at[i])); continue }
            let v = self.data.pointer(&p)?;
            if v.get("mode").and_then(Value::as_str) == Some(&*at[i]) { if !self.beside(&at[..i]) { p += "/value" } } else if v.as_object().is_some_and(|m| m.len() == 1 && m.contains_key(&*at[i])) { p = format!("{p}/{}", at[i]) } else { return None }
        }
        Some(p)
    }
    fn beside(&self, at: &[Str]) -> bool { self.c.rows.iter().any(|r| *r.at == *at && run::has(r, "wire")) }
    /// What the old form called the place of a kept secret: the same steps as the walk, over the rows of the lock.
    fn old_place(&self, ptr: &str) -> Option<String> {
        let find = |p: &str| self.c.rows.iter().find(|r| r.kind != Kind::Case && r.at.iter().map(|s| format!("/{}", esc(s))).collect::<String>() == p);
        let (mut at, mut place, mut real, mut way, mut turns) = (String::new(), String::new(), String::new(), ptr.split('/').skip(1).peekable(), 0);
        loop {
            let r = find(&at)?;
            if r.kind == Kind::Again { at = r.of.to_string(); turns += 1; if turns > 200 { return None } continue }
            if way.peek().is_none() { return Some(place) }
            let (seg, name) = if r.kind == Kind::Choice && let Some(arm) = self.data.pointer(&real)?.get("mode") {
                let arm = esc(arm.as_str()?);
                if !run::has(r, "wire") { real = format!("{real}/{}", way.next()?) }
                (arm.clone(), arm)
            } else { let k = way.next()?; real = format!("{real}/{k}"); match r.kind { Kind::List => ("*".into(), "*".into()), Kind::Map => ("*".into(), k.into()), _ => (k.to_owned(), k.to_owned()) } };
            at = format!("{at}/{seg}"); place = format!("{place}/{name}");
        }
    }
    // ----- the old rules -----
    /// What an old rule read at `path` (a place of the lock), as seen from `ptr`.
    fn old_answer(&self, path: &str, ptr: &str) -> Node {
        if self.folded > 0 { return Node::Wait }
        let Some(row) = self.c.rows.iter().find(|r| r.kind != Kind::Case && r.at.iter().map(|s| format!("/{}", esc(s))).collect::<String>() == path) else { return Node::Wait };
        let (mut p, real) = (String::new(), ptr.split('/').skip(1).collect::<Vec<_>>());
        for i in 0..row.at.len() {
            if *row.at[i] == *"*" { let n = p.matches('/').count(); let Some(k) = real.get(n).filter(|_| p.is_empty() || ptr.starts_with(&p)) else { return Node::Wait }; p = format!("{p}/{k}"); continue }
            let Some(q) = self.locate(&{ let mut x = Pre::ROOT; x.n = i; x }, &p, &row.at[..=i]) else { return Node::Null }; p = q
        }
        if self.sources.iter().flatten().chain(&self.out).any(|s| s.path() == p || s.path() == format!("{p}/mode")) || self.computed(&p) { return Node::Wait }
        match self.data.pointer(&p).filter(|v| !v.is_null()) {
            Some(v) if row.kind == Kind::Choice => v.as_str().or_else(|| v.get("mode").and_then(Value::as_str)).or_else(|| v.as_object().and_then(|m| m.keys().next()).map(String::as_str)).map_or(Node::Wait, |k| Node::Choice { arm: k.into(), fields: Fields::default() }),
            Some(v) => json_node(v),
            None => match &row.absent { Absent::Fill(Lit::Arm(k)) => Node::Choice { arm: k.clone(), fields: Fields::default() }, Absent::Fill(l) => json_node(&lit_json(l)), Absent::Empty => Node::List(vec![]), _ => Node::Null },
        }
    }
    /// A source that was moved already has its new address, so ask the document: it is null and somebody has taken the source.
    fn computed(&self, p: &str) -> bool { self.whole.contains(&format!("source {p}")) }
    /// The arm that held in this group. `None`: something waits, or the old rule is not known here.
    fn old_arm(&self, pre: &Pre<'_>, g: &str, ptr: &str) -> Option<&'a str> {
        for r in self.c.rows.iter().filter(|r| r.kind == Kind::Case && r.full.len() == pre.m + 2 && run::starts_full(&r.full, pre) && is_group(&r.full[pre.m], g)) {
            let scope: Vec<_> = r.reads.iter().map(|(n, p)| (n.clone(), self.old_answer(p, ptr))).collect();
            match r.when.as_ref().map_or(Tell::Yes, |c| c.tell(&scope)) { Tell::Yes => return Some(&r.full[pre.m + 1]), Tell::No => {} Tell::Waits | Tell::Strange => return None }
        }
        None
    }
    /// Whether the row applied, by every computed arm above it.
    fn applied(&self, r: &Row, ptr: &str) -> Option<bool> {
        let (mut pre, mut i, mut all) = (Pre::ROOT, 0, Some(true));
        while i < r.full.len() {
            if r.full[i].starts_with('?') { match self.old_arm(&pre, &r.full[i][1..], ptr) { Some(a) if *a == *r.full[i + 1] => {} Some(_) => return Some(false), None => all = None } pre = pre.arm(&r.full[i], &r.full[i + 1]); i += 2 } else { pre = pre.then(&r.full[i]); i += 1 }
        }
        all
    }

    fn source(&mut self, from: &str, to: &str, then: Option<Vec<(Value, Value)>>) -> bool {
        let Some(i) = self.sources.iter().position(|s| s.as_ref().is_some_and(|s| s.path() == from)) else { return false };
        let Some(mut s) = self.sources[i].take() else { return false };
        self.whole.insert(format!("source {from}"));
        *s.path_mut() = to.into();
        if let Some(new) = then { match &mut s { Source::Expression { then, .. } => *then = if then.is_empty() { new } else { then.iter().map(|(a, b)| (a.clone(), new.iter().find(|n| n.0 == *b).map_or(b.clone(), |n| n.1.clone()))).collect() }, _ => self.changes.push(Change::Asks { at: to.into() }) } }
        self.out.push(s);
        true
    }
    fn value(&mut self, s: &Shape, i: &At<'_, 'a>, pre: Pre<'a>, from: &str, to: &str) -> Value {
        if self.source(from, to, None) {
            self.whole.insert(from.into());
            let mut l = vec![]; if let Shape::Record(r) = s { asks(&r.items, &mut l) } if let Shape::Choice { arms, .. } = s { for a in arms.iter() { asks(&a.items, &mut l) } }
            if l.iter().any(|a| !a.was.is_empty()) { self.changes.push(Change::ComputedWhole { at: to.into() }) }
            return Value::Null;
        }
        let Some(v) = self.data.pointer(from) else { return Value::Null };
        match (s, v) {
            (Shape::Record(r), Value::Object(_)) => { self.open.insert(from.into()); self.gone(&r.gone, i, &pre); let mut m = Map::new(); self.items(&r.items, i, pre, true, to, &mut m); m.into() }
            (Shape::Choice { arms, wire, .. }, v) => {
                let tag = (format!("{from}/mode"), format!("{to}/mode"));
                if self.sources.iter().flatten().any(|s| s.path() == tag.0) { self.changes.push(Change::ComputedWhole { at: to.into() }); return self.carry(v, from, to) }
                let (old, body) = match v { Value::String(k) => (k.as_str(), from.to_owned()), Value::Object(m) if m.contains_key("mode") => (m["mode"].as_str().unwrap_or(""), if *wire == Wire::Beside { from.to_owned() } else { format!("{from}/value") }), Value::Object(m) if m.len() == 1 => { let k = m.keys().next().map_or("", String::as_str); (k, format!("{from}/{}", esc(k))) } _ => ("", String::new()) };
                match arms.iter().find(|a| run::old_arm(&self.c, a, &pre) == Some(old)) {
                    Some(a) => {
                        self.open.extend([from.to_owned(), body]); self.whole.insert(tag.0);
                        if *a.key != *old { self.changes.push(Change::Mapped { at: to.into() }) }
                        let rows = self.c.rows;
                        let deep = pre.then(rows.iter().find_map(|r| (r.at.len() == pre.n + 1 && *r.at[pre.n] == *old).then(|| &*r.at[pre.n])).unwrap_or(""));
                        let mut m = Map::new();
                        if !a.items.is_empty() { self.items(&a.items, i, deep, true, &match wire { Wire::Tagged => format!("{to}/value"), Wire::Outer => format!("{to}/{}", esc(&a.key)), Wire::Name | Wire::Beside => to.into() }, &mut m) }
                        match wire { Wire::Beside => { m.insert("mode".into(), json!(&*a.key)); m.into() } Wire::Name => json!(&*a.key), Wire::Tagged if a.items.is_empty() => json!({"mode": &*a.key}), Wire::Tagged => json!({"mode": &*a.key, "value": m}), Wire::Outer => json!({&*a.key: m}) } }
                    None => { self.changes.push(Change::Asks { at: to.into() }); self.carry(v, from, to) }
                }
            }
            (Shape::List { of, .. }, Value::Array(l)) => { self.open.insert(from.into()); let star = self.star(pre); (0..l.len()).map(|n| self.row(of, star, &format!("{from}/{n}"), &format!("{to}/{n}"))).collect() }
            (Shape::Map { of, .. }, Value::Object(m)) => { self.open.insert(from.into()); let star = self.star(pre); m.keys().map(|k| (k.clone(), self.row(of, star, &format!("{from}/{}", esc(k)), &format!("{to}/{}", esc(k))))).collect::<Map<_, _>>().into() }
            (Shape::Named { over, .. }, _) => self.value(over, i, pre, from, to),
            // leaves, and what does not fit: the check says so afterwards
            (_, v) => { if let Some(id) = held(v) { if let Some(place) = self.old_place(from) { self.held.push((id.into(), place, to.into())) } } if let Some(d) = self.seen.get(from) { self.seen_now.insert(to.into(), d.clone()); } self.carry(v, from, to) }
        }
    }
    fn carry(&mut self, v: &Value, from: &str, to: &str) -> Value { self.whole.insert(from.into()); for n in 0..self.sources.len() { if let Some(p) = self.sources[n].as_ref().map(|s| s.path().to_owned()) && below(&p, from) { self.source(&p, &format!("{to}{}", &p[from.len()..]), None); } } v.clone() }
    fn row(&mut self, of: &Shape, star: Option<(Pre<'a>, bool)>, from: &str, to: &str) -> Value { match star { Some((p, fold)) => { self.folded += usize::from(fold); let v = self.island(of, p, from, to); self.folded -= usize::from(fold); v } None => { let v = self.data.pointer(from).cloned().unwrap_or_default(); self.carry(&v, from, to) } } }
    /// The rows of a list; of a type that holds itself: the place where the lock described it first.
    fn star(&self, pre: Pre<'a>) -> Option<(Pre<'a>, bool)> { let rows = self.c.rows; let r = &rows[run::place(rows, &pre, &pre, "*")?]; Some((self.first(r), r.kind == Kind::Again)) }
    fn first(&self, r: &'a Row) -> Pre<'a> { let rows = self.c.rows; if r.kind != Kind::Again { return run::pre_of(r) } rows.iter().find(|x| x.kind != Kind::Case && x.at.iter().map(|s| format!("/{}", esc(s))).collect::<String>() == *r.of).map_or(Pre::ROOT, run::pre_of) }
    fn gone(&mut self, l: &[Str], i: &At<'_, 'a>, pre: &Pre<'a>) {
        for g in l { if let Some(r) = run::place(self.c.rows, pre, &i.0, g) && let Some(p) = self.locate(&i.0, i.1, &self.c.rows[r].at) && self.data.pointer(&p).is_some() { self.whole.insert(p.clone()); self.changes.push(Change::Gone { at: p }) } }
    }
    fn items(&mut self, items: &[Item], i: &At<'_, 'a>, pre: Pre<'a>, known: bool, to: &str, out: &mut Map<String, Value>) {
        if known { for x in items { if let Item::Cases { rust, by, shape } = x && let Shape::Cases { arms, .. } = &**shape && run::rule(self.c.rows, &pre, rust, "").is_some() {
            let was = self.old_arm(&pre, rust, i.1).map(|w| arms.iter().find(|a| *a.key == *w || a.was.iter().any(|x| **x == *w)).map_or(w.to_owned(), |a| a.key.to_string()));
            let c = Ctx { rows: self.c.rows, isl: i.0, title: "" };
            let changed = arms.iter().any(|a| !run::rule(c.rows, &pre, rust, &a.key).is_some_and(|r| match (&c.rows[r].when, &a.when) { (None, None) => true, (Some(x), Some(y)) => run::one_rule(&c, x, y, &c.rows[r].reads, items, by, &pre, i.2), _ => false }));
            self.expect.push(Expect { at: format!("{to}/{rust}"), was, changed });
        } } }
        let mut l = vec![]; cased_asks(items, &mut vec![], &mut l);
        for (_, a) in &l { if !out.contains_key(&*a.key) { let of: Vec<_> = l.iter().filter(|x| x.1.key == a.key).collect(); if let Some(v) = self.ask(&of, i, pre, known, &format!("{to}/{}", esc(&a.key))) { out.insert(a.key.to_string(), v); } } }
    }
    /// `asks`: one key of the new form; in several arms it may stand several times.
    fn ask(&mut self, of: &[&(Steps, &Ask)], i: &At<'_, 'a>, pre: Pre<'a>, known: bool, to: &str) -> Option<Value> {
        let c = Ctx { rows: self.c.rows, isl: i.0, title: "" };
        let hit = of.iter().find_map(|(_, a)| run::owner(&c, a, &pre, known, i.2).map(|o| (*a, o)));
        let set = |up: &mut Self, a: &Ask| match a.was.iter().find_map(|w| match w { Was::Absent(l) => Some(Some(l)), Was::AbsentAsk => Some(None), _ => None }) {
            Some(Some(l)) => { up.changes.push(Change::Set { at: to.into() }); Some(stored_lit(l, &a.shape)) } Some(None) => { up.changes.push(Change::Asks { at: to.into() }); None } None => None };
        let Some((a, (r, mark))) = hit else {
            let a = of[0].1;
            if let Shape::Record(r) = &*a.shape { let mut m = Map::new(); self.items(&r.items, i, pre, false, to, &mut m); return (!m.is_empty()).then(|| m.into()) }
            return set(self, a);
        };
        // the rows of this address that applied to this document, or may have
        let rows: &'a [Row] = self.c.rows;
        let all: Vec<&'a Row> = rows.iter().filter(|x| run::one_address(x, &rows[r])).collect();
        let live: Vec<&'a Row> = all.iter().copied().filter(|x| self.applied(x, i.1) != Some(false)).collect();
        let row = live.first().copied().unwrap_or(&rows[r]);
        // the same arm in the new form
        // (a group has no name in a document, and an arm may have been called otherwise)
        let same_arm = |x: &Row, w: &Steps| { let f = x.full.get(pre.m..x.full.len() - 1).unwrap_or(&[]); f.len() == w.len() && f.iter().zip(w).all(|(a, b)| b.is_empty() || b.iter().any(|b| **a == **b)) };
        let twin = |x: &Row| of.iter().find(|(w, _)| same_arm(x, w)).map_or(a, |t| t.1);
        let a = if mark.is_some() { a } else { twin(row) };
        let from = self.locate(&i.0, i.1, &row.at)?;
        let waits = self.sources.iter().flatten().any(|s| s.path() == from);
        let (sure, everywhere) = (live.iter().any(|x| self.applied(x, i.1) == Some(true)), of.iter().any(|x| x.0.is_empty()));
        if self.data.pointer(&from).is_some_and(|v| waits || !v.is_null()) && !everywhere {
            if sure { self.lived.insert(to.into()); }
            else if live.is_empty() { self.dormant.insert(to.into(), from.clone()); }
            else if all.iter().all(|x| cased_row(x, pre.m)) { // an expression decides: the arms that read it then, and those that read it now
                if live.iter().any(|x| !of.iter().any(|(w, _)| same_arm(x, w))) { self.changes.push(Change::Aside { at: to.into() }) }
                if of.iter().any(|(w, _)| !all.iter().any(|x| same_arm(x, w))) { self.changes.push(Change::NowRead { at: to.into() }) }
            }
        }
        let mut old = self.data.pointer(&from).filter(|v| waits || !v.is_null() || row.kind == Kind::Json);
        // an empty text that is no answer any more is as good as none
        if old.is_some_and(|v| v == "") && a.absent == Absent::Refused && !a.empty && (a.kind == Kind::Text || secret(a.kind)) && a.was.iter().any(|w| matches!(w, Was::Absent(_) | Was::AbsentAsk)) { self.whole.insert(from); return set(self, a) }
        if old.is_some() && live.is_empty() && of.iter().any(|x| x.0.is_empty()) { self.changes.push(Change::WasAside { at: from.clone() }); self.whole.insert(from.clone()); old = None }
        let Some(old) = old else {
            if self.data.pointer(&from).is_some() { self.whole.insert(from); }
            if live.is_empty() { return set(self, a) }
            if let (Shape::Record(r), Absent::Refused) = (&*a.shape, &row.absent) { let mut m = Map::new(); self.items(&r.items, i, run::pre_of(row), true, to, &mut m); return (!m.is_empty()).then(|| m.into()) } // left out is the same as empty
            let map = mark.and_then(|k| match &a.was[k] { Was::Map(_, m) => Some(m), _ => None });
            if live.iter().any(|x| x.absent != row.absent) { // an expression decides which default it was
                if live.iter().any(|x| x.absent != twin(x).absent) { self.changes.push(Change::Asks { at: to.into() }) } return None
            }
            return match &row.absent {
                Absent::Fill(d) if map.is_some() => { let d = map.and_then(|m| m.iter().find(|p| p.0 == *d))?; self.changes.push(Change::OldDefault { at: to.into() }); Some(stored_lit(&d.1, &a.shape)) }
                Absent::Fill(d) if live.iter().any(|x| twin(x).absent != Absent::Fill(d.clone())) => { self.changes.push(Change::OldDefault { at: to.into() }); Some(stored_lit(d, &a.shape)) }
                Absent::Fill(_) => None, _ => set(self, a) };
        };
        if let Some(Was::Map(_, m)) = mark.map(|k| &a.was[k]) {
            self.whole.insert(from.clone()); self.changes.push(Change::Mapped { at: to.into() });
            let table: Vec<_> = m.iter().map(|(x, y)| (lit_json(x), stored_lit(y, &a.shape))).collect();
            if waits { self.source(&from, to, Some(table)); return Some(Value::Null) }
            return Some(table.into_iter().find(|p| p.0 == *old).map_or_else(|| { self.changes.push(Change::Asks { at: to.into() }); old.clone() }, |p| p.1));
        }
        if mark.is_some() || !from.ends_with(&to[to.rfind('/').unwrap_or(0)..]) { self.changes.push(Change::Moved { from: from.clone(), to: to.into() }) }
        // a type that holds itself through a `Box` starts anew, like a row
        let v = if row.kind == Kind::Again { let p = self.first(row); self.folded += 1; let v = self.island(&a.shape, p, &from, to); self.folded -= 1; v } else { self.value(&a.shape, i, run::pre_of(row), &from, to) };
        if a.was.contains(&Was::Nearest) && let Value::Number(n) = &v && let Some(n) = Dec::parse(&n.to_string()) {
            let (mut lo, mut hi) = match &*a.shape { Shape::Int { lo, hi } => (Dec::int(*lo), Dec::int(*hi)), _ => (Dec::MIN, Dec::MAX) };
            for f in a.facts.iter() { if f.id() == "range" && let Some((x, y)) = crate::words::interval(&f.arg) { lo = lo.max(x); hi = hi.min(y) } }
            let m = n.max(lo).min(hi);
            if m != n { self.changes.push(Change::Nearest { at: to.into() }); return Some(lit_json(&m.whole().map_or(Lit::Dec(m), Lit::Int))) }
        }
        Some(v)
    }
}
fn json_node(v: &Value) -> Node {
    match v { Value::Null => Node::Null, Value::Bool(b) => Node::Bool(*b), Value::Number(n) => n.as_i64().map(i128::from).or(n.as_u64().map(i128::from)).map_or_else(|| Node::Float(n.as_f64().unwrap_or(0.0)), Node::Int), Value::String(s) => Node::Text(s.clone()), Value::Array(l) => Node::List(l.iter().map(json_node).collect()), Value::Object(_) => if held(v).is_some() { Node::Secret(Secret::new(String::new())) } else { Node::Map(BTreeMap::new()) } }
}
/// Every id of the lock still has a type. The list of a plugin's forms calls it.
#[track_caller]
pub const fn all_here(released: &[&str], here: &[&str]) {
    let mut i = 0;
    while i < released.len() { let (mut j, mut ok) = (0, false); while j < here.len() { if eq(released[i], here[j]) { ok = true } j += 1 } if !ok { Said::new(&["`forms.lock` has the form `", released[i], "`, and no type here has this id. An id is for ever; the Rust name is free"]).cry() } i += 1 }
}
