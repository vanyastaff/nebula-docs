//! One lint. rustc runs it over the table of a Rust type, the server runs the same lines over a form that was read from a document.
//! `twice!` compiles each function two times: `konst` as `const fn`, `run` as an ordinary one that may look through an `Arc`.
use crate::{kinds::Dec, table::*};

pub const fn eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() { return false }
    let mut i = 0;
    while i < a.len() { if a[i] != b[i] { return false } i += 1 }
    true
}
/// A sentence that rustc can build.
#[derive(Clone, Copy)]
pub struct Said { b: [u8; 700], n: usize }
impl Said {
    pub const fn new(parts: &[&str]) -> Said {
        let (mut b, mut n, mut p) = ([0u8; 700], 0, 0);
        while p < parts.len() { let (s, mut i) = (parts[p].as_bytes(), 0); while i < s.len() && n < b.len() { b[n] = s[i]; n += 1; i += 1 } p += 1 }
        Said { b, n }
    }
    #[track_caller]
    pub const fn cry(&self) -> ! { match core::str::from_utf8(self.b.split_at(self.n).0) { Ok(s) => panic!("{}", s), Err(_) => panic!("form") } }
    pub fn text(&self) -> String { String::from_utf8_lossy(&self.b[..self.n]).into_owned() }
}
#[track_caller]
pub(crate) const fn owned_id(id: &str) {
    let (b, mut i, mut dot, mut at) = (id.as_bytes(), 0, false, 0);
    while i < b.len() { if b[i] == b'.' { dot = true } if b[i] == b'@' { at = i } i += 1 }
    if !(dot && at > 0 && at + 1 < b.len()) { panic!("the id of a stranger's word names its owner and the version of its meaning: `acme.iban@1`") }
}
/// Whether a value of this kind is a secret itself. No `_`: who adds a kind has to say it here, and everything else asks here.
pub const fn secret(k: Kind) -> bool {
    match k { Kind::Secret => true, Kind::Text | Kind::Int | Kind::Float | Kind::Bool | Kind::Json | Kind::Use | Kind::List | Kind::Map | Kind::Record | Kind::Choice | Kind::Cases | Kind::Unknown | Kind::File | Kind::Loaded | Kind::Arm | Kind::Again | Kind::Case => false }
}
pub const fn same(a: Kind, b: Kind) -> bool { a as u8 == b as u8 }
pub const fn kind_name(k: Kind) -> &'static str {
    match k {
        Kind::Text => "text", Kind::Int => "a whole number", Kind::Float => "a number", Kind::Bool => "yes or no", Kind::Json => "any JSON", Kind::Secret => "a secret", Kind::Use => "a component",
        Kind::List => "a list", Kind::Map => "a dictionary", Kind::Record => "a record", Kind::Choice => "a choice", Kind::Cases => "computed cases", Kind::Unknown => "unknown", Kind::Arm => "an arm", Kind::Again => "itself", Kind::Case => "a computed arm",
        Kind::File => "a file", Kind::Loaded => "fields that a source names",
    }
}
pub(crate) mod at_build {
    use crate::table::*;
    pub const fn st(s: &Str) -> &str { match s { Str::S(s) => s, Str::O(_) => panic!("not const") } }
    pub const fn sq<T>(s: &Seq<T>) -> &[T] { match s { Seq::S(s) => s, Seq::O(_) => panic!("not const") } }
    pub const fn rf(r: &Ref) -> Option<&Shape> { match r { Ref::Const(s) => Some(s), _ => None } }
    pub const fn far(r: &Ref) -> Option<&Shape> { rf(r) }
    /// Rows are behind a function, and rustc calls none here: the row type checks its own part of the lock.
    pub const fn row_shape(_: &Ref) -> Option<&Shape> { None }
}
pub(crate) mod at_run {
    use crate::table::*;
    pub fn st(s: &Str) -> &str { s }
    pub fn sq<T>(s: &Seq<T>) -> &[T] { s }
    /// Stops where rustc stops: behind a pointer.
    pub fn rf(r: &Ref) -> Option<&Shape> { match r { Ref::Const(s) => Some(s), Ref::Own(s) => Some(s), Ref::Fn(_) | Ref::Late(_) => None } }
    /// Also into a type of a document that is named and stands in `defs`. Only where the lock has a row for the place, so it ends.
    pub fn far(r: &Ref) -> Option<&Shape> { match r { Ref::Fn(_) => None, r => Some(r) } }
    pub fn row_shape(r: &Ref) -> Option<&Shape> { match &**r { Shape::List { of, .. } | Shape::Map { of, .. } => far(of), _ => None } }
}
macro_rules! tri { ($e:expr) => { match $e { Ok(v) => v, Err(e) => return Err(e) } } }
macro_rules! twice { ($(over $k:ident, $r:ident;)? $($(#[$m:meta])* { $($t:tt)* })*) => {
    #[allow(dead_code, unused_imports)] pub(crate) mod konst { use super::*; $(use $crate::consts::$k::*;)? use $crate::consts::at_build::*; $( $(#[$m])* pub const $($t)* )* }
    #[allow(dead_code, unused_imports, clippy::all)] pub(crate) mod run { use super::*; $(use $crate::consts::$r::*;)? use $crate::consts::at_run::*; $( $(#[$m])* pub $($t)* )* }
} }
pub(crate) use {tri, twice};
type Ok_ = Result<(), Said>;
const REFUSED: &Absent = &Absent::Refused;

/// The end of the first part of `path` that starts at `from`, if that part is `name`. `usize::MAX`: it is not.
pub const fn step(path: &str, from: usize, name: &str) -> usize {
    let (p, n, mut i) = (path.as_bytes(), name.as_bytes(), 0);
    while i < n.len() { if from + i >= p.len() || p[from + i] != n[i] { return usize::MAX } i += 1 }
    if from + i == p.len() { from + i } else if p[from + i] == b'/' { from + i + 1 } else { usize::MAX }
}
pub enum Found<'a> { Ask(&'a Ask), Own(Kind), Later, Nobody }

twice! {
{ fn kind_of(s: &Shape) -> Kind {
    match s {
        Shape::Text => Kind::Text, Shape::Bool => Kind::Bool, Shape::Json => Kind::Json, Shape::Secret => Kind::Secret, Shape::Float => Kind::Float, Shape::Int { .. } => Kind::Int,
        Shape::Use(_) => Kind::Use, Shape::List { .. } => Kind::List, Shape::Map { .. } => Kind::Map, Shape::Record(_) => Kind::Record, Shape::Choice { .. } => Kind::Choice, Shape::File => Kind::File, Shape::Loaded => Kind::Loaded,
        Shape::Cases { .. } => Kind::Cases, Shape::Named { over, .. } => match rf(over) { Some(o) => kind_of(o), None => Kind::Unknown }, Shape::Unknown { .. } => Kind::Unknown,
    }
} }
/// What the values are ordered by; empty: they are not.
{ fn unit_of(r: &Ref) -> &str { match rf(r) { Some(Shape::Named { unit, .. }) => st(unit), Some(Shape::Int { .. } | Shape::Float) => "number", _ => "" } } }
{ fn interval(l: &Lit) -> Option<(Dec, Dec)> {
    let Lit::List(l) = l else { return None };
    let l = sq(l);
    if l.len() != 2 { return None }
    let lo = match l[0] { Lit::Int(i) => Dec::int(i), Lit::Dec(d) => d, Lit::Null => Dec::MIN, _ => return None };
    let hi = match l[1] { Lit::Int(i) => Dec::int(i), Lit::Dec(d) => d, Lit::Null => Dec::MAX, _ => return None };
    Some((lo, hi))
} }
{ fn lit_eq(a: &Lit, b: &Lit) -> bool {
    match (a, b) {
        (Lit::Null, Lit::Null) => true, (Lit::Bool(a), Lit::Bool(b)) => *a == *b, (Lit::Int(a), Lit::Int(b)) => *a == *b, (Lit::Dec(a), Lit::Dec(b)) => Dec::order(*a, *b) == 0,
        (Lit::Text(a), Lit::Text(b)) | (Lit::Arm(a), Lit::Arm(b)) => eq(st(a), st(b)),
        (Lit::List(a), Lit::List(b)) => { let (a, b, mut i) = (sq(a), sq(b), 0); if a.len() != b.len() { return false } while i < a.len() { if !lit_eq(&a[i], &b[i]) { return false } i += 1 } true }
        _ => false,
    }
} }
{ fn check_facts(field: &str, facts: &[Fact], unit: &str, kind: Kind, absent: &Absent) -> Ok_ {
    let mut i = 0;
    while i < facts.len() {
        if let Heard::Known(w) = &facts[i].word {
            let (mut k, mut ok) = (0, w.fits.len() == 0);
            while k < w.fits.len() { if same(w.fits[k], kind) { ok = true } k += 1 }
            let span = interval(&facts[i].arg);
            if eq(w.id, "range") && eq(unit, "number") { ok = true }
            if !ok { return Err(Said::new(&["`", field, "`: `", w.id, "` does not fit ", kind_name(kind)])) }
            if let Some((lo, hi)) = span && Dec::order(lo, hi) > 0 { return Err(Said::new(&["`", field, "`: nothing passes `", w.id, "`: its ends are the wrong way round"])) }
            if eq(w.id, "range") && let Absent::Fill(l) = absent && let Some((lo, hi)) = span {
                let d = match l { Lit::Int(d) => Dec::int(*d), Lit::Dec(d) => *d, _ => lo };
                if Dec::order(d, lo) < 0 || Dec::order(d, hi) > 0 { return Err(Said::new(&["`", field, "`: the default is outside its own range"])) }
            }
        }
        i += 1
    }
    Ok(())
} }
/// The place of the value itself: an update form puts `keep`, `clear` and `set` around it.
{ fn seat(a: &Ask) -> &Ask {
    if let (Absent::Keep, Some(Shape::Choice { arms, .. })) = (&a.absent, rf(&a.shape)) { let (l, mut i) = (sq(arms), 0); while i < l.len() { if sq(&l[i].items).len() == 1 && let Item::Ask(b) = &sq(&l[i].items)[0] { return b } i += 1 } }
    a
} }
/// Rules between fields: each name is a field, and `ordered` needs one unit.
{ fn check_rules(owner: &str, facts: &[Fact], items: &[Item]) -> Ok_ {
    let mut i = 0;
    while i < facts.len() {
        let id = match &facts[i].word { Heard::Known(w) => w.id, Heard::Unknown { .. } => "" };
        if eq(id, "ordered") || eq(id, "at_least_one") || eq(id, "at_most_one") || eq(id, "given_for") {
            let Lit::List(l) = &facts[i].arg else { return Err(Said::new(&["`", owner, "`: `", id, "` takes the names of fields"])) };
            let (l, mut k, mut unit) = (sq(l), 0, "");
            while k < l.len() {
                let name = match &l[k] { Lit::Text(t) => st(t), _ => "" };
                let Some(a) = stored(items, name) else { return Err(Said::new(&["`", owner, "`: `", id, "` names `", name, "`, and there is no such field"])) };
                let a = seat(a);
                if eq(id, "given_for") && secret(a.kind) != (k == 0) { return Err(Said::new(&["`", owner, "`: `given_for(secret, neighbours..)`, and `", name, "` is ", kind_name(a.kind)])) }
                if eq(id, "ordered") {
                    let u = unit_of(&a.shape);
                    if eq(u, "") { return Err(Said::new(&["`", owner, "`: `", name, "` is ", kind_name(a.kind), " and has no order. There are: numbers, `Decimal`, `Date`, `Instant`, or a kind with a `unit`"])) }
                    if k > 0 && !eq(u, unit) { return Err(Said::new(&["`", owner, "`: `", name, "` is counted by `", u, "` and the field before it by `", unit, "`"])) }
                    unit = u
                }
                k += 1
            }
        }
        i += 1
    }
    Ok(())
} }
{ fn check_cond(owner: &str, c: &Cond, reads: &[(Str, Kind)]) -> Ok_ {
    match c {
        Cond::Is(_) => {}
        Cond::Strange(s) => return Err(Said::new(&["`", owner, "`: nobody here can judge the rule ", st(s)])),
        Cond::Test { read, op, arg } => {
            let (mut i, mut kind) = (0, None);
            while i < reads.len() { if eq(st(&reads[i].0), st(read)) { kind = Some(reads[i].1) } i += 1 }
            let Some(kind) = kind else { return Err(Said::new(&["`", owner, "` reads `", st(read), "`, which is not in its `by(..)`"])) };
            if secret(kind) && !matches!(op, Op::Given) { return Err(Said::new(&["`", owner, "` looks into the secret `", st(read), "`; a condition may only ask whether it is `given`"])) }
            let one = match arg { Lit::List(l) if sq(l).len() > 0 => &sq(l)[0], a => a };
            let ok = match op {
                Op::Given | Op::Empty => true,
                Op::Contains => matches!((one, kind), (Lit::Text(_), Kind::List | Kind::Text)),
                Op::Matches => matches!((one, kind), (Lit::Text(_), Kind::Text)),
                Op::Lt | Op::Le | Op::Gt | Op::Ge => matches!((one, kind), (Lit::Int(_), Kind::Int | Kind::Float) | (Lit::Dec(_), Kind::Float)),
                Op::Eq | Op::In => matches!((one, kind), (Lit::Text(_), Kind::Text) | (Lit::Bool(_), Kind::Bool) | (Lit::Int(_), Kind::Int) | (Lit::Arm(_), Kind::Choice)),
            };
            if !ok { return Err(Said::new(&["`", owner, "`: the test on `", st(read), "` does not fit ", kind_name(kind)])) }
        }
        Cond::All(l) | Cond::Any(l) | Cond::Not(l) => { let l = sq(l); let mut i = 0; while i < l.len() { tri!(check_cond(owner, &l[i], reads)); i += 1 } }
    }
    Ok(())
} }
/// Each arm that a rule names on `read` is an arm of that choice. (Rust paths are checked by rustc; a document has only this.)
{ fn check_arms(owner: &str, c: &Cond, read: &str, arms: &[Arm]) -> Ok_ {
    match c {
        Cond::Test { read: r, arg, .. } if eq(st(r), read) => {
            let one = [arg];
            let (mut i, l) = (0, match arg { Lit::List(l) => sq(l), _ => &[] });
            let n = if l.len() > 0 { l.len() } else { 1 };
            while i < n { if let Lit::Arm(k) = (if l.len() > 0 { &l[i] } else { one[0] }) && arm_at(arms, st(k)).is_none() { return Err(Said::new(&["`", owner, "`: `", read, "` has no arm `", st(k), "`"])) } i += 1 }
        }
        Cond::All(l) | Cond::Any(l) | Cond::Not(l) => { let l = sq(l); let mut i = 0; while i < l.len() { tri!(check_arms(owner, &l[i], read, arms)); i += 1 } }
        _ => {}
    }
    Ok(())
} }
{ fn arm_at<'a>(arms: &'a [Arm], key: &str) -> Option<&'a Arm> { let mut i = 0; while i < arms.len() { if eq(st(&arms[i].key), key) { return Some(&arms[i]) } i += 1 } None } }
/// The type alone: conditions read only what `by(..)` names; the last arm takes the rest; no key twice.
{ fn check_type(s: &Shape) -> Ok_ {
    if let Shape::Cases { name, arms, .. } | Shape::Choice { name, arms, .. } = s {
        let (arms, mut i) = (sq(arms), 0);
        if arms.len() == 0 { return Err(Said::new(&["`", st(name), "` has no arms"])) }
        while i < arms.len() {
            let mut j = 0;
            while j < i { if eq(st(&arms[j].key), st(&arms[i].key)) { return Err(Said::new(&["`", st(name), "`: two arms are called `", st(&arms[i].key), "`"])) } j += 1 }
            if let Shape::Cases { reads, .. } = s {
                match &arms[i].when { Some(c) => tri!(check_cond(st(name), c, sq(reads))), None if i + 1 < arms.len() => return Err(Said::new(&["`", st(name), "`: no arm after `", st(&arms[i].key), "` can hold"])), None => {} }
                if i + 1 == arms.len() && arms[i].when.is_some() { return Err(Said::new(&["`", st(name), "`: the last arm takes the rest and has no `when`"])) }
            }
            tri!(check_rules(st(name), sq(&arms[i].facts), sq(&arms[i].items)));
            i += 1
        }
    }
    if let Shape::Record(r) = s { tri!(check_rules(st(&r.name), sq(&r.facts), sq(&r.items))) }
    Ok(())
} }
/// The neighbour at `path`, asked before `before`, or a parameter of the record itself.
{ fn neighbour<'a>(path: &str, items: &'a [Item], before: usize, own: &'a [(Str, Kind)]) -> Found<'a> {
    let (mut j, mut l, mut n, mut from) = (0, items, before, 0);
    while j < own.len() { if eq(st(&own[j].0), path) { return Found::Own(own[j].1) } j += 1 }
    loop {
        let (mut k, mut hit) = (0, None);
        while k < l.len() {
            if let Item::Ask(a) = &l[k] { let e = step(path, from, st(if from == 0 { &a.rust } else { &a.key })); if e != usize::MAX { hit = Some((k, a, e)) } }
            k += 1
        }
        let Some((k, a, e)) = hit else { return Found::Nobody };
        if k >= n { return Found::Later }
        if e >= path.len() { return Found::Ask(a) }
        match rf(&a.shape) { Some(Shape::Record(r)) => { l = sq(&r.items); n = l.len(); from = e } _ => return Found::Nobody }
    }
} }
{ fn bound_to<'a>(by: &'a [(Str, Str)], want: &'a str) -> &'a str { let mut b = 0; while b < by.len() { if eq(st(&by[b].0), want) { return st(&by[b].1) } b += 1 } want } }
/// Each name in `reads` is a neighbour asked *before*, or a parameter of the record itself, and of the same kind. Each name in `by` is read.
{ fn check_by(field: &str, reads: &[(Str, Kind)], arms: &[Arm], by: &[(Str, Str)], items: &[Item], before: usize, own: &[(Str, Kind)]) -> Ok_ {
    let mut r = 0;
    while r < by.len() { let (mut i, mut ok) = (0, false); while i < reads.len() { if eq(st(&reads[i].0), st(&by[r].0)) { ok = true } i += 1 } if !ok { return Err(Said::new(&["`", field, "`: `by(", st(&by[r].0), ")`: its type reads no such name"])) } r += 1 }
    r = 0;
    while r < reads.len() {
        let want = st(&reads[r].0);
        let from = bound_to(by, want);
        let kind = match neighbour(from, items, before, own) {
            Found::Own(k) => k,
            Found::Ask(a) => { let a = seat(a); if let Some(Shape::Choice { arms: there, .. }) = rf(&a.shape) { let mut k = 0; while k < arms.len() { if let Some(c) = &arms[k].when { tri!(check_arms(field, c, want, sq(there))) } k += 1 } } a.kind }
            Found::Later => return Err(Said::new(&["`", field, "` is chosen by `", from, "`, which is asked after it; put `", from, "` first"])),
            Found::Nobody => return Err(Said::new(&["`", field, "` is chosen by `", from, "`, and this record has no such field; name it with `by(", want, " = ..)`"])),
        };
        if !same(kind, reads[r].1) { return Err(Said::new(&["`", field, "` reads `", from, "` as ", kind_name(reads[r].1), ", and it is ", kind_name(kind)])) }
        r += 1
    }
    Ok(())
} }
/// The first ask below `items` that is stored under `key`.
{ fn stored<'a>(items: &'a [Item], key: &str) -> Option<&'a Ask> {
    let mut i = 0;
    while i < items.len() {
        match &items[i] {
            Item::Ask(a) => if eq(st(&a.key), key) { return Some(a) },
            Item::Cases { shape, .. } => if let Some(a) = stored_in(shape, key) { return Some(a) },
        }
        i += 1
    }
    None
} }
{ fn stored_in<'a>(shape: &'a Ref, key: &str) -> Option<&'a Ask> {
    let Some(Shape::Cases { arms, .. }) = rf(shape) else { return None };
    let (arms, mut k) = (sq(arms), 0);
    while k < arms.len() { if let Some(a) = stored(sq(&arms[k].items), key) { return Some(a) } k += 1 }
    None
} }
{ fn check_ask(a: &Ask, items: &[Item], i: usize, own: &[(Str, Kind)]) -> Ok_ {
    let name = st(&a.rust);
    if same(a.kind, Kind::Cases) { return Err(Said::new(&["`", name, "`: the arm of this type is computed; write `#[cases]`"])) }
    if same(a.kind, Kind::Loaded) && a.from.is_none() { return Err(Said::new(&["`", name, "`: nobody names its fields; write `#[ask(from(Source, ..))]`"])) }
    let own_seat = seat(a);
    if a.empty && !(matches!(a.absent, Absent::Refused | Absent::Keep) && (same(own_seat.kind, Kind::Text) || secret(own_seat.kind))) { return Err(Said::new(&["`", name, "`: `empty` is for a required text or secret; ", kind_name(own_seat.kind), " here takes it already or never"])) }
    tri!(check_facts(name, sq(&a.facts), unit_of(&own_seat.shape), own_seat.kind, &a.absent));
    if sq(&a.each).len() > 0 { match rf(&own_seat.shape) { Some(Shape::List { row, .. }) => tri!(check_facts(name, sq(&a.each), "", row.kind, REFUSED)), _ => return Err(Said::new(&["`", name, "`: `each` is for the rows of a list"])) } }
    tri!(check_by(name, sq(&a.reads), &[], sq(&a.by), items, i, own));
    if let Some(f) = &a.from && let Some(Shape::Record(q)) = rf(&f.query) {
        let (q, mut k) = (sq(&q.items), 0);
        while k < q.len() {
            if let Item::Ask(w) = &q[k] {
                let from = bound_to(sq(&f.by), st(&w.rust));
                match neighbour(from, items, i, own) {
                    Found::Ask(h) => if !one_shape(&seat(h).shape, &w.shape) { return Err(Said::new(&["`", name, "`: the source `", st(&f.id), "` needs `", st(&w.rust), "`, and `", from, "` is of another type"])) },
                    Found::Own(h) if same(h, w.kind) && !same(h, Kind::Use) => {}
                    Found::Own(_) => return Err(Said::new(&["`", name, "`: the source `", st(&f.id), "` needs `", st(&w.rust), "`; a parameter of the record does not say its type"])),
                    Found::Later => return Err(Said::new(&["`", name, "` is loaded with `", from, "`, which is asked after it; put `", from, "` first"])),
                    Found::Nobody => return Err(Said::new(&["`", name, "`: the source `", st(&f.id), "` needs `", from, "`, and this record has no such field; name it: `from(.., ", st(&w.rust), " = ..)`"])),
                }
            }
            k += 1
        }
        let (by, mut b) = (sq(&f.by), 0);
        while b < by.len() { if stored(q, st(&by[b].0)).is_none() { return Err(Said::new(&["`", name, "`: the source `", st(&f.id), "` does not ask for `", st(&by[b].0), "`"])) } b += 1 }
    }
    if let Absent::Fill(l) = &a.absent {
        let ok = matches!((l, a.kind), (Lit::Int(_), Kind::Int | Kind::Float) | (Lit::Dec(_), Kind::Float) | (Lit::Bool(_), Kind::Bool) | (Lit::Text(_), Kind::Text) | (Lit::Arm(_), Kind::Choice));
        if !ok { return Err(Said::new(&["`", name, "`: a default does not fit ", kind_name(a.kind)])) }
    }
    if let (Absent::Fill(Lit::Arm(k)), Some(Shape::Choice { arms, .. })) = (&a.absent, rf(&a.shape)) {
        let Some(arm) = arm_at(sq(arms), st(k)) else { return Err(Said::new(&["`", name, "`: the default `", st(k), "` is no arm of it"])) };
        let (l, mut f) = (sq(&arm.items), 0);
        while f < l.len() { if let Item::Ask(b) = &l[f] && matches!(b.absent, Absent::Refused) { return Err(Said::new(&["`", name, "`: the default arm `", st(k), "` asks for `", st(&b.rust), "`, which has no default"])) } f += 1 }
    }
    Ok(())
} }
/// One item against the ones before it. In Rust this runs once per field, so the error stands at the field.
{ fn check_item(items: &[Item], i: usize, own: &[(Str, Kind)]) -> Ok_ {
    match &items[i] {
        Item::Ask(a) => { tri!(check_ask(a, items, i, own)); taken(st(&a.rust), items, i, a) }
        Item::Cases { rust, by, shape } => {
            let Some(Shape::Cases { reads, arms, .. }) = rf(shape) else { return Err(Said::new(&["`", st(rust), "`: `#[cases]` needs a type with `by(..)`"])) };
            let (arms, mut k) = (sq(arms), 0);
            tri!(check_by(st(rust), sq(reads), arms, sq(by), items, i, own));
            while k < arms.len() {
                let (l, mut f) = (sq(&arms[k].items), 0);
                while f < l.len() {
                    if let Item::Ask(a) = &l[f] {
                        tri!(check_facts(st(&a.rust), sq(&a.facts), unit_of(&seat(a).shape), seat(a).kind, &a.absent));
                        tri!(taken(st(rust), items, i, a));
                        // one address has one shape, whichever arm holds: then a value set aside can still be read and redacted
                        let mut o = 0;
                        while o < k {
                            if let Some(b) = stored(sq(&arms[o].items), st(&a.key)) && !(same(a.kind, b.kind) && one_shape(&a.shape, &b.shape)) { return Err(Said::new(&["`", st(rust), "`: two arms store `", st(&a.key), "` in two shapes"])) }
                            o += 1
                        }
                    }
                    f += 1
                }
                k += 1
            }
            Ok(())
        }
    }
} }
{ fn taken(who: &str, items: &[Item], before: usize, a: &Ask) -> Ok_ {
    let mut j = 0;
    while j < before {
        let clash = match &items[j] { Item::Ask(b) => eq(st(&a.key), st(&b.key)), Item::Cases { shape, .. } => stored_in(shape, st(&a.key)).is_some() };
        if clash { return Err(Said::new(&["`", who, "`: another field of this record is stored as `", st(&a.key), "`"])) }
        j += 1
    }
    Ok(())
} }
/// By structure as far as rustc can read; the name counts only behind a list, where it cannot.
{ fn one_shape(a: &Ref, b: &Ref) -> bool {
    match (rf(a), rf(b)) {
        (Some(Shape::List { row: a, .. }), Some(Shape::List { row: b, .. })) | (Some(Shape::Map { row: a, .. }), Some(Shape::Map { row: b, .. })) => same(a.kind, b.kind) && eq(st(&a.name), st(&b.name)),
        (Some(Shape::Record(a)), Some(Shape::Record(b))) => one_items(sq(&a.items), sq(&b.items)),
        (Some(Shape::Choice { arms: a, .. }), Some(Shape::Choice { arms: b, .. })) => { let (a, b, mut i) = (sq(a), sq(b), 0); if a.len() != b.len() { return false } while i < a.len() { if !eq(st(&a[i].key), st(&b[i].key)) || !one_items(sq(&a[i].items), sq(&b[i].items)) { return false } i += 1 } true }
        (Some(Shape::Use(a)), Some(Shape::Use(b))) | (Some(Shape::Named { id: a, .. }), Some(Shape::Named { id: b, .. })) => eq(st(a), st(b)),
        (Some(a), Some(b)) => same(kind_of(a), kind_of(b)),
        _ => false,
    }
} }
{ fn one_items(a: &[Item], b: &[Item]) -> bool {
    if a.len() != b.len() { return false }
    let mut i = 0;
    while i < a.len() { let ok = match (&a[i], &b[i]) { (Item::Ask(a), Item::Ask(b)) => eq(st(&a.key), st(&b.key)) && one_shape(&a.shape, &b.shape), (Item::Cases { .. }, Item::Cases { .. }) => true, _ => false }; if !ok { return false } i += 1 }
    true
} }
}
pub use konst::kind_of;
#[track_caller]
pub const fn check_type(s: &Shape) { if let Err(e) = konst::check_type(s) { e.cry() } }
#[track_caller]
pub const fn check_item(items: &[Item], i: usize, own: &[(Str, Kind)]) { if let Err(e) = konst::check_item(items, i, own) { e.cry() } }
impl Str { pub const fn s(&self) -> &str { at_build::st(self) } }
impl<T> Seq<T> { pub const fn s(&self) -> &[T] { at_build::sq(self) } }
/// The key of an arm by its Rust name.
#[track_caller]
pub const fn arm_key(s: &'static Shape, rust: &str) -> &'static str {
    if let Shape::Choice { arms, .. } | Shape::Named { over: Ref::Const(Shape::Choice { arms, .. }), .. } = s { let (l, mut i) = (arms.s(), 0); while i < l.len() { if eq(l[i].rust.s(), rust) { return l[i].key.s() } i += 1 } }
    Said::new(&["no arm `", rust, "`"]).cry()
}
/// The key of a field by its Rust name: `unique_by(name)` on a list names a field of the row type.
#[track_caller]
pub const fn field_key(s: &'static Shape, rust: &str) -> &'static str {
    if let Shape::Record(r) = s { if let Some(k) = key_in(r.items.s(), rust) { return k } }
    Said::new(&["a row has no field `", rust, "`"]).cry()
}
const fn key_in(l: &'static [Item], rust: &str) -> Option<&'static str> {
    let mut i = 0;
    while i < l.len() { match &l[i] { Item::Ask(a) => if eq(a.rust.s(), rust) { return Some(a.key.s()) }, Item::Cases { shape: Ref::Const(Shape::Cases { arms, .. }), .. } => { let (a, mut k) = (arms.s(), 0); while k < a.len() { if let Some(x) = key_in(a[k].items.s(), rust) { return Some(x) } k += 1 } } Item::Cases { .. } => {} } i += 1 }
    None
}
/// What a person should look at, and nothing refuses: a secret beside an address that nobody has bound to it. (The lint is from entrant B.)
pub fn advice(s: &Shape) -> Vec<String> { let mut out = vec![]; advise(s, "", &mut vec![], &mut out); out }
fn advise(s: &Shape, at: &str, on: &mut Vec<usize>, out: &mut Vec<String>) {
    if on.contains(&ptr(s)) { return }
    on.push(ptr(s));
    let mut group = |items: &[Item], facts: &[Fact], at: &str, on: &mut Vec<usize>| {
        let mut l = vec![]; crate::walk::asks(items, &mut l);
        let where_: Vec<&str> = l.iter().filter(|a| run::seat(a).kind == Kind::Use || (run::seat(a).kind == Kind::Text && a.key.split('_').any(|w| ["url", "uri", "host", "hostname", "address", "endpoint", "server", "domain", "origin", "proxy"].contains(&w)))).map(|a| &*a.key).collect();
        for a in l.iter().filter(|a| secret(run::seat(a).kind)) {
            let looked = facts.iter().any(|f| f.id() == "given_for" && matches!(&f.arg, Lit::List(l) if matches!(l.first(), Some(Lit::Text(t)) if *t == a.key)));
            if !looked && !where_.is_empty() { let t = format!("{at}/{}: a secret beside `{}`: whoever may change that sends the secret there. Write `given_for({}, {})`, or `given_for({})` if it is not sent there", a.key, where_.join("`, `"), a.key, where_.join(", "), a.key); if !out.contains(&t) { out.push(t) } }
        }
        for a in l { advise(&a.shape, &format!("{at}/{}", a.key), on, out) }
    };
    match s {
        Shape::Record(r) => group(&r.items, &r.facts, at, on),
        Shape::Choice { arms, .. } => for a in arms.iter() { group(&a.items, &a.facts, &format!("{at}/{}", a.key), on) },
        Shape::List { of, .. } | Shape::Map { of, .. } => advise(of, &format!("{at}/*"), on, out), Shape::Named { over, .. } => advise(over, at, on, out),
        _ => {}
    }
    on.pop();
}
/// The same questions for a form that rustc has not seen, all answers at once, and those that need the walk: patterns and defaults.
pub fn lint(s: &Shape) -> Vec<String> { let mut out = vec![]; deep(s, "", &mut vec![], &mut out); out }
fn deep(s: &Shape, at: &str, on: &mut Vec<usize>, out: &mut Vec<String>) {
    if on.contains(&ptr(s)) { return }
    on.push(ptr(s));
    let mut say = |r: Ok_| if let Err(e) = r { let t = format!("{at}: {}", e.text()); if !out.contains(&t) { out.push(t) } };
    say(run::check_type(s));
    let words = |facts: &[Fact], at: &str, out: &mut Vec<String>| for f in facts { match &f.word {
        Heard::Known(Word { class: Class::Limit(l), id, .. }) if !(l.args)(&f.arg) => out.push(format!("{at}: `{id}` cannot work with {:?}", f.arg)),
        Heard::Unknown { id, limit: true } => out.push(format!("{at}: nobody here knows the limit or setting `{id}`")), _ => {} } };
    let mut groups: Vec<(&[Item], &[(Str, Kind)], String)> = vec![];
    match s {
        Shape::Record(r) => { groups.push((&r.items, &r.reads, at.into())); words(&r.facts, at, out) }
        Shape::Choice { arms, wire, .. } => for a in arms.iter() { let own: &[(Str, Kind)] = match a.items.first() { Some(Item::Ask(q)) if *wire == Wire::Beside => &q.reads, _ => &[] }; groups.push((&a.items, own, format!("{at}/{}", a.key))); words(&a.facts, at, out) },
        Shape::Cases { arms, reads, .. } => for a in arms.iter() { groups.push((&a.items, reads, at.into())); words(&a.facts, at, out) },
        Shape::List { of, .. } | Shape::Map { of, .. } => deep(of, &format!("{at}/*"), on, out), Shape::Named { over, id, admit, .. } => { if admit.is_none() { out.push(format!("{at}: nobody here knows the kind `{id}`")) } deep(over, at, on, out) }
        Shape::Unknown { kind, .. } => out.push(format!("{at}: nobody here knows the kind `{kind}`")),
        Shape::Text | Shape::Bool | Shape::Json | Shape::Secret | Shape::Float | Shape::Int { .. } | Shape::Use(_) | Shape::File | Shape::Loaded => {}
    }
    for (items, own, at) in groups { for (i, item) in items.iter().enumerate() {
        if let Err(e) = run::check_item(items, i, own) { out.push(format!("{at}: {}", e.text())) }
        match item {
            Item::Cases { shape, .. } => deep(shape, &at, on, out),
            Item::Ask(a) => {
                let at = format!("{at}/{}", a.key);
                words(&a.facts, &at, out); words(&a.each, &at, out);
                for (facts, s) in [(&a.facts, &run::seat(a).shape)] { for f in facts.iter().filter(|f| f.id() == "unique_by") { if let (Shape::List { of, .. }, Lit::List(l)) = (&**s, &f.arg) { let mut there = vec![]; if let Shape::Record(r) = &**of { crate::walk::asks(&r.items, &mut there) } for n in l.iter() { if !matches!(n, Lit::Text(t) if there.iter().any(|x| x.key == *t)) { out.push(format!("{at}: `unique_by` names {n:?}, and a row has no such field")) } } } } }
                if matches!(a.absent, Absent::Fill(_)) { for n in crate::walk::default_faults(a) { out.push(format!("{at}: the default is refused by its own form: `{}`", n)) } }
                deep(&a.shape, &at, on, out)
            }
        }
    } }
}
