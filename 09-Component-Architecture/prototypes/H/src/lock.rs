//! `contract.lock`: the names of a published version, one on each line. `entries![lock "../contract.lock"; A, B]` lets rustc hold the crate to them: a published name that is
//! renamed, removed or changed does not compile. What rustc cannot see is a line that is missing from the file: `admit` compares it with the last release. (The idea is A's.)
//!
//! `jira.move_issue@1 form /issue text`, `.. gives /id text`, `.. keeps /answer/promote yes or no`, `.. sends transit never POST /issue/{issue}/transitions`, `.. asks transit/issue text`; `rabbit.pull@1 request /queue text`.
use crate::{form::{Shape, same}, gate::{Class, Sent}, kind::ComponentDefinition as Def, upgrade::Step};

// ───── at compile time: every line of a version that is still in the crate must be true ─────
#[derive(Clone, Copy)] pub struct Said { text: [u8; 512], n: usize }
impl Said {
    const NO: Self = Self { text: [0; 512], n: 0 };
    pub const fn fine(&self) -> bool { self.n == 0 }
    pub const fn text(&self) -> &str { match std::str::from_utf8(self.text.split_at(self.n).0) { Ok(t) => t, Err(_) => "a published name was changed" } }
    const fn and(mut self, t: &[u8]) -> Self { let mut i = 0; while i < t.len() && self.n < 512 { self.text[self.n] = t[i]; self.n += 1; i += 1 } self }
}
const fn eq(a: &[u8], b: &[u8]) -> bool { if a.len() != b.len() { return false } let mut i = 0; while i < a.len() { if a[i] != b[i] { return false } i += 1 } true }
const fn cut(b: &[u8], from: usize, to: usize) -> &[u8] { b.split_at(to).0.split_at(from).1 }
const fn find(b: &[u8], c: u8, from: usize) -> usize { let mut i = from; while i < b.len() && b[i] != c { i += 1 } i }
const fn after<'a>(b: &'a [u8], head: &[u8]) -> Option<&'a [u8]> { if b.len() < head.len() || !eq(b.split_at(head.len()).0, head) { None } else { Some(b.split_at(head.len()).1) } }
const fn number(b: &[u8]) -> u32 { let (mut n, mut i) = (0, 0); while i < b.len() { if !b[i].is_ascii_digit() { return 0 } n = n * 10 + (b[i] - b'0') as u32; i += 1 } n }
/// One line in its parts: key, version, section, address, and what stands there.
#[derive(Clone, Copy)] struct Line<'a> { all: &'a [u8], key: &'a [u8], v: u32, part: &'a [u8], at: &'a [u8], is: &'a [u8] }
const fn line(b: &[u8]) -> Option<Line<'_>> {
    let one = find(b, b' ', 0); let two = find(b, b' ', one + 1); let three = find(b, b' ', two + 1); if two >= b.len() || three > b.len() { return None }
    let head = b.split_at(one).0; let sign = find(head, b'@', 0); if sign >= head.len() { return None }
    Some(Line { all: b, key: head.split_at(sign).0, v: number(head.split_at(sign + 1).1), part: cut(b, one + 1, two), at: cut(b, two + 1, three), is: if three < b.len() { b.split_at(three + 1).1 } else { &[] } })
}
/// Whether `w` is how the lock writes this shape.
const fn word(s: &Shape, w: &[u8]) -> bool { match s {
    Shape::Value(k) => eq(k.as_bytes(), w), Shape::Group(_) => eq(b"group", w), Shape::Choice(_) => eq(b"one of", w), Shape::Rows(_) => eq(b"rows", w), Shape::Call(_) => eq(b"call", w), Shape::May(_) => eq(b"may", w),
    Shape::Maybe(s) => match after(w, b"maybe ") { Some(w) => word(s, w), None => false }, Shape::List(s) => match after(w, b"list of ") { Some(w) => word(s, w), None => false },
    Shape::Need(n) => match after(w, b"-> ") { Some(w) => { let i = find(w, b'@', 0); i < w.len() && eq(w.split_at(i).0, n.key.as_bytes()) && number(w.split_at(i + 1).1) == n.major } None => false },
    Shape::Ports(p) => { let Some(mut w) = after(w, b"ports ") else { return false }; let mut i = 0; while i < p.len() { let e = find(w, b'|', 0); if !eq(w.split_at(e).0, p[i].as_bytes()) { return false } w = if e < w.len() { w.split_at(e + 1).1 } else { &[] }; i += 1 } w.is_empty() } } }
/// The place at an address: names, and `*` for every row.
const fn place(s: Shape, at: &[u8]) -> Option<Shape> {
    if at.is_empty() || eq(at, b"/") { return Some(s) } let end = find(at, b'/', 1); let (name, rest) = (cut(at, 1, end), at.split_at(end).1);
    match s { Shape::Maybe(s) => place(*s, at), Shape::List(s) | Shape::Rows(s) => if eq(name, b"*") { place(*s, rest) } else { None },
        Shape::Group(f) | Shape::Choice(f) => { let mut i = 0; while i < f.len() { if eq(f[i].name.as_bytes(), name) { return place(f[i].shape, rest) } i += 1 } None } _ => None }
}
const fn right(d: &Def, name: &[u8]) -> Option<&'static Sent> { let all = d.rights(); let mut g = 0; while g < 2 { let f = all[g]; let mut i = 0; while i < f.len() { if let Shape::May(s) = f[i].shape && eq(f[i].name.as_bytes(), name) { return Some(s) } i += 1 } g += 1 } match d.own { Some(s) if eq(s.request.as_bytes(), name) => Some(s), _ => None } }
const fn class(c: Class) -> &'static str { match c { Class::Looks => "looks", Class::Claims => "claims", Class::Same => "same", Class::Keyed => "keyed", Class::Never => "never" } }
const fn is(s: Shape, at: &[u8], w: &[u8]) -> bool { match place(s, at) { Some(s) => word(&s, w), None => false } }
const fn holds(d: &Def, l: Line<'_>) -> bool {
    if eq(l.part, b"form") { return is(d.shape, l.at, l.is) } if eq(l.part, b"gives") { return is(d.out, l.at, l.is) } if eq(l.part, b"keeps") { return is(d.kept, l.at, l.is) }
    if eq(l.part, b"sends") { let Some(s) = right(d, l.at) else { return false }; return match after(l.is, class(s.op.class).as_bytes()) { Some(w) => w.len() > 1 && eq(w.split_at(1).1, s.line.as_bytes()), None => false } }
    if eq(l.part, b"asks") { let e = find(l.at, b'/', 0); return match right(d, l.at.split_at(e).0) { Some(s) => is(s.asks, l.at.split_at(e).1, l.is), None => false } }
    false
}
const fn known(lock: &[u8], key: &str, v: u32, part: &[u8], at: &Way<'_>) -> bool { let mut i = 0; while i < lock.len() { let e = find(lock, b'\n', i); if let Some(l) = line(cut(lock, i, e)) && l.v == v && eq(l.part, part) && at.is(l.at, l.at.len()) && eq(l.key, key.as_bytes()) { return true } i = e + 1 } false }
const fn published(lock: &[u8], key: &str, v: u32) -> bool { let mut i = 0; while i < lock.len() { let e = find(lock, b'\n', i); if let Some(l) = line(cut(lock, i, e)) && l.v == v && eq(l.key, key.as_bytes()) { return true } i = e + 1 } false }
/// The way to a field, from the end to the start.
#[derive(Clone, Copy)] struct Way<'a> { up: Option<&'a Way<'a>>, name: &'a str }
impl Way<'_> { const fn is(&self, at: &[u8], end: usize) -> bool { let n = self.name.as_bytes(); let slash = match self.up { Some(_) => 1, None => 0 }; if end < n.len() + slash || !eq(cut(at, end - n.len(), end), n) { return false } match self.up { Some(up) => at[end - n.len() - 1] == b'/' && up.is(at, end - n.len() - 1), None => end == n.len() } } }
/// A new field that saved documents do not have, and that must be there: its name. `Option`, rows and `Json` may be new.
const fn needed(lock: &[u8], d: &Def, s: &Shape, way: Way<'_>, must: bool) -> Option<&'static str> {
    match s { Shape::Maybe(s) => needed(lock, d, s, way, false),
        Shape::Rows(s) => { let w = Way { up: Some(&way), name: "*" }; if known(lock, d.key, d.version, b"form", &way) { needed(lock, d, s, w, false) } else { None } }
        Shape::Group(f) => { let mut i = 0; while i < f.len() { let w = Way { up: Some(&way), name: f[i].name }; let there = known(lock, d.key, d.version, b"form", &w);
            if matches!(f[i].shape, Shape::May(_)) { let mut k = 0; let mut sent = false; while k < lock.len() { let e = find(lock, b'\n', k); if let Some(l) = line(cut(lock, k, e)) && l.v == d.version && eq(l.part, b"sends") && eq(l.at, f[i].name.as_bytes()) && eq(l.key, d.key.as_bytes()) { sent = true } k = e + 1 } if !sent { return Some(f[i].name) } }
            else if !there { if !matches!(f[i].shape, Shape::Maybe(_) | Shape::Rows(_)) && !word(&f[i].shape, b"any") { return Some(f[i].name) } } else if let Some(n) = needed(lock, d, &f[i].shape, w, true) { return Some(n) } i += 1 } let _ = must; None }
        _ => None }
}
const fn sent(lock: &[u8], d: &Def, name: &str) -> bool { let mut k = 0; while k < lock.len() { let e = find(lock, b'\n', k); if let Some(l) = line(cut(lock, k, e)) && l.v == d.version && eq(l.part, b"sends") && eq(l.at, name.as_bytes()) && eq(l.key, d.key.as_bytes()) { return true } k = e + 1 } false }
/// An upgrade starts from names that were really published, or from what one of its own steps has made.
const fn from(lock: &[u8], d: &Def) -> Option<&'static str> {
    let mut u = 0; while u < d.upgrades.len() { let up = d.upgrades[u]; if published(lock, d.key, up.to - 1) { if let Some(at) = steps(lock, d, up.to - 1, up.steps, up.steps) { return Some(at) } } u += 1 } None
}
const fn under(at: &[u8], top: &[u8]) -> bool { match after(at, top) { Some(r) => r.is_empty() || r[0] == b'/', None => false } }
const fn steps(lock: &[u8], d: &Def, v: u32, now: &[Step], all: &[Step]) -> Option<&'static str> {
    let mut i = 0; while i < now.len() { let at = now[i].at(); if let Step::If(_, inner) = now[i] { if let Some(a) = steps(lock, d, v, inner, all) { return Some(a) } }
        if !matches!(now[i], Step::Set { .. } | Step::If(..)) { let mut ok = false; let mut k = 0; while k < lock.len() && !ok { let e = find(lock, b'\n', k); if let Some(l) = line(cut(lock, k, e)) && l.v == v && eq(l.part, b"form") && (under(l.at, at.as_bytes()) || under(at.as_bytes(), l.at)) && eq(l.key, d.key.as_bytes()) { ok = true } k = e + 1 }
            let mut k = 0; while k < all.len() && !ok { if let Step::Move { to, .. } | Step::Copy { to, .. } | Step::Rows { to, .. } | Step::Into { to, .. } | Step::Set { at: to, .. } = all[k] && (under(at.as_bytes(), to.as_bytes()) || under(to.as_bytes(), at.as_bytes())) { ok = true } k += 1 }
            if !ok { return Some(at) } } i += 1 } None
}
const WAY: &[u8] = b"\nTake the old name back (a Rust name may change: `#[form(name = \"old\")]`), or raise `VERSION` and write an `Upgrade`.";
/// Called by `entries![lock ..]` in a constant.
pub const fn hold(lock: &str, all: &[Def]) -> Said {
    let b = lock.as_bytes(); let mut i = 0;
    while i < b.len() { let e = find(b, b'\n', i); let t = cut(b, i, e); i = e + 1; if t.is_empty() { continue } let Some(l) = line(t) else { return Said::NO.and(b"contract.lock has a line that says nothing: ").and(t) };
        let (mut k, mut here) = (0, false);
        while k < all.len() { let d = &all[k]; k += 1;
            if eq(l.part, b"request") { let all = d.rights(); let mut g = 0; while g < 2 { let f = all[g]; g += 1; let mut n = 0; while n < f.len() { if let Shape::May(s) = f[n].shape && eq(s.op.key.as_bytes(), l.key) { here = true; if s.op.version < l.v || s.op.version == l.v && !is(s.op.shape, l.at, l.is) { return Said::NO.and(b"a published request was changed: ").and(l.all).and(b"\nTake the old name back, or raise `VERSION` of the request and write an `Upgrade`: open requests are stored in this form.") } } n += 1 } } continue }
            let mut old = eq(d.key.as_bytes(), l.key); let mut w = 0; while w < d.was.len() { if eq(d.was[w].as_bytes(), l.key) { old = true } w += 1 } if !old { continue } here = true;
            if l.v > d.version { return Said::NO.and(b"a newer version was published already: ").and(l.all) }
            if l.v == d.version && !holds(d, l) { return Said::NO.and(b"a published name was changed: ").and(l.all).and(WAY) } }
        if !here && !eq(l.part, b"request") { return Said::NO.and(b"a published component is gone: ").and(l.all).and(b"\nKeep it, or give its key to its successor: `const WAS`.") } }
    let mut k = 0; while k < all.len() { let d = &all[k]; k += 1; if published(b, d.key, d.version) { let mut n = 0; while n < d.sends.len() { if !sent(b, d, d.sends[n].name) { return Said::NO.and(b"a published version has a new write: ").and(d.sends[n].name.as_bytes()).and(b"\nRaise the version.") } n += 1 } } if published(b, d.key, d.version) && let Some(n) = needed(b, d, &d.shape, Way { up: None, name: "" }, true) { return Said::NO.and(b"a published version has something new that nobody has agreed to: ").and(d.key.as_bytes()).and(b" `").and(n.as_bytes()).and(b"`\nSaved documents do not have it, and people have read the list of what it sends. Make it an `Option`, or raise `VERSION`.") }
        if let Some(at) = from(b, d) { return Said::NO.and(b"an upgrade of ").and(d.key.as_bytes()).and(b" starts from a place that was never published: ").and(at.as_bytes()) } }
    Said::NO
}

// ───── at run time: writing the file, and the check of the hub ─────
fn told(s: &Shape) -> String { match s { Shape::Value(k) => (*k).into(), Shape::Group(_) => "group".into(), Shape::Choice(_) => "one of".into(), Shape::Rows(_) => "rows".into(), Shape::Call(_) => "call".into(), Shape::May(_) => "may".into(), Shape::Maybe(s) => format!("maybe {}", told(s)), Shape::List(s) => format!("list of {}", told(s)), Shape::Need(w) => format!("-> {}@{}", w.key, w.major), Shape::Ports(p) => format!("ports {}", p.join("|")) } }
fn walk(head: &str, at: String, s: &Shape, out: &mut Vec<String>) {
    if !matches!(s, Shape::Group(f) if at.is_empty() && !f.is_empty()) { out.push(format!("{head}{} {}", if at.is_empty() && head.ends_with(' ') { "/" } else { &at }, told(s))) }
    match s.bare() { Shape::Group(f) | Shape::Choice(f) => for s in f { if !matches!(s.shape, Shape::May(_)) { walk(head, format!("{at}/{}", s.name), &s.shape, out) } }, Shape::Rows(s) | Shape::List(s) if matches!(s.bare(), Shape::Group(_) | Shape::Choice(_)) => walk(head, format!("{at}/*"), s, out), _ => {} }
}
/// All names of these components, as the lock writes them.
pub fn lines(all: &[Def]) -> Vec<String> {
    let mut out = vec![]; for d in all { let h = format!("{}@{}", d.key, d.version); walk(&format!("{h} form "), String::new(), &d.shape, &mut out); walk(&format!("{h} gives "), String::new(), &d.out, &mut out); if !same(d.kind, "value") { walk(&format!("{h} keeps "), String::new(), &d.kept, &mut out) }
        for (n, s) in d.all_sends() { out.push(format!("{h} sends {n} {} {}", class(s.op.class), s.line)); if s.request == s.op.key { walk(&format!("{}@{} request ", s.op.key, s.op.version), String::new(), &s.op.shape, &mut out) } else if !matches!(s.asks, Shape::Group([])) { walk(&format!("{h} asks {n}"), String::new(), &s.asks, &mut out) } } }
    out.sort(); out.dedup(); out
}
/// What the hub asks before it takes a plugin: every name stands in its lock, and no line of the last release is missing. The second one is what rustc cannot see.
pub fn admit(all: &[Def], lock: &str, last_release: &str) -> Result<(), Vec<String>> {
    let here: Vec<&str> = lock.lines().collect(); let mut bad: Vec<String> = last_release.lines().filter(|l| !l.is_empty() && !here.contains(l)).map(|l| format!("published, and gone from the lock: {l}")).collect();
    bad.extend(lines(all).into_iter().filter(|l| !here.contains(&l.as_str())).map(|l| format!("not in the lock yet: {l}"))); let said = hold(lock, all); if !said.fine() { bad.push(said.text().into()) } if bad.is_empty() { Ok(()) } else { Err(bad) }
}
/// The one test of a plugin: `NEBULA_LOCK=write cargo test lock` adds the new lines before a release; without it a missing line fails.
pub fn test(path: &str, all: &[Def]) { let old = std::fs::read_to_string(path).unwrap_or_default(); let mut now: Vec<String> = old.lines().map(str::to_string).collect(); let new: Vec<String> = lines(all).into_iter().filter(|l| !now.contains(l)).collect(); if new.is_empty() { return }
    if std::env::var("NEBULA_LOCK").as_deref() == Ok("write") { now.extend(new); now.sort(); if std::fs::write(path, now.join("\n") + "\n").is_err() { panic!("cannot write {path}") } } else { panic!("not in {path} yet; write them with `NEBULA_LOCK=write cargo test lock`:\n{}", new.join("\n")) } }
