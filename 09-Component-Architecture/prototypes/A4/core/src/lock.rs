//! The names of a published version, in a file beside the plugin: `contract.lock`. A name is **written** in the signature and **lives** in the lock:
//! rustc compares the two (`plugin!`), so renaming an argument, a field, a step, a mark or an output of a published version does not compile.
//! One line for each name; the engine reads the same lines to check upgrades before it sees any document.
use crate::*;
pub struct Out<const N: usize> { buf: [u8; N], len: usize }
impl<const N: usize> Out<N> {
    pub const fn new() -> Self { Out { buf: [0; N], len: 0 } }
    pub const fn add(&mut self, s: &str) { let b = s.as_bytes(); let mut i = 0; while i < b.len() { assert!(self.len < N, "this card is too long for a lock; make two components of it"); self.buf[self.len] = b[i]; self.len += 1; i += 1 } }
    const fn num(&mut self, n: u32) { if n >= 10 { self.num(n / 10) } self.add(["0", "1", "2", "3", "4", "5", "6", "7", "8", "9"][(n % 10) as usize]) }
    pub const fn text(&self) -> &str { match std::str::from_utf8(self.buf.split_at(self.len).0) { Ok(s) => s, Err(_) => "" } }
}
impl<const N: usize> Default for Out<N> { fn default() -> Self { Self::new() } }
struct Pen<const N: usize> { out: Out<N>, head: Out<256>, at: Out<256> }
impl<const N: usize> Pen<N> {
    const fn line(&mut self, what: &str, more: &str, maybe: bool) { self.out.add(self.head.text()); self.out.add(" "); self.out.add(self.at.text()); self.out.add(": "); self.out.add(what); if !more.is_empty() { self.out.add(" "); self.out.add(more) } if maybe { self.out.add("?") } self.out.add("\n") }
    const fn down(&mut self, name: &str) -> usize { let was = self.at.len; self.at.add("/"); self.at.add(name); was }
    const fn fields(&mut self, f: &[Field]) { let mut i = 0; while i < f.len() { let was = self.down(f[i].name); self.shape(f[i].shape, false); self.at.len = was; i += 1 } }
    const fn shape(&mut self, s: &Shape, maybe: bool) { match s {
        Shape::Maybe(s) => self.shape(s, true), Shape::Any => self.line("any", "", maybe), Shape::Text => self.line("text", "", maybe), Shape::Num => self.line("number", "", maybe), Shape::Flag => self.line("flag", "", maybe), Shape::Sealed => self.line("secret", "", maybe), Shape::Blob => self.line("file", "", maybe),
        Shape::List(s) => { self.line("list", "", maybe); let was = self.down("*"); self.shape(s, false); self.at.len = was }
        Shape::Fields(f) => { self.line("object", "", maybe); self.fields(f) }
        Shape::OneOf(c) => { self.line("choice", "", maybe); let mut i = 0; while i < c.len() { let was = self.down(c[i].0); self.line("case", "", false); self.fields(c[i].1); self.at.len = was; i += 1 } } } }
    const fn args(&mut self, a: &[Named]) { let mut i = 0; while i < a.len() { let was = self.down(a[i].name); self.spec(&a[i].spec, a[i].brings, false); self.at.len = was; i += 1 } }
    const fn block(&mut self, name: &str, s: &Shape) { if let Shape::Fields([]) = s { return } let was = self.down(name); self.shape(s, false); self.at.len = was }
    /// The fields of a request are published names too: an open row holds them.
    const fn brought(&mut self, b: Option<Brought>) { if let Some(b) = b { self.line("step brings", b.key, false); self.block("(ask)", b.ask); self.block("(answer)", b.answer) } }
    const fn spec(&mut self, s: &Spec, brings: Option<Brought>, maybe: bool) { match s {
        Spec::Data(s) => self.shape(s, maybe), Spec::Maybe(s) => self.spec(s, brings, true), Spec::On(k) => self.line("on", k, maybe), Spec::Among(k) => self.line("among", k, maybe),
        Spec::Step(c) => { self.line("step", class(c), false); self.brought(brings) } Spec::Steps(c) => { self.line("steps", class(c), false); self.brought(brings) }
        Spec::Look => if let Some(b) = brings { self.line("looks", b.key, false) }
        Spec::Hold(s) => { self.line("hold", "", false); self.shape(s, false) } Spec::Left(s) => { self.line("left", "", false); self.shape(s, true) }
        Spec::Answer(s) => { self.line("answer", "", false); self.shape(s, false) } Spec::Door | Spec::Back | Spec::Now => {}
        Spec::Act { .. } => self.line("call", "", maybe), Spec::Tools => self.line("calls", "", maybe),
        Spec::All(a) => self.args(a),
        Spec::OneOf(c) => { self.line("choice", "", maybe); let mut i = 0; while i < c.len() { let was = self.down(c[i].0); self.line("case", "", false); self.args(c[i].1); self.at.len = was; i += 1 } } } }
}
const fn class(c: &Class) -> &'static str { match c { Class::Read => "read", Class::Write => "write", Class::Again => "again", Class::Once => "once" } }
/// `key@version path: what`, one line for each name of a card. What a component gives stands under `=`.
pub const fn names(plugin: &str, d: &Definition) -> Out<16384> {
    let mut p = Pen::<16384> { out: Out::new(), head: Out::new(), at: Out::new() };
    if !plugin.is_empty() { p.head.add(plugin); p.head.add("/") } p.head.add(d.key); p.head.add("@"); p.head.num(d.metadata.version);
    p.args(d.inputs);
    match &d.kind { Kind::Old { input: Shape::Fields(f), .. } => p.fields(f), Kind::Job { ticket, .. } => p.block("(rests)", ticket), Kind::Hook { thing, mark, .. } => { p.block("(rests)", thing); if let Some(m) = mark { p.block("(mark)", m) } }
        Kind::Connection { write, keyed, said } => { p.block("(write)", write); p.block("(keyed)", keyed); p.block("(said)", said) } _ => {} }
    if !matches!(d.kind, Kind::Connection { .. } | Kind::Credential) { p.at.add("="); p.shape(d.gives, false) }
    p.out
}
/// What stands in brackets is no word of an author but what rests or is sent. The first release that writes such a block may add it to a published version.
const fn first_time(now: &[u8], s: usize, p: usize, lock: &[u8]) -> bool { let mut i = s; while i + 1 < p { if now[i] == b'/' && now[i + 1] == b'(' { let mut e = i; while e < p && now[e] != b')' { e += 1 }
    let mut j = 0; while j < lock.len() { let f = next(lock, j); let (q, _) = split(lock, j, f); if eq(lock, q, now, s, e + 1 - s) { return false } j = f + 1 } return true } i += 1 } false }
const fn next(b: &[u8], mut i: usize) -> usize { while i < b.len() && b[i] != b'\n' { i += 1 } i }
const fn eq(a: &[u8], from: usize, b: &[u8], at: usize, n: usize) -> bool { if from + n > a.len() || at + n > b.len() { return false } let mut i = 0; while i < n { if a[from + i] != b[at + i] { return false } i += 1 } true }
/// The first byte of the path in a line, and the byte after it.
const fn split(b: &[u8], from: usize, to: usize) -> (usize, usize) { let mut i = from; while i < to && b[i] != b' ' { i += 1 } let s = i + 1; let mut e = s; while e < to && b[e] != b':' { e += 1 } (s, e) }
const fn has(all: &[u8], line: &[u8], from: usize, to: usize, or_optional: bool) -> bool { let mut i = 0; while i < all.len() { let e = next(all, i); if eq(all, i, line, from, to - from) && (e - i == to - from || (or_optional && e - i == to - from + 1 && all[e - 1] == b'?')) { return true } i = e + 1 } false }
/// Compiled by `plugin!`. Nothing published is gone or changed, and what is new in a published version is optional.
/// `at` is where the lines of the last component ended: a lock is written in the order of the plugin, so each component reads its own lines and not the whole file. Says where it stopped.
pub const fn locked(plugin: &str, d: &Definition, lock: &str, at: usize) -> usize {
    let now = names(plugin, d); let (now, all) = (now.text().as_bytes(), lock.as_bytes());
    if now.is_empty() { return at }
    let mut head = 0; while now[head] != b' ' { head += 1 } head += 1;
    let mut from = at; if !eq(all, from, now, 0, head) { from = 0; while from < all.len() && !eq(all, from, now, 0, head) { from = next(all, from) + 1 } }
    if from >= all.len() { return at }                                             // never published
    if eq(all, from, now, 0, now.len()) && !eq(all, from + now.len(), now, 0, head) { return from + now.len() }
    let mut to = from; while eq(all, to, now, 0, head) { to = next(all, to) + 1 } if to > all.len() { to = all.len() }
    changed(now, all.split_at(to).0.split_at(from).1); to
}
const fn changed(now: &[u8], lock: &[u8]) {
    let mut i = 0;
    while i < lock.len() { let e = next(lock, i); if e > i { let (s, _) = split(lock, i, e); if !has(now, lock, i, e, lock[s] != b'=') { say("a published name does not change by itself. In contract.lock, and not in the code: ", lock, i, e) } } i = e + 1 }
    let (mut i, mut free) = (0, (0, 0));
    while i < now.len() { let e = next(now, i); let (s, p) = split(now, i, e);
        let below = free.1 > 0 && eq(now, s, now, free.0, free.1) && now[s + free.1] == b'/';
        if !below && !has(lock, now, i, e, false) { let t = p + 2;
            let fine = first_time(now, s, p, lock) || now[s] == b'=' || now[e - 1] == b'?' || eq(now, t, b"step", 0, 4) || eq(now, t, b"hold", 0, 4) || eq(now, t, b"case", 0, 4) || eq(now, t, b"left", 0, 4) || eq(now, t, b"looks", 0, 5);
            let mut opt = false; let mut j = 0; while j < lock.len() { let f = next(lock, j); if f > j && lock[f - 1] != b'?' && f - j == e - i - 1 && eq(lock, j, now, i, f - j) { opt = true } j = f + 1 }
            if !fine && !opt { say("a new name in a published version must be optional: ", now, i, e) }
            free = (s, p - s) }
        i = e + 1 }
}
const fn say(why: &str, b: &[u8], from: usize, to: usize) -> ! { let mut o = Out::<1024>::new(); o.add(why); if let Ok(s) = std::str::from_utf8(b.split_at(to).0.split_at(from).1) { o.add(s) } o.add(". Give it its old name with #[name = \"..\"], or write a new version with an upgrade."); panic!("{}", o.text()) }
pub const fn locked_verbs(plugin: &str, l: &[Entry], lock: &str, mut at: usize) -> usize { let mut i = 0; while i < l.len() { at = locked(plugin, &l[i].def, lock, at); i += 1 } at }
pub const fn locked_thing(t: &Thing, lock: &str, at: usize) -> usize { locked("", &t.def, lock, at) }

// The first line of a lock is a seal over the others. It is against accidents (a bad merge, a hand edit), not against malice: for that, `follows`.
const SEAL: &str = "# seal ";
const fn digest(b: &[u8], mut i: usize) -> u64 { let mut h = 0xcbf2_9ce4_8422_2325; while i < b.len() { h = (h ^ b[i] as u64).wrapping_mul(0x100_0000_01b3); i += 1 } h }
const fn broken(lock: &str) -> bool { let b = lock.as_bytes(); if !eq(b, 0, SEAL.as_bytes(), 0, SEAL.len()) { return false } let (e, mut h, mut i) = (next(b, 0), 0u64, SEAL.len());
    while i < e && b[i] != b' ' { h = h << 4 | match b[i] { c @ b'0'..=b'9' => c - b'0', c @ b'a'..=b'f' => c - b'a' + 10, _ => return true } as u64; i += 1 } h != digest(b, e + 1) }
/// Compiled by `plugin!`.
pub const fn whole(lock: &str) { assert!(!broken(lock), "contract.lock was changed by hand, or a merge has lost a part of it. Take the file of the last release and let `Plugin::release` write the new names") }
fn head(line: &str) -> &str { line.split(' ').next().unwrap_or("") }
impl Plugin {
    /// The lines of today: what a release adds to `contract.lock`. Lines of older versions stay.
    pub fn names(&self) -> String { let mut s = String::new(); for e in self.verbs.iter().flat_map(|l| l.iter()) { s.push_str(names(self.key, &e.def).text()) } for t in self.things { s.push_str(names("", &t.def).text()) } s }
    fn lines(&self) -> impl Iterator<Item = &str> { self.lock.lines().filter(|l| !l.is_empty() && !l.starts_with('#')) }
    /// Asked by the hub and by CI, with the lock of the **last published** release: a line that was published never goes away. rustc cannot ask this, because it does not know the last release.
    pub fn follows(&self, last: &str) -> Vec<String> { let mut out = if self.lock.starts_with(SEAL) { vec![] } else { vec!["contract.lock has no seal".to_owned()] }; if broken(self.lock) { out.push("the seal of contract.lock is broken".into()) }
        out.extend(last.lines().filter(|l| !l.is_empty() && !l.starts_with('#') && !self.lines().any(|m| m == *l || m.strip_suffix('?') == Some(l))).map(|l| format!("published and lost: {l}"))); out }
    /// The lock after a release: what was published stays, what is new is written beside the lines of its component.
    pub fn release(&self) -> String { let mut l: Vec<String> = self.lines().map(str::to_owned).collect();
        for n in self.names().lines() { if l.iter().any(|x| x == n) { continue } let at = l.iter().rposition(|x| head(x) == head(n)).map_or(l.len(), |i| i + 1); l.insert(at, n.to_owned()) } let l: String = l.iter().map(|x| format!("{x}\n")).collect(); format!("{SEAL}{:016x} (`release` writes this file)\n{l}", digest(l.as_bytes(), 0)) }
    /// Upgrades against published names: each old name is one that existed, each new one is one that exists, and nothing that must be there is forgotten. No document of a user is needed for this.
    pub fn check(&self) -> Vec<String> {
        let now = self.names(); let mut out = vec![]; if broken(self.lock) { out.push("contract.lock was changed by hand, or a merge has lost a part of it".to_owned()) }
        let mut seen: Vec<&str> = self.lines().map(head).collect(); seen.dedup(); for (i, h) in seen.iter().enumerate() { if seen[..i].contains(h) { out.push(format!("contract.lock: the lines of {h} do not stand together")) } }
        let of = |t: &str, head: &str| -> Vec<(String, String)> { t.lines().filter_map(|l| l.strip_prefix(head)?.strip_prefix(' ')?.split_once(": ").map(|(p, w)| (p.to_owned(), w.to_owned()))).collect() };
        let all: Vec<(String, Metadata)> = self.verbs.iter().flat_map(|l| l.iter()).map(|e| (format!("{}/{}", self.key, e.def.key), e.def.metadata)).chain(self.things.iter().map(|t| (t.def.key.to_owned(), t.def.metadata))).collect();
        let mut keys: Vec<&str> = self.lines().filter_map(|l| l.split('@').next()).collect(); keys.dedup();
        out.extend(keys.iter().filter(|k| !all.iter().any(|(n, m)| n == **k || m.was.contains(k))).map(|k| format!("`{k}` was published and is gone; say `was = [\"{k}\"]` on what it is called now")));
        for (key, m) in &all { let up = (m.upgrades)(); for old in [key.as_str()].into_iter().chain(m.was.iter().copied()) { for v in 1..m.version {
            let had = of(self.lock, &format!("{old}@{v}")); if had.is_empty() { continue }
            let next = [of(self.lock, &format!("{key}@{}", v + 1)), of(&now, &format!("{key}@{}", v + 1)), of(self.lock, &format!("{old}@{}", v + 1))].into_iter().find(|l| !l.is_empty()).unwrap_or_default();
            let Some(steps) = up.names(v) else { out.push(format!("`{key}`: no way from version {v}")); continue };
            let (is, plain) = (|l: &[(String, String)], p: &str| l.iter().any(|(q, _)| *q == p || q.starts_with(&format!("{p}/")) || p.starts_with(&format!("{q}/")) && l.iter().any(|(x, w)| x == q && w.starts_with("any"))), |p: &str| p.replace(':', "/"));
            for (i, (a, b)) in steps.iter().enumerate() { if let Some(a) = a && !is(&had, a) && !steps[..i].iter().any(|(_, t)| plain(t) == *a) { out.push(format!("`{key}`: the upgrade from {v} speaks of {a}, which version {v} never had")) } if !next.is_empty() && !is(&next, &plain(b)) && !steps[i + 1..].iter().any(|(f, _)| f.is_some_and(|f| f == *b)) { out.push(format!("`{key}`: the upgrade from {v} writes to {b}, which version {} does not have", v + 1)) } }
            for (p, w) in had.iter().filter(|(p, w)| p.matches('/').count() == 1 && !p.starts_with('=') && !["step", "hold", "left", "answer"].iter().any(|k| w.starts_with(k))) { if !next.is_empty() && !next.iter().any(|(q, _)| q == p) && !steps.iter().any(|(a, _)| a.is_some_and(|a| a == p || a.starts_with(&format!("{p}/")))) { out.push(format!("`{key}`: {p} ({w}) of version {v} goes nowhere")) } }
        } } }
        out
    }
}
