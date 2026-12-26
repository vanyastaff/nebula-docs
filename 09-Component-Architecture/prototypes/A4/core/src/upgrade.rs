//! One list of steps for everything that rests as a document: nodes, triggers, tools, connections, credentials, and for what they left behind (`kept`).
//! A step speaks of **addresses**, so one word moves a value, a connection and a computed value alike (the form of B). `/sign_in:key/header` means "inside the variant `key`".
//! A step never overwrites and never drops anything without a word: `apply` returns the words.
use crate::*;
enum Move { To(&'static str, &'static str), Copy(&'static str, &'static str), Rows(&'static str, &'static str, &'static str), Set(&'static str, Json), Kept(&'static str, &'static str), KeptSet(&'static str, Json), Sent(&'static str, &'static str, &'static str) }
#[derive(Default)] pub struct Upgrades(Vec<(u32, Vec<Move>)>);
fn at_or_below<'a>(path: &'a str, of: &str) -> Option<&'a str> { path.strip_prefix(of).filter(|r| r.is_empty() || r.starts_with('/')) }
fn path(s: &Json) -> &str { s.get("path").as_str().unwrap_or("") }
fn standing(r: &Json, at: &str) -> bool { r.get("data").at(at) != &Json::Null || r.get("sources").items().iter().any(|s| at_or_below(path(s), at).is_some()) }
enum No { Taken, NoUse }
/// Where `/sign_in:key/header` is in this document. A connection chooses its variant if none was chosen; a plain value only follows.
fn land(r: &Json, to: &str, need: bool) -> std::result::Result<String, No> {
    let mut real = String::new();
    for part in to.split('/').filter(|p| !p.is_empty()) { match part.split_once(':') { None => { real.push('/'); real.push_str(part) }
        Some((choice, case)) => { real.push('/'); real.push_str(choice);
            match r.get("data").at(&real) { Json::Null if need => {} Json::Map(m) if m.contains_key(case) => {} _ => return Err(if need { No::Taken } else { No::NoUse }) }
            real.push('/'); real.push_str(case) } } }
    if standing(r, &real) && !matches!(r.get("data").at(&real), Json::Map(m) if m.is_empty()) { Err(No::Taken) } else { Ok(real) }
}
fn lift(r: &mut Json, at: &str) {
    if let Some(d) = Some(format!("/data{at}")) { r.cut(&d); let mut up = d.as_str(); while let Some((p, _)) = up.rsplit_once('/') && p != "/data" && !p.is_empty() && matches!(r.at(p), Json::Map(m) if m.is_empty()) { let p = p.to_owned(); r.cut(&p); up = &d[..p.len()]; } }
    if let Json::Map(m) = r && let Some(Json::List(l)) = m.get_mut("sources") { l.retain(|s| at_or_below(path(s), at).is_none()) }
}
impl Upgrades {
    pub fn none() -> Self { Self::default() }
    pub fn from(mut self, v: u32) -> Self { self.0.push((v, vec![])); self }
    fn add(mut self, m: Move) -> Self { if let Some(l) = self.0.last_mut() { l.1.push(m) } self }
    /// A value, a connection, a whole group: whatever stands at `a` or below goes to `b`.
    pub fn moved(self, a: &'static str, b: &'static str) -> Self { self.add(Move::To(a, b)) }
    /// The same, and it stays where it was: one connection becomes two.
    pub fn copied(self, a: &'static str, b: &'static str) -> Self { self.add(Move::Copy(a, b)) }
    /// One connection becomes a list with one named member.
    pub fn listed(self, a: &'static str, b: &'static str, name: &'static str) -> Self { self.add(Move::Rows(a, b, name)) }
    /// Only where nothing stands. `set("/sign_in", {"public": {}})` chooses a variant.
    pub fn set(self, at: &'static str, v: Json) -> Self { self.add(Move::Set(at, v)) }
    /// A field of what rests: a ticket, the mark of a trigger, the state of a turn. `kept("", "/sync")` makes a plain text into a record.
    pub fn kept(self, a: &'static str, b: &'static str) -> Self { self.add(Move::Kept(a, b)) }
    pub fn kept_set(self, at: &'static str, v: Json) -> Self { self.add(Move::KeptSet(at, v)) }
    /// A field of a request that was sent by this step and has no answer yet (B's versions of a request, on the version of the component).
    pub fn sent(self, step: &'static str, a: &'static str, b: &'static str) -> Self { self.add(Move::Sent(step, a, b)) }
    fn steps(&self, from: u32, now: u32) -> Result<Vec<&Move>> { let mut l = vec![]; for at in from..now { l.extend(&self.0.iter().find(|(f, _)| *f == at).ok_or_else(|| Fault::wrong(format!("no way from version {at}")))?.1) } Ok(l) }
    /// engine only: `(from, to)` of one version, for the check against published names
    pub fn names(&self, v: u32) -> Option<Vec<(Option<&'static str>, &'static str)>> { self.0.iter().find(|(f, _)| *f == v).map(|(_, l)| l.iter().filter_map(|m| match m { Move::To(a, b) | Move::Copy(a, b) | Move::Rows(a, b, _) => Some((Some(*a), *b)), Move::Set(b, _) => Some((None, *b)), _ => None }).collect()) }
    /// engine only
    pub fn apply_kept(&self, rest: &mut Json, from: u32, now: u32) -> Result<()> { for m in self.steps(from, now)? { match m {
        Move::Kept("", b) => { let x = std::mem::take(rest); if x != Json::Null { rest.put(b, x) } }
        Move::Kept(a, b) => if let Some(x) = rest.cut(a) { rest.put(b, x) },
        Move::KeptSet(at, v) => if *rest != Json::Null && rest.at(at) == &Json::Null { rest.put(at, v.clone()) },
        _ => {} } } Ok(()) }
    /// engine only
    pub fn apply_sent(&self, step: &str, ask: &mut Json, from: u32, now: u32) -> Result<()> { for m in self.steps(from, now)? { if let Move::Sent(s, a, b) = m && *s == step && let Some(x) = ask.cut(a) { ask.put(b, x) } } Ok(()) }
    /// engine only: a pure function over the document, shown as a preview first
    pub fn apply(&self, r: &mut Json, now: u32) -> Result<Vec<String>> {
        let Json::Num(v) = *r.get("v") else { return Err(Fault::wrong("the document has no version")) };
        if v as u32 > now { return Err(Fault::new(Why::Held, format!("version {v} was written by a newer build; this one has {now}"))) }
        let mut say = vec![];
        for m in self.steps(v as u32, now)? { match m {
            Move::To(a, b) | Move::Copy(a, b) => {
                if !standing(r, a) { lift(r, a); continue }
                let plain = r.get("data").at(a).clone();
                let own: Vec<Json> = r.get("sources").items().iter().filter(|s| at_or_below(path(s), a).is_some()).cloned().collect();
                let need = own.iter().any(|s| !matches!(s.get("kind").as_str(), Some("value" | "hole")));
                match land(r, b, need) {
                    Err(No::Taken) => { say.push(format!("kept {a}: {b} is taken")); continue }
                    Err(No::NoUse) => { lift(r, a); say.push(format!("left out {a} = {plain}: it has no use here")); continue }
                    Ok(real) => { if matches!(m, Move::To(..)) { lift(r, a) }
                        if plain != Json::Null { r.put(&format!("/data{real}"), plain) } else if let Some((variant, _)) = real.rsplit_once('/') && b.contains(':') && r.get("data").at(variant) == &Json::Null { r.put(&format!("/data{variant}"), Json::Map(Default::default())) }
                        let mut l = r.get("sources").items().to_vec(); l.extend(own.into_iter().map(|mut s| { let p = format!("{real}{}", at_or_below(path(&s), a).unwrap_or("")); s.put("/path", Json::text(p)); s })); if !l.is_empty() { r.put("/sources", Json::List(l)) }
                        say.push(format!("{a} -> {real}")) } } }
            Move::Rows(a, b, name) => if let Some(mut one) = Some(source(r, a).clone()).filter(|s| s.get("kind").as_str() == Some("use")) {
                if standing(r, b) { say.push(format!("kept {a}: {b} is taken")); continue }
                lift(r, a); one.cut("/kind"); one.cut("/path"); one.put("/name", Json::text(*name)); let mut l = r.get("sources").items().to_vec(); l.push(Json::map([("kind", Json::text("among")), ("path", Json::text(*b)), ("rows", Json::List(vec![one]))])); r.put("/sources", Json::List(l)); say.push(format!("{a} -> {b}")) },
            Move::Set(at, x) => if !standing(r, at) { r.put(&format!("/data{at}"), x.clone()); say.push(format!("{at} = {x}")) },
            Move::Kept(..) | Move::KeptSet(..) | Move::Sent(..) => {}
        } }
        r.put("/v", Json::Num(i64::from(now)));
        Ok(say)
    }
}
