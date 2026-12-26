//! Everything that reads documents and runs no plugin code: what is missing, what does not belong there, what a new build cannot go on with, upgrades, export.
//! One document for a node, a trigger, a tool, a connection and a credential (the form of B; that A's cards fit into it was shown by judge 2 of round 2):
//! `{"use", "v", "data", "sources": [{"kind", "path", ..}]}`. What a person filled in stands in `data`; what comes from elsewhere stands in `sources` with the address it fills.
use crate::*;

/// One place, two givers: a typed value and a source, or a source inside another one. Refused when it is saved, and again before a call begins.
pub(crate) fn twice(r: &Json) -> Vec<String> { let all: Vec<&str> = r.get("sources").items().iter().filter_map(|s| s.get("path").as_str()).collect(); let mut out = vec![];
    for (i, at) in all.iter().enumerate() { let typed = r.get("data").at(at); if !at.is_empty() && *typed != Json::Null { out.push(format!("{at}: {typed} was typed here, and a source fills the same place")) }
        if all[..i].iter().any(|o| o == at) { out.push(format!("{at}: two sources for one place")) } if all.iter().any(|o| at.strip_prefix(o).is_some_and(|r| r.starts_with('/'))) { out.push(format!("{at}: another source fills the whole of which this is a part")) } } out }
/// What a starting build says about one resting call.
#[derive(Debug, Clone, PartialEq)] pub enum Verdict { GoesOn(Vec<String>), Held(Vec<String>) }
const ENVELOPE: &[&str] = &["id", "name", "use", "v", "rev", "state", "hosts", "data", "sources", "every", "steps", "left", "sign_in", "code"];
/// The kinds of source, and the keys each may have. The parser knows no others.
const SOURCES: &[(&str, &[&str])] = &[("use", &["id"]), ("scope", &["node"]), ("among", &["rows"]), ("pick", &["hole", "take", "rows"]), ("value", &["node", "take"]), ("hole", &["hole", "take", "about"]), ("call", &["call"]), ("calls", &["rows"])];

/// The ids in a document. `deep`: those inside nested calls too (who uses it?); otherwise only its own needs. `data` is never searched.
pub fn ids(r: &Json, deep: bool, out: &mut Vec<String>) {
    for s in r.get("sources").items() { if let Some(id) = s.get("id").as_str() { out.push(id.into()) }
        for m in s.get("rows").items() { if let Some(id) = m.get("id").as_str() { out.push(id.into()) } if deep { ids(m.get("call"), deep, out) } }
        if deep { ids(s.get("call"), deep, out) } }
}
/// Main 0.47.0: `config` and `credential_bindings` of the table `resources`, as a document of version 1.
pub fn from_main(kind: &str, config: Json, credential_bindings: &Json) -> Json {
    let sources = if let Json::Map(m) = credential_bindings { m.iter().map(|(k, id)| Json::map([("kind", Json::text("use")), ("path", Json::text(format!("/{k}"))), ("id", id.clone())])).collect() } else { vec![] };
    Json::map([("use", Json::text(kind)), ("v", Json::Num(1)), ("data", config), ("sources", Json::List(sources))])
}
enum Spot { Need(Spec), Data, Nowhere }
fn spot(args: &'static [Named], whole: Option<&'static Shape>, path: &str) -> Spot {
    if let Some(s) = whole && inside(s, path).is_some() { return Spot::Data }
    let p = path.trim_start_matches('/'); let (first, rest) = p.split_once('/').map_or((p, String::new()), |(a, b)| (a, format!("/{b}")));
    let Some(a) = args.iter().find(|a| a.name == first) else { return Spot::Nowhere };
    match a.spec { Spec::Data(s) => if inside(s, &rest).is_some() { Spot::Data } else { Spot::Nowhere },
        Spec::OneOf(cases) => { let (case, more) = rest.trim_start_matches('/').split_once('/').unwrap_or((rest.trim_start_matches('/'), "")); cases.iter().find(|c| c.0 == case).map_or(Spot::Nowhere, |c| spot(c.1, None, more)) }
        Spec::All(all) => spot(all, None, &rest), s if rest.is_empty() => Spot::Need(s), _ => Spot::Nowhere }
}
pub(crate) struct Known { pub key: &'static str, pub meta: Metadata, pub args: &'static [Named], pub whole: Option<&'static Shape> }
impl Registry {
    pub(crate) fn known(&self, r: &Json) -> Result<Known> { if let Ok(e) = self.verb(r) { return Ok(Known { key: e.def.key, meta: e.def.metadata, args: e.def.inputs, whole: if let Kind::Old { input, .. } = e.def.kind { Some(input) } else { None } }) } let t = self.thing(r).map_err(|f| if self.key(r).contains('/') { self.verb(r).err().unwrap_or(f) } else { f })?; Ok(Known { key: t.def.key, meta: t.def.metadata, args: t.def.inputs, whole: None }) }
}

impl Engine {
    /// Everything that is wrong with a document, at once and each with its address: a node, a trigger, a connection or a credential. Nothing is opened and nothing runs.
    pub fn missing(&self, r: &Json) -> Vec<String> {
        let mut out = vec![];
        if let Json::Map(m) = r { out.extend(m.keys().filter(|k| !ENVELOPE.contains(&k.as_str())).map(|k| format!("`{k}`: not known here"))) }
        if self.flow(r).is_some() { return out }
        let k = match self.0.reg.known(r) { Err(f) => { out.push(f.text); return out } Ok(k) => k };
        if r.get("v") != &Json::Num(i64::from(k.meta.version)) { out.push(format!("`{}` is stored as version {}, this build has {}", k.key, r.get("v"), k.meta.version)) }
        if r.get("state").as_str() == Some("revoked") { out.push(format!("`{}` was revoked", k.key)) }
        if k.args.iter().any(|a| matches!(a.spec, Spec::Back)) && r.get("left") == &Json::Null { out.push(format!("`{}`: a person has to sign in", k.key)) }
        let src = r.get("sources").items();
        out.extend(twice(r));
        for s in src {
            let (kind, at) = (s.get("kind").as_str().unwrap_or("?"), s.get("path").as_str().unwrap_or(""));
            let Some((_, keys)) = SOURCES.iter().find(|x| x.0 == kind) else { out.push(format!("{at}: `{kind}` is no kind of source")); continue };
            let closed = |m: &Json, keys: &[&str], here: &str, out: &mut Vec<String>| if let Json::Map(m) = m { out.extend(m.keys().filter(|k| !keys.contains(&k.as_str())).map(|k| format!("{here}: `{k}` is not known in a source `{kind}`"))) };
            let mut all = vec!["kind", "path", "needs", "called"]; all.extend(*keys); closed(s, &all, at, &mut out);
            for m in s.get("rows").items() { closed(m, if kind == "calls" { &["name", "approve", "about", "call"] } else { &["name", "id", "needs", "called"] }, &format!("{at}/{}", m.get("name").as_str().unwrap_or("?")), &mut out) }
            let fine = match spot(k.args, k.whole, at) { Spot::Data => matches!(kind, "value" | "hole"), Spot::Nowhere => false, Spot::Need(n) => matches!((n, kind), (Spec::On(_) | Spec::Maybe(_), "use" | "scope" | "pick") | (Spec::Among(_), "among") | (Spec::Act { .. }, "call") | (Spec::Tools, "calls")) };
            if !fine { out.push(format!("{at}: a source `{kind}` has no place here")) }
        }
        if let Some(s) = k.whole { let own = r.get("data").clone(); let own = if let Json::Map(m) = own { Json::Map(m.into_iter().filter(|(n, _)| !k.args.iter().any(|a| a.name == n)).collect()) } else { own }; out.extend(strict(s, &own, "", &|p| src.iter().any(|x| x.get("path").as_str() == Some(p)))) }
        self.fits(k.args, r, "", k.whole.is_some(), &mut out); out
    }
    /// Is anything at this address, a value or a source? For `is`: is it this text or this variant?
    fn filled(r: &Json, at: &str, is: Option<&str>) -> bool { let d = r.get("data").at(at); match is { Some(w) => d.as_str() == Some(w) || matches!(d, Json::Map(m) if m.contains_key(w)), None => d != &Json::Null || r.get("sources").items().iter().any(|s| s.get("path").as_str().is_some_and(|p| p == at || p.starts_with(&format!("{at}/")))) } }
    fn fits(&self, args: &'static [Named], r: &Json, at: &str, open: bool, out: &mut Vec<String>) {
        let need_spec = |s: &Spec| matches!(s, Spec::On(_) | Spec::Among(_) | Spec::Maybe(_) | Spec::Act { .. } | Spec::Tools);
        if !open && let Json::Map(m) = r.get("data").at(at) { for (k, v) in m { match args.iter().find(|a| a.name == *k).map(|a| a.spec) { Some(Spec::Data(_) | Spec::OneOf(_) | Spec::All(_)) => {}
            Some(s) if need_spec(&s) => if v != &Json::Null { out.push(format!("{at}/{k}: what stands here is chosen in `sources`, never in `data`")) }, _ => out.push(format!("{at}/{k}: there is no such field")) } } }
        for a in args {
            let here = format!("{at}/{}", a.name); let (need, data) = (source(r, &here), r.get("data").at(&here));
            for u in a.rules { let there = Self::filled(r, &format!("{at}/{}", u.other), u.is); let me = Self::filled(r, &here, None); let with = u.is.map_or_else(|| format!("`{}`", u.other), |i| format!("`{}` = `{i}`", u.other));
                if u.must && there && !me { out.push(format!("{here}: is needed together with {with}")) } if !u.must && !there && me { out.push(format!("{here}: has no use without {with}")) } }
            let one = |need: &Json, on: &str, here: &str, out: &mut Vec<String>| match need.get("id").as_str() {
                None if need.get("node").as_str().is_some() => {}
                None => out.push(format!("{here}: choose a `{on}`")),
                Some(id) => match self.thing(id) { Err(f) => out.push(format!("{here}: {}", f.text)),
                    Ok(t) => { if !self.0.reg.thing(&t).is_ok_and(|k| (k.can)(on)) { out.push(format!("{here}: `{id}` is a `{}` and cannot stand for `{on}`", t.get("use").as_str().unwrap_or("?"))) }
                        out.extend(self.missing(&t).into_iter().map(|m| format!("{here} -> {id}: {m}"))) } } };          // down to the last credential
            let among = |need: &Json, on: &str, out: &mut Vec<String>| { let l = need.get("rows").items(); if l.is_empty() { out.push(format!("{here}: name at least one `{on}`")) }
                for (i, m) in l.iter().enumerate() { let n = m.get("name").as_str().unwrap_or(""); if n.is_empty() || l[..i].iter().any(|o| o.get("name").as_str() == Some(n)) { out.push(format!("{here}: the name `{n}` is empty or stands twice")) } one(m, on, &format!("{here}/{n}"), out) } };
            match a.spec {
                Spec::Data(s) => out.extend(strict(s, data, &here, &|p| r.get("sources").items().iter().any(|x| x.get("path").as_str() == Some(p)))),
                Spec::Maybe(Spec::On(_)) if need == &Json::Null => {}
                Spec::On(on) | Spec::Maybe(&Spec::On(on)) => if need.get("kind").as_str() == Some("pick") { among(need, on, out) } else { one(need, on, &here, out) },
                Spec::Among(on) => among(need, on, out),
                Spec::OneOf(cases) => match data { Json::Map(m) if m.len() == 1 && let Some(c) = m.keys().next().and_then(|k| cases.iter().find(|c| c.0 == *k)) => self.fits(c.1, r, &format!("{here}/{}", c.0), false, out), d => { if let Json::Map(m) = d { out.extend(m.keys().filter(|k| !cases.iter().any(|c| c.0 == **k)).map(|k| format!("{here}/{k}: there is no such choice"))) } out.push(format!("{here}: choose one of {}", cases.iter().map(|c| c.0).collect::<Vec<_>>().join(", "))) } },
                Spec::All(all) => self.fits(all, r, &here, false, out),
                Spec::Act { takes, gives } => { let call = need.get("call"); if call == &Json::Null { out.push(format!("{here}: choose a call")) } else { out.extend(self.missing(call).into_iter().map(|m| format!("{here}: {m}"))); out.extend(self.unfit(call, takes, gives).map(|m| format!("{here}: {m}"))) } }
                Spec::Tools => for (i, t) in need.get("rows").items().iter().enumerate() { let n = t.get("name").as_str().unwrap_or("");
                    if n.is_empty() || need.get("rows").items()[..i].iter().any(|o| o.get("name").as_str() == Some(n)) { out.push(format!("{here}: the name `{n}` is empty or stands twice")) }
                    // A trigger waits for the world and a scope for its nodes: neither ends as a tool.
                    if let Ok(e) = self.0.reg.verb(t.get("call")) && matches!(e.def.kind, Kind::Hook { .. } | Kind::Feed | Kind::Open) { out.push(format!("{here}/{n}: `{}` is no call that ends", e.def.key)) }
                    out.extend(self.missing(t.get("call")).into_iter().map(|m| format!("{here}/{n}: {m}"))) },
                _ => {}
            }
        }
    }
    /// Does this call take what an `Act` gives, and hand back what it expects?
    fn unfit(&self, call: &Json, takes: &Shape, gives: &Shape) -> Option<String> {
        let card = self.0.reg.verb(call).ok()?.def; let Shape::Fields(have) = takes else { return None };
        for h in holes(call) { let Some(f) = have.iter().find(|f| f.name == h.name) else { return Some(format!("nobody fills the hole `{}`", h.name)) };
            if let Place::Data(at) = &h.at && h.take.is_empty() && let Some(Named { spec: Spec::Data(s), .. }) = card.inputs.iter().find(|a| format!("/{}", a.name) == *at) && !flows(f.shape, s) { return Some(format!("`{}` does not fit into {at}", h.name)) } }
        (!flows(card.gives, gives)).then(|| format!("`{}` does not give what is needed", card.key))
    }
    pub fn used_by(&self, id: &str, records: &[(&str, &Json)]) -> Vec<String> { records.iter().filter(|(_, r)| { let mut l = vec![]; ids(r, true, &mut l); l.iter().any(|x| x == id || self.below(x).contains(id)) }).map(|(n, _)| (*n).to_owned()).collect() }

    // ── a new build ──
    /// Before any traffic: reads everything that rests, moves it if the version of the verb has moved, and says for each call if it goes on (graft from C).
    pub fn arrive(&self) -> BTreeMap<String, Verdict> { let open: Vec<String> = { let d = self.0.disk.now(); d.begun.keys().filter(|k| !d.done.contains_key(*k) && !d.over.contains_key(*k)).cloned().collect() }; open.into_iter().map(|id| { let v = self.judge(&id); (id, v) }).collect() }
    pub(crate) fn judge(&self, id: &str) -> Verdict {
        let Some(mut r) = self.0.disk.now().begun.get(id).cloned() else { return Verdict::GoesOn(vec![]) };
        if r.get("nodes") != &Json::Null { return Verdict::GoesOn(vec![]) }
        let card = match self.0.reg.verb(&r) { Ok(e) => e.def, Err(f) => return Verdict::Held(vec![f.text]) };
        let (Json::Num(was), now) = (r.get("v").clone(), card.metadata.version) else { return Verdict::Held(vec!["no version".into()]) };
        let trigger = id.split_once('@').map(|(t, n)| format!("{t}{}", n.trim_start_matches(|c: char| c.is_ascii_digit())));
        let (mut bad, mut say) = (vec![], vec![]);
        if was as u32 != now {                                                      // the filled document and what it left behind, in one commit
            let up = (card.metadata.upgrades)(); let mut d = self.0.disk.now(); let (mut open, mut turn) = (d.book.get(id).cloned(), d.turns.get(id).cloned());
            let mut mark = trigger.as_ref().filter(|_| matches!(card.kind, Kind::Feed)).and_then(|t| d.left.get(t).cloned().map(|l| (t.clone(), l)));
            let mut asks: Vec<(Row, Json)> = d.rows.iter().filter(|(k, s)| k.call == id && s.1 == RowState::Maybe).map(|(k, s)| (k.clone(), s.0.ask.clone())).collect();
            let all = asks.iter_mut().try_for_each(|(k, a)| up.apply_sent(base(&k.step), a, was as u32, now)).and_then(|()| up.apply(&mut r, now).map(drop)).and_then(|()| open.as_mut().map_or(Ok(()), |o| up.apply_kept(&mut o.thing, was as u32, now))).and_then(|()| mark.as_mut().map_or(Ok(()), |(_, l)| { l.1 = of(&r); up.apply_kept(&mut l.0, was as u32, now) }))
                .and_then(|()| turn.as_mut().map_or(Ok(()), |t| { let mut s = t.get("state").clone(); up.apply_kept(&mut s, was as u32, now)?; if matches!(t, Json::Map(_)) { t.put("/state", s) } Ok(()) }));
            match all { Err(f) => return Verdict::Held(vec![f.text]), Ok(()) => { say.push(format!("moved from version {was} to {now}")); r.put("/use", Json::text(self.0.reg.key(&r))); d.begun.insert(id.into(), r.clone()); for (k, a) in asks { if let Some(x) = d.rows.get_mut(&k) { x.0.ask = a } } if let Some(o) = open { d.book.insert(id.into(), o); } if let Some(t) = turn { d.turns.insert(id.into(), t); } if let Some((t, l)) = mark { d.left.insert(t, l); } } }
        }
        let d = self.0.disk.now();
        let ticket = d.book.get(id); let rests = ticket.is_some() || d.asked.contains_key(id);
        for (row, (old, state)) in d.rows.iter().filter(|(k, _)| k.call == id && k.step != "(old)") { let step = base(&row.step); let arg = card.inputs.iter().find(|a| a.name == step);
            match arg.map(|a| a.spec) {
                Some(Spec::Step(c) | Spec::Steps(c)) if c == old.class => {}
                Some(Spec::Step(c) | Spec::Steps(c)) => bad.push(format!("step `{step}` was {:?} and is {c:?} now", old.class)),
                _ if rests => {}
                _ => bad.push(format!("step `{}` is recorded, and this build does not have it", row.step)) }
            let at = d.things.get(&old.on).and_then(|t| self.0.reg.thing(t).ok());
            if *state == RowState::Maybe && let Some(t) = at && let Kind::Connection { write, keyed, .. } = t.def.kind && let Some(w) = misfit(arg.and_then(|a| a.brings).map_or(if old.class == Class::Once { keyed } else { write }, |b| b.ask), &old.ask, "") { bad.push(format!("the stored request of `{}` cannot be read: {w}", row.step)) } }
        let old_steps: Vec<&str> = r.get("steps").items().iter().filter_map(|s| s.as_str()).collect();
        let new = steps(card.inputs); let new: Vec<&str> = new.items().iter().filter_map(|s| s.as_str()).collect();
        say.extend(new.iter().filter(|s| !old_steps.contains(s)).map(|s| if rests { format!("the new step `{s}` comes too late for this call and is not sent") } else { format!("the new step `{s}` will be sent") }));
        say.extend(old_steps.iter().filter(|s| !new.contains(s) && !d.rows.keys().any(|k| k.call == id && base(&k.step) == **s)).map(|s| format!("step `{s}` is gone and was never sent")));
        match (card.kind, ticket) { (Kind::Job { ticket: s, .. } | Kind::Hook { thing: s, .. }, Some(o)) => if let Some(w) = misfit(s, &o.thing, "") { bad.push(format!("the ticket does not fit this build: {w}; cancel works")) }, (_, Some(_)) => bad.push("this verb is no job any more; cancel works".into()), _ => {} }
        let left = card.inputs.iter().find_map(|a| if let Spec::Left(s) = a.spec { Some(s) } else { None });
        let mark = match card.kind { Kind::Feed => trigger.and_then(|t| d.left.get(&t)).map(|l| l.0.clone()), Kind::Asks(_) => None, _ => d.turns.get(id).map(|t| t.get("state").clone()) };
        if let (Some(s), Some(m)) = (left, mark) && m != Json::Null && let Some(w) = misfit(s, &m, "") { bad.push(format!("what was left the last time does not fit this build: {w}")) }
        if bad.is_empty() { Verdict::GoesOn(say) } else { Verdict::Held(bad) }
    }
    /// S5 for everything that is stored: a document, and the calls inside it, each by the steps of its own verb. All or nothing for the document itself;
    /// a call whose plugin is not here stays as it is and is named. Every word that comes back is shown before anything is saved.
    pub fn upgrade(&self, r: &Json) -> Result<(Json, Vec<String>)> {
        let mut r = r.clone(); let m = self.0.reg.known(&r)?.meta;
        let mut say = (m.upgrades)().apply(&mut r, m.version)?;
        let key = self.0.reg.key(&r); if r.get("use").as_str() != Some(&key) { say.push(format!("{} is called {key} now", r.get("use"))); r.put("/use", Json::text(key)) }
        let mut l = r.get("sources").items().to_vec();
        for s in &mut l { let at = s.get("path").as_str().unwrap_or("").to_owned();
            let mut go = |j: &mut Json, here: String| if j.get("call") != &Json::Null { match self.upgrade(j.get("call")) { Ok((new, l)) => { j.put("/call", new); say.extend(l.into_iter().map(|x| format!("{here}: {x}"))) } Err(f) => say.push(format!("{here}: not moved, {}", f.text)) } };
            go(s, at.clone()); let mut rows = s.get("rows").items().to_vec(); for m in &mut rows { let n = m.get("name").as_str().unwrap_or("?").to_owned(); go(m, format!("{at}/{n}")) } if !rows.is_empty() { s.put("/rows", Json::List(rows)) } }
        if !l.is_empty() { r.put("/sources", Json::List(l)) }
        Ok((r, say))
    }
    /// S11. Ids stay here; what goes out is what is needed and how it was called. Names of members, choices and holes are kept. `data` goes out as it is.
    pub fn export(&self, r: &Json) -> Json { self.walk(r, &mut |j| { let Some(id) = j.get("id").as_str().map(str::to_owned) else { return }; let t = self.0.disk.now().things.get(&id).cloned().unwrap_or_default(); j.cut("/id");
        j.put("/needs", t.get("use").clone()); j.put("/called", if t.get("name") == &Json::Null { Json::text(id) } else { t.get("name").clone() }) }) }
    /// Asks once for each different thing that is needed. What nobody chooses stays open, and `missing` names it.
    pub fn import(&self, r: &Json, choose: &mut dyn FnMut(&str, &str) -> Option<String>) -> Json { let mut asked: BTreeMap<(String, String), Option<String>> = BTreeMap::new();
        self.walk(r, &mut |j| { if let (Some(k), Some(c)) = (j.get("needs").as_str().map(str::to_owned), j.get("called").as_str().map(str::to_owned)) && let Some(id) = asked.entry((k.clone(), c.clone())).or_insert_with(|| choose(&k, &c)).clone() { j.cut("/needs"); j.cut("/called"); j.put("/id", Json::Text(id)) } }) }
    fn walk(&self, r: &Json, f: &mut dyn FnMut(&mut Json)) -> Json { let mut r = r.clone(); let mut l = r.get("sources").items().to_vec();
        for s in &mut l { f(s); if s.get("call") != &Json::Null { let c = self.walk(s.get("call"), f); s.put("/call", c) } let mut rows = s.get("rows").items().to_vec(); for m in &mut rows { f(m); if m.get("call") != &Json::Null { let c = self.walk(m.get("call"), f); m.put("/call", c) } } if !rows.is_empty() { s.put("/rows", Json::List(rows)) } }
        if !l.is_empty() { r.put("/sources", Json::List(l)) } r }
}
/// What a mark belongs to: the settings of its trigger.
pub(crate) fn of(r: &Json) -> Json { Json::List(vec![r.get("data").clone(), r.get("sources").clone()]) }
