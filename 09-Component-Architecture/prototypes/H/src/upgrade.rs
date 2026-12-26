//! One set of steps for nodes, triggers, saved connections, credentials, for a step that has already begun, and for what the engine keeps.
//! A step is applied to one record at a time. Nothing crosses a row; `Into` goes from outside to every row alike. `nebula-workflow`.
use crate::{form::Shape, json::Json, record::{Record, Row, Source}};
use std::collections::BTreeSet;

#[derive(Clone, Copy)]
pub struct Upgrade { pub to: u32, pub steps: &'static [Step], pub kept: &'static [Step] }
impl Upgrade {
    pub const fn to(to: u32, steps: &'static [Step]) -> Self { Self { to, steps, kept: &[] } }
    /// The ticket, mark, turn or subscription that sleeps in the journal: `/ticket`, `/mark`, `/keep`, `/sub`, `/open`, `/item`.
    pub const fn kept(self, kept: &'static [Step]) -> Self { Self { kept, ..self } }
}
#[derive(Clone, Copy)]
pub enum Step {
    Move { from: &'static str, to: &'static str },                       // a value, a group or a connection, with every source in it
    Copy { from: &'static str, to: &'static str },                       // one need becomes two, both with the connection that was chosen
    Set { at: &'static str, json: &'static str },                        // only where nothing is
    Swap { at: &'static str, was: &'static str, now: &'static str },     // another spelling of a value
    Remove { at: &'static str },
    If(On, &'static [Step]),
    /// A plain list becomes rows, each a record of its own. `name`: the field of an item that names its row. `fields`: what an item has, for a list computed at run time.
    Rows { from: &'static str, to: &'static str, name: &'static str, fields: &'static [&'static str] },
    /// One value or connection goes into every row.
    Into { from: &'static str, to: &'static str },
}
#[derive(Clone, Copy)]
pub enum On { Is(&'static str, &'static str), Has(&'static str), Not(&'static str) }
impl On { const fn at(self) -> &'static str { match self { Self::Is(at, _) | Self::Has(at) | Self::Not(at) => at } } }
impl Step { pub(crate) const fn at(self) -> &'static str { match self { Self::Move { from: a, .. } | Self::Copy { from: a, .. } | Self::Set { at: a, .. } | Self::Swap { at: a, .. } | Self::Remove { at: a } | Self::Rows { from: a, .. } | Self::Into { from: a, .. } => a, Self::If(on, _) => on.at() } } }

/// Checked by the compiler when the component is registered.
pub const fn check(ups: &[Upgrade], version: u32, shape: &Shape, kept: &Shape) {
    let mut i = 0; let mut last = 1;
    while i < ups.len() {
        assert!(ups[i].to == last + 1, "upgrades go up by one version at a time"); last = ups[i].to;
        steps(ups[i].steps, if i + 1 == ups.len() { Some(shape) } else { None }); steps(ups[i].kept, if i + 1 == ups.len() { Some(kept) } else { None });
        i += 1;
    }
    assert!(last == version, "`VERSION` was raised without an `Upgrade` to it, or the other way round");
}
const fn steps(all: &[Step], shape: Option<&Shape>) {
    let mut s = 0;
    while s < all.len() {
        let end = match &all[s] {
            Step::Move { from, to } | Step::Copy { from, to } | Step::Rows { from, to, .. } => { assert!(same_rows(from.as_bytes(), to.as_bytes()), "a step may not carry anything from one row to another: both addresses must go through the same rows"); Some(to) }
            Step::Into { from, to } => { assert!(stars(to.as_bytes()) == stars(from.as_bytes()) + 1, "`Into` goes from outside into every row of one list"); Some(to) }
            Step::Set { at, .. } | Step::Swap { at, .. } => Some(at), Step::Remove { .. } => None,
            Step::If(on, inner) => { let mut k = 0; while k < inner.len() { assert!(same_rows(on.at().as_bytes(), inner[k].at().as_bytes()), "a condition speaks about the same rows as its steps"); k += 1 } steps(inner, shape); None }
        };
        if let (Some(end), Some(shape)) = (end, shape) { assert!(exists(shape, end.as_bytes(), 0), "a step of the last upgrade leads to a place that the form does not have") }
        s += 1;
    }
}
const fn stars(p: &[u8]) -> usize { let (mut i, mut n) = (0, 0); while i < p.len() { if p[i] == b'*' { n += 1 } i += 1 } n }
const fn same_rows(a: &[u8], b: &[u8]) -> bool {
    if stars(a) != stars(b) { return false } if stars(a) == 0 { return true }
    let (mut i, mut left) = (0, stars(a)); while left > 0 { if i >= b.len() || a[i] != b[i] { return false } if a[i] == b'*' { left -= 1 } i += 1 } true
}
const fn exists(s: &Shape, p: &[u8], at: usize) -> bool {
    if at >= p.len() { return true } if p[at] != b'/' { return false }
    let mut end = at + 1; while end < p.len() && p[end] != b'/' { end += 1 }
    match s { Shape::Maybe(s) => exists(s, p, at), Shape::Rows(s) | Shape::List(s) => end == at + 2 && p[at + 1] == b'*' && exists(s, p, end),
        Shape::Group(f) | Shape::Choice(f) => { let mut i = 0; while i < f.len() { let n = f[i].name.as_bytes(); let mut k = 0; let mut eq = n.len() == end - at - 1; while eq && k < n.len() { if n[k] != p[at + 1 + k] { eq = false } k += 1 } if eq { return exists(&f[i].shape, p, end) } i += 1 } false }
        _ => false }
}

/// Apply the steps to one record; what does not fit stays and is told.
pub fn apply(rec: Record, steps: &[Step], said: &mut Vec<String>) -> Result<Record, String> { steps.iter().try_fold(rec, |r, s| one(r, *s, "", "", said)) }
/// `gone` is the part of the addresses that has been walked: `/to/*` inside a row of `/to`.
fn one(rec: Record, step: Step, gone: &str, here: &str, said: &mut Vec<String>) -> Result<Record, String> {
    let cut = |p: &'static str| p.strip_prefix(gone).unwrap_or(p); let first = cut(step.at());
    if let Some(i) = first.find("/*") {
        let (list, gone) = (&first[..i], format!("{gone}{}", &first[..i + 2])); let (data, mut sources) = rec.into_parts();
        for s in &mut sources { match s {
            Source::Rows { at, rows } if at == list => for r in rows { r.record = one(r.record.clone(), step, &gone, &format!("{here}{at}[{}]", r.name), said)? },
            Source::Each { at, row, .. } if at == list => **row = one((**row).clone(), step, &gone, &format!("{here}{at}[*]"), said)?, _ => {} } }
        return Record::new(data, sources);
    }
    let (mut data, mut sources) = rec.into_parts();
    match step {
        Step::If(on, inner) => {
            let yes = match on { On::Has(at) => data.at(cut(at), false).is_some(), On::Not(at) => data.at(cut(at), false).is_none(), On::Is(at, of) => sources.iter().any(|s| matches!(s, Source::Use { at: a, pin } if a == cut(at) && pin.of == of)) };
            let rec = Record::new(data, sources)?; return if yes { inner.iter().try_fold(rec, |r, s| one(r, *s, gone, here, said)) } else { Ok(rec) }
        }
        Step::Remove { at } => { let at = cut(at); if take(&mut data, at).is_some() { sources.retain(|s| !under(s.at(), at)); said.push(format!("removed {here}{at}")) } }
        Step::Set { at, json } => { let at = cut(at); if data.at(at, false).is_none() { put(&mut data, at, Json::parse(json)?).map_err(|_| format!("no room for {here}{at}"))?; said.push(format!("set {here}{at}")) } }
        Step::Swap { at, was, now } => { let at = cut(at); if data.at(at, false) == Some(&Json::parse(was)?) && !sources.iter().any(|s| s.at() == at) { *data.at_mut(at).ok_or("gone")? = Json::parse(now)?; said.push(format!("{here}{at} is now {now}")) } }
        Step::Move { from, to } => shift(&mut data, &mut sources, cut(from), cut(to), here, said),
        Step::Copy { from, to } => { let (from, to) = (cut(from), cut(to)); if let Some(v) = data.at(from, false).cloned() { if put(&mut data, to, v).is_ok() { let more: Vec<Source> = sources.iter().filter(|s| under(s.at(), from)).cloned().map(|mut s| { let a = s.at_mut(); *a = format!("{to}{}", &a[from.len()..]); s }).collect(); sources.extend(more); said.push(format!("copied {here}{from} to {to}")) } else { said.push(format!("kept {here}{to}: it has its own")) } } }
        Step::Rows { from, to, name, fields } => to_rows(&mut data, &mut sources, cut(from), cut(to), name, fields, here, said)?,
        Step::Into { from, to } => {
            let (from, to) = (cut(from), cut(to)); let (list, rest) = to.split_once("/*").ok_or("`Into` needs rows")?;
            if data.at(from, false).is_some() {
                if !sources.iter().any(|s| s.at() == list && matches!(s, Source::Rows { .. } | Source::Each { .. })) { said.push(format!("kept {here}{from}: {list} has no rows")); return Record::new(data, sources) }
                let v = take(&mut data, from).ok_or("gone")?; let (moved, mut rest_of): (Vec<_>, Vec<_>) = sources.into_iter().partition(|s| under(s.at(), from));
                let give = |r: &mut Record, row: &str, said: &mut Vec<String>| -> Result<(), String> { let (mut d, mut s) = r.clone().into_parts();
                    if put(&mut d, rest, v.clone()).is_err() { said.push(format!("kept {here}{list}[{row}]{rest}: it has its own")); return Ok(()) }
                    s.extend(moved.iter().cloned().map(|mut m| { let at = m.at_mut(); *at = format!("{rest}{}", &at[from.len()..]); m })); *r = Record::new(d, s)?; said.push(format!("{here}{from} into {list}[{row}]{rest}")); Ok(()) };
                for s in &mut rest_of { match s { Source::Rows { at, rows } if at == list => for r in rows { give(&mut r.record, &r.name.clone(), said)? }, Source::Each { at, row, .. } if at == list => give(row, "*", said)?, _ => {} } }
                sources = rest_of;
            }
        }
    }
    Record::new(data, sources)
}
#[allow(clippy::too_many_arguments)] // the parts of one step
fn to_rows(data: &mut Json, sources: &mut Vec<Source>, from: &str, to: &str, name: &str, fields: &[&str], here: &str, said: &mut Vec<String>) -> Result<(), String> {
    let Some(old) = take(data, from) else { return Ok(()) };
    let (mut inside, mut rest): (Vec<_>, Vec<_>) = std::mem::take(sources).into_iter().partition(|s| under(s.at(), from));
    let new = if inside.len() == 1 && inside[0].at() == from { // the list is computed: the same source now fills one template
        let over = match &inside[0] { Source::Expression { text, .. } => text.clone(), Source::Reference { node, output, .. } => format!("$node.{node}{}", output.replace('/', ".")), _ => return Err(format!("{here}{from} is no list of values")) };
        let scalar = name.is_empty(); let row = Json::Obj(fields.iter().map(|f| (f.trim_start_matches('/').to_string(), Json::Null)).collect());
        let src = fields.iter().map(|f| Source::Expression { at: (*f).into(), text: if scalar { "$row".into() } else { format!("$row{}?", f.replace('/', ".")) } }).collect();
        Source::Each { at: to.into(), over, name: if scalar { "$row".into() } else { format!("$row{}", name.replace('/', ".")) }, row: Box::new(Record::new(row, src)?) }
    } else {
        let (mut rows, mut names) = (vec![], BTreeSet::new());
        for (i, item) in old.list().iter().enumerate() {
            let at = format!("{from}/{i}"); let own = inside.extract_if(.., |s| under(s.at(), &at)).map(|mut s| { let a = s.at_mut(); *a = a[at.len()..].to_string(); s }).collect::<Vec<_>>();
            let item = if let Json::Obj(_) = item { item.clone() } else { Json::obj([(fields.first().ok_or("`fields` is empty")?.trim_start_matches('/'), item.clone())]) };
            let base = item.at(if name.is_empty() { fields[0] } else { name }, false).and_then(Json::str).filter(|n| !n.is_empty()).map_or_else(|| (i + 1).to_string(), str::to_string);
            let mut n = base.clone(); let mut k = 2; while !names.insert(n.clone()) { n = format!("{base}-{k}"); k += 1 }
            rows.push(Row { name: n, record: Record::new(item, own)? });
        }
        Source::Rows { at: to.into(), rows }
    };
    put(data, to, Json::Null).map_err(|_| format!("{here}{to} is taken"))?; rest.push(new); *sources = rest; said.push(format!("{here}{from} are now the rows {to}")); Ok(())
}
pub(crate) fn under(at: &str, group: &str) -> bool { at == group || at.strip_prefix(group).is_some_and(|r| r.starts_with('/')) }
fn shift(data: &mut Json, sources: &mut [Source], from: &str, to: &str, here: &str, said: &mut Vec<String>) {
    let Some(v) = take(data, from) else { return };
    if let Err(v) = put(data, to, v) { let _ = put(data, from, v); said.push(format!("kept {here}{from}: {to} is taken")); return }
    for s in sources { if under(s.at(), from) { let at = s.at_mut(); *at = format!("{to}{}", &at[from.len()..]) } }
    said.push(format!("moved {here}{from} to {to}"));
}
fn take(data: &mut Json, at: &str) -> Option<Json> { let (up, last) = at.rsplit_once('/')?; match data.at_mut(up)? { Json::Obj(o) => o.remove(last), _ => None } }
fn put(data: &mut Json, at: &str, v: Json) -> Result<(), Json> {
    if at.is_empty() { return Err(v) } let mut here = data; let mut names = at.split('/').skip(1).peekable();
    while let Some(n) = names.next() {
        let Json::Obj(o) = here else { return Err(v) };
        if names.peek().is_none() { if o.contains_key(n) { return Err(v) } o.insert(n.into(), v); return Ok(()) }
        here = o.entry(n.to_string()).or_insert_with(|| Json::Obj(Default::default()));
    }
    Err(v)
}
