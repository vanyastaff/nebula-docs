//! The words of the core. A plugin writes its own the same way; nothing here is known to the walks by name.
use crate::{kinds::Dec, node::Node, table::*, walk::lit_json};
use regex::Regex;
use serde_json::{Value, json};
use std::{cell::RefCell, collections::HashMap};

const TEXTS: &[Kind] = &[Kind::Text, Kind::Secret];
const fn view(id: &'static str) -> Word { Word { id, fits: &[], class: Class::View } }
const fn limit(id: &'static str, fits: &'static [Kind], laws: Laws) -> Word { Word { id, fits, class: Class::Limit(laws) } }
pub static LABEL: Word = view("label");
pub static HELP: Word = view("help");
pub static EXAMPLE: Word = view("example");
pub static WIDGET: Word = view("widget");
pub static GROUP: Word = view("group");
/// What the editor writes into a new form. It has no meaning later. (From "Permanent questions": `absent` / `start`.)
pub static START: Word = view("start");
/// `code("sql")`: the language of a text.
pub static CODE: Word = view("code");

pub(crate) fn interval(l: &Lit) -> Option<(Dec, Dec)> { match list(l) { [a, b] => Some((if *a == Lit::Null { Dec::MIN } else { number(a)? }, if *b == Lit::Null { Dec::MAX } else { number(b)? })), _ => None } }
pub(crate) fn number(l: &Lit) -> Option<Dec> { match l { Lit::Int(i) => Some(Dec::int(*i)), Lit::Dec(d) => Some(*d), _ => None } }
/// Where a value stands in its order. `None`: it has none.
pub fn rank(n: &Node) -> Option<Dec> { match n { Node::Int(i) => Some(Dec::int(*i)), Node::Float(f) => Some(Dec::of_f64(*f)), Node::Ranked { rank, .. } => Some(*rank), Node::Set(n) => rank(n), _ => None } }
fn within(l: &Lit, n: Dec) -> Option<bool> { interval(l).map(|(lo, hi)| lo <= n && n <= hi) }
fn count(l: &Lit, n: usize) -> Option<bool> { within(l, Dec::int(n as i128)) }
fn narrower(a: &Lit, b: &Lit) -> bool { matches!((interval(a), interval(b)), (Some(a), Some(b)) if b.0 <= a.0 && a.1 <= b.1) }
fn is_interval(l: &Lit) -> bool { interval(l).is_some_and(|(a, b)| a <= b) }
fn ends(l: &Lit, lo: &str, hi: &str) -> Option<Value> {
    let [a, b] = list(l) else { return None };
    let mut o = serde_json::Map::new();
    if *a != Lit::Null { o.insert(lo.into(), lit_json(a)); }
    if *b != Lit::Null { o.insert(hi.into(), lit_json(b)); }
    Some(o.into())
}
fn list(l: &Lit) -> &[Lit] { match l { Lit::List(l) => l, _ => &[] } }
fn txt(l: &Lit) -> &str { match l { Lit::Text(s) | Lit::Arm(s) => s, _ => "" } }
fn names(l: &Lit) -> bool { !list(l).is_empty() && list(l).iter().all(|k| matches!(k, Lit::Text(_))) }
/// `None`: this is no pattern.
pub(crate) fn matches(re: &str, s: &str) -> Option<bool> {
    thread_local! { static HAD: RefCell<HashMap<String, Option<Regex>>> = RefCell::new(HashMap::new()); }
    HAD.with(|h| { let mut h = h.borrow_mut(); if h.len() > 500 { h.clear() } h.entry(re.into()).or_insert_with(|| Regex::new(re).ok()).as_ref().map(|r| r.is_match(s)) })
}

pub static RANGE: Word = limit("range", &[Kind::Int, Kind::Float], Laws { test: |l, n| within(l, rank(n)?), implies: narrower, schema: |l, _| ends(l, "minimum", "maximum"), args: is_interval });
pub static LENGTH: Word = limit("length", TEXTS, Laws {
    test: |l, n| match n.bare() { Node::Text(s) => count(l, s.chars().count()), Node::Secret(s) => count(l, s.reveal().chars().count()), _ => None },
    implies: narrower, schema: |l, _| ends(l, "minLength", "maxLength"), args: is_interval });
pub static ITEMS: Word = limit("items", &[Kind::List, Kind::Map], Laws {
    test: |l, n| match n { Node::List(v) => count(l, v.len()), Node::Map(v) => count(l, v.len()), _ => None },
    implies: narrower, schema: |l, k| if k == Kind::Map { ends(l, "minProperties", "maxProperties") } else { ends(l, "minItems", "maxItems") }, args: is_interval });
/// `length` counts characters, as people do; a column or a header counts bytes.
pub static MAX_BYTES: Word = limit("max_bytes", TEXTS, Laws { test: |l, n| match (n.bare(), number(l)) { (Node::Text(s), Some(m)) => Some(Dec::int(s.len() as i128) <= m), (Node::Secret(s), Some(m)) => Some(Dec::int(s.reveal().len() as i128) <= m), _ => None }, implies: |a, b| matches!((number(a), number(b)), (Some(a), Some(b)) if a <= b), schema: |_, _| None, args: |l| number(l).is_some_and(|n| n > Dec::int(0)) });
const FORMATS: &[(&str, fn(&str) -> bool)] = &[("time", is_time), ("uuid", is_uuid), ("url", crate::kinds::is_url), ("email", is_email), ("duration", is_duration), ("int64", |s| s.parse::<i64>().is_ok_and(|i| i.to_string() == s))];
fn is_time(s: &str) -> bool { let p: Vec<_> = s.split(':').collect(); let two = |s: &str, m: u8| s.len() == 2 && s.bytes().all(|b| b.is_ascii_digit()) && s.parse::<u8>().is_ok_and(|n| n < m); matches!(p.len(), 2 | 3) && two(p[0], 24) && p[1..].iter().all(|p| two(p, 60)) }
/// `P1DT2H30M`, `PT0.5S`: at least one part, the parts in their order.
fn is_duration(s: &str) -> bool {
    let Some(s) = s.strip_prefix('P') else { return false };
    let (day, time) = match s.split_once('T') { Some((d, t)) => (d, Some(t)), None => (s, None) };
    let parts = |mut s: &str, units: &str| { let (mut n, mut left) = (0, units); while !s.is_empty() { let i = s.find(|c: char| !c.is_ascii_digit() && c != '.')?; let (num, rest) = s.split_at(i); let u = rest.chars().next()?; let at = left.find(u)?; if num.is_empty() || (num.contains('.') && (u != 'S' || num.starts_with('.') || num.ends_with('.') || num.matches('.').count() > 1)) { return None } left = &left[at + 1..]; s = &rest[1..]; n += 1 } Some(n) };
    match (parts(day, "YMWD"), time.map(|t| parts(t, "HMS"))) { (Some(n), None) => n > 0, (Some(_), Some(Some(n))) => n > 0, _ => false }
}
fn is_uuid(s: &str) -> bool { s.len() == 36 && s.bytes().enumerate().all(|(i, b)| if matches!(i, 8 | 13 | 18 | 23) { b == b'-' } else { b.is_ascii_hexdigit() }) }
fn is_email(s: &str) -> bool { s.split_once('@').is_some_and(|(a, d)| !a.is_empty() && !d.contains('@') && d.split('.').count() > 1 && d.split('.').all(|p| !p.is_empty()) && !s.chars().any(|c| c.is_whitespace() || c.is_control())) }
/// `format = "time"`: `time`, `uuid`, `url`, `email`, `duration`, `int64` (a number that JavaScript would round). A day, a moment and a decimal have types.
pub static FORMAT: Word = limit("format", &[Kind::Text], Laws { test: |l, n| match n.bare() { Node::Text(s) => FORMATS.iter().find(|f| f.0 == txt(l)).map(|f| f.1(s)), _ => None }, implies: |a, b| a == b, schema: |l, _| (txt(l) != "int64").then(|| json!({"format": if txt(l) == "url" { "uri" } else { txt(l) }})), args: |l| FORMATS.iter().any(|f| f.0 == txt(l)) });
pub static PATTERN: Word = limit("pattern", &[Kind::Text], Laws { test: |l, n| match n.bare() { Node::Text(s) => matches(txt(l), s), _ => None }, implies: |a, b| a == b, schema: |l, _| Some(json!({"pattern": txt(l)})), args: |l| Regex::new(txt(l)).is_ok() && !txt(l).is_empty() });
/// `accept = ["image/*", "application/pdf"]`
pub static ACCEPT: Word = limit("accept", &[Kind::File], Laws {
    test: |l, n| match n { Node::File(f) => { let said: Vec<Option<bool>> = list(l).iter().map(|a| f.is(txt(a))).collect(); if said.contains(&Some(true)) { Some(true) } else if said.contains(&None) { None } else { Some(false) } } _ => None },
    implies: |a, b| list(a).iter().all(|x| list(b).iter().any(|y| x == y || kind_in(txt(x), txt(y)))), schema: |_, _| None, args: names });
fn kind_in(kind: &str, want: &str) -> bool { want == "*/*" || kind == want || want.strip_suffix('*').is_some_and(|w| w.ends_with('/') && kind.starts_with(w)) }
pub static SIZE: Word = limit("size", &[Kind::File], Laws { test: |l, n| match n { Node::File(f) => within(l, Dec::int(i64::try_from(f.bytes()?.len()).ok()?.into())), _ => None }, implies: narrower, schema: |_, _| None, args: is_interval });
pub static UNIQUE_BY: Word = limit("unique_by", &[Kind::List], Laws {
    test: |l, n| {
        let Node::List(rows) = n else { return None };
        let (mut seen, mut waits) = (std::collections::BTreeSet::new(), false);
        for r in rows {
            let Node::Record(f) = r else { waits = true; continue };
            let k: Vec<String> = list(l).iter().map(|k| match f.get(txt(k)) { Some(Node::Wait) => { waits = true; String::new() } None | Some(Node::Null | Node::Keep) => String::new(), Some(Node::Secret(s)) => format!("secret {:?}", s.reveal()), Some(n) => format!("{n:?}") }).collect();
            if k.iter().any(String::is_empty) { continue }
            if !seen.insert(k) { return Some(false) } // two rows are the same already: what waits cannot repair it
        }
        if waits && !rows.iter().any(Node::waits) { return Some(true) } // a wrong row has its own finding
        if waits { None } else { Some(true) }
    },
    implies: |a, b| list(a).iter().all(|k| list(b).contains(k)), schema: |_, _| None, args: names });
/// Rules between the fields of a record.
pub static AT_LEAST_ONE: Word = limit("at_least_one", &[Kind::Record], Laws {
    test: |l, n| {
        let Node::Record(f) = n else { return None };
        let (mut waits, mut given) = (false, false);
        for k in list(l) { match f.get(txt(k)) { Some(Node::Wait) => waits = true, Some(n) if !silent(n) => given = true, _ => {} } }
        if given { Some(true) } else if waits { None } else { Some(false) }
    },
    implies: |a, b| list(a).iter().all(|k| list(b).contains(k)),
    schema: |l, _| Some(json!({"anyOf": list(l).iter().map(|k| json!({"required": [txt(k)]})).collect::<Vec<_>>()})), args: names });
/// `""` stays what the person typed, but it is no answer to "give one of these".
fn silent(n: &Node) -> bool { match n { Node::Null | Node::Keep => true, Node::Text(s) => s.is_empty(), Node::Secret(s) => s.reveal().is_empty(), _ => false } }
pub static AT_MOST_ONE: Word = limit("at_most_one", &[Kind::Record], Laws {
    test: |l, n| {
        let Node::Record(f) = n else { return None };
        let (mut open, mut given) = (0, 0);
        for k in list(l) { match f.get(txt(k)) { Some(Node::Wait) => open += 1, Some(n) if !silent(n) => given += 1, _ => {} } }
        if given > 1 { Some(false) } else if given + open > 1 { None } else { Some(true) }
    },
    implies: |a, b| list(b).iter().all(|k| list(a).contains(k)), schema: |_, _| None, args: names });
/// `given_for(token, url)`: the secret was given for this address, and whoever writes another one has to know it. The walk compares, because only
/// it has the vault; alone, `given_for(token)`, it says that somebody has looked and the secret belongs to no neighbour. (From entrant B.)
pub static GIVEN_FOR: Word = limit("given_for", &[Kind::Record], Laws { test: |l, n| { let Node::Record(f) = n else { return None }; (!list(l).iter().any(|k| matches!(f.get(txt(k)), Some(Node::Wait)))).then_some(true) }, implies: |a, b| list(a).first() == list(b).first() && list(b).iter().all(|k| list(a).contains(k)), schema: |_, _| None, args: names });
/// Each is not after the next one that is given. rustc has compared the units.
pub static ORDERED: Word = limit("ordered", &[Kind::Record], Laws {
    test: |l, n| {
        let Node::Record(f) = n else { return None };
        let (mut last, mut open): (Option<Dec>, bool) = (None, false);
        for k in list(l) { match f.get(txt(k)) {
            None | Some(Node::Null | Node::Keep | Node::Clear) => {} Some(Node::Wait) => { open = true; last = None }
            Some(n) => { let r = rank(n)?; if last.is_some_and(|l| l > r) { return Some(false) } last = Some(r) }
        } }
        if open { None } else { Some(true) }
    },
    implies: |a, b| a == b, schema: |_, _| None, args: names });

pub static CORE: &[&Word] = &[&LABEL, &HELP, &EXAMPLE, &WIDGET, &GROUP, &START, &CODE, &RANGE, &LENGTH, &ITEMS, &PATTERN, &ACCEPT, &SIZE, &MAX_BYTES, &FORMAT, &UNIQUE_BY, &AT_LEAST_ONE, &AT_MOST_ONE, &ORDERED, &GIVEN_FOR];
/// The law test of a limit (from "One judge"): on the samples, `implies` must never promise what `test` denies.
pub fn laws(w: &Word, args: &[Lit], values: &[Node]) -> Result<(), String> {
    let Class::Limit(Laws { test, implies, .. }) = &w.class else { return Ok(()) };
    for a in args { for b in args { if implies(a, b) { for v in values {
        if test(a, v) == Some(true) && test(b, v) == Some(false) { return Err(format!("{}: {a:?} implies {b:?}, but {v:?} passes the first only", w.id)) }
    } } } }
    for a in args { if test(a, &Node::Wait).is_some() { return Err(format!("{}: decides about a value that is not there yet", w.id)) } }
    Ok(())
}
