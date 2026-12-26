//! Question 1 of the final: the next release of `core.datetime` over 200 stored nodes, a third with expressions, read by the old and the new build in turns.
//! `cargo test -p app --test q1 -- --nocapture`
use app::datetime::{v1, v2};
use form::{Change, Draft, Form, Ref, Root, Source, check, covers_now, release, upgrade, upgrade_from};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

struct Dice(u64);
impl Dice { fn up_to(&mut self, n: u64) -> u64 { self.0 ^= self.0 << 13; self.0 ^= self.0 >> 7; self.0 ^= self.0 << 17; self.0 % n } fn one(&mut self, n: u64) -> bool { self.up_to(n) == 0 } }
/// A node as people store it: fields of its operation, sometimes a field of an operation that was chosen before, in a third of the nodes expressions.
fn node(r: &mut Dice, i: usize) -> Draft {
    let op = ["format", "parse", "add", "subtract", "diff"][i % 5];
    let mut all: Vec<(&str, Value, &[&str], bool)> = vec![("input", json!(format!("t{i}")), &["format", "parse", "add", "subtract"], true), ("format", json!("%Y"), &["format"], true), ("format", json!("%d"), &["parse"], false), ("tz_offset_seconds", json!(3600), &["format"], false),
        ("amount", json!(r.up_to(90)), &["add", "subtract"], true), ("unit", json!(["hours", "weeks"][r.up_to(2) as usize]), &["add", "subtract", "diff"], false), ("from", json!("a"), &["diff"], true), ("to", json!("b"), &["diff"], true)];
    let (mut m, mut computed) = (Map::new(), vec![]);
    let with = i % 3 == 0;
    let mut put = |r: &mut Dice, m: &mut Map<String, Value>, k: &str, v: Value| if with && r.one(2) { computed.push((k.to_owned(), v)); m.insert(k.into(), Value::Null); } else { m.insert(k.into(), v); };
    put(r, &mut m, "op", json!(op));
    for (k, v, ops, must) in all.drain(..) { if !m.contains_key(k) && if ops.contains(&op) { must || r.one(2) } else { r.one(6) } { put(r, &mut m, k, v) } }
    computed.into_iter().fold(Draft::new(m.into()), |d, (k, v)| d.expression(&format!("/{k}"), &v.to_string()))
}
/// An expression says its value, so both builds see the same run.
fn run<T: Form>(d: Draft, go: fn(T) -> String) -> Result<String, String> {
    let results: BTreeMap<String, Value> = d.sources.iter().map(|s| (s.path().to_owned(), if let Source::Expression { text, .. } = s { serde_json::from_str(text).unwrap() } else { Value::Null })).collect();
    let r = check::<T>(d);
    let Some(v) = r.valid else { return Err(format!("{:?}", r.notes)) };
    let r = v.fill(&results);
    match r.valid { Some(v) => Ok(go(v.ready().unwrap().take().unwrap())), None => Err(format!("{:?}", r.notes)) }
}
#[test]
fn q1_the_next_release_of_core_datetime() {
    let (mut same, mut told, mut refused, mut silent, mut vanished, mut back_refused, mut back_changed, mut untouched) = (0, 0, 0, vec![], vec![], 0, 0, 0);
    let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
    let r1 = release(1, v1::DateTimeInput::SHAPE);
    let old_only = std::slice::from_ref(&r1);
    let mut r = Dice(20_260_919);
    let mut with = 0;
    for i in 0..200 {
        let stored = Draft { form: Some(r1.id.to_string()), ..node(&mut r, i) };
        with += usize::from(!stored.sources.is_empty());
        let before = run(stored.clone(), v1::run).unwrap_or_else(|e| panic!("{stored:?} {e}"));
        let (new, ch) = upgrade::<v2::DateTimeInput>(stored.clone()).unwrap();
        for c in &ch { *kinds.entry(format!("{c:?}").split([' ', '{']).next().unwrap().to_owned()).or_default() += 1 }
        let warns = ch.iter().any(|c| !matches!(c, Change::Moved { .. } | Change::OldDefault { .. } | Change::Mapped { .. }));
        match run(new.clone(), v2::run) { Ok(now) if now == before => same += 1, Ok(_) if warns => told += 1, Ok(now) => silent.push(format!("{stored:?}: {before} -> {now} {ch:?}")), Err(_) => refused += 1 }
        // every stored value stands somewhere, or a change names it
        for (k, v) in stored.data.as_object().unwrap() { let key = if k == "amount" { "count" } else { k }; if new.data.get(key) != Some(v) && !format!("{ch:?}").contains(&format!("/{k}\"")) { vanished.push(format!("{k} of {stored:?}")) } }
        // the old build: a node that nobody saved is as it was; one that the new build has saved is refused, not misread
        let (d, c) = upgrade_from(old_only, &Ref::Const(v1::DateTimeInput::SHAPE), stored.clone()).unwrap(); assert!(c.is_empty() && d == stored); untouched += 1;
        match upgrade_from(old_only, &Ref::Const(v1::DateTimeInput::SHAPE), new.clone()) { Err(_) => back_refused += 1, Ok((d, _)) => if d.data != new.data { back_changed += 1 } }
        // saved again by the new build, it is the same document
        let (again, c) = upgrade::<v2::DateTimeInput>(new.clone()).unwrap(); assert!(c.is_empty() && again == new);
    }
    let text = include_str!("../src/datetime.rs");
    let part = |v: &str| { let a = text.find(&format!("//#begin {v}")).unwrap(); text[a..].lines().skip(1).take_while(|l| !l.contains("//#end")).map(str::trim).filter(|l| !l.is_empty() && !l.contains("#[form(")).map(Into::into).collect::<Vec<String>>() };
    let (a, mut b) = (part("v1"), part("v2")); let (na, nb) = (a.len(), b.len()); let gone = a.iter().filter(|l| match b.iter().position(|x| x == *l) { Some(i) => { b.remove(i); false } None => true }).count();
    println!("q1: 200 nodes, {with} with expressions, five operations");
    println!("  the author: {} lines new or changed ({} of them marks), {gone} old lines gone; v1 {na} lines, v2 {nb}", b.len(), b.iter().filter(|l| l.contains("#[was")).count());
    println!("  the same run {same} | another run, and a change says so {told} | refused at the check {refused} | another run in SILENCE {} | a value gone in SILENCE {}", silent.len(), vanished.len());
    println!("  what the upgrade reports: {kinds:?}");
    println!("  way back: {untouched} untouched nodes open in the old build; of 200 that the new build saved, {back_refused} are refused by the old build, {back_changed} misread");
    assert_eq!(silent, Vec::<String>::new()); assert_eq!(vanished, Vec::<String>::new()); assert_eq!((back_refused, back_changed), (200, 0));
    assert_eq!(v2::DateTimeInput::RELEASES[0].id, r1.id);
}
/// What rustc says when the author forgets a mark (the same lines run here).
#[test]
fn q1_each_forgotten_mark() {
    let old = release(1, v1::DateTimeInput::SHAPE);
    let without = |key: &str, mark: Value| { let mut d = form::describe(v2::DateTimeInput::SHAPE); for a in d["root"]["items"][1]["arms"].as_array_mut().unwrap() { for i in a["items"].as_array_mut().unwrap() { if i["ask"] == key && i["was"][0] == mark { i.as_object_mut().unwrap().remove("was"); } } } covers_now("core.datetime@1", &old, &form::parse(&d, &form::Known::default()).unwrap()) };
    assert_eq!(covers_now("core.datetime@1", &old, v2::DateTimeInput::SHAPE), Ok(()));
    let (a, b) = (without("count", json!({"at": "amount"})).unwrap_err(), without("tz_offset_seconds", json!("beyond")).unwrap_err());
    println!("q1 forgotten rename: {a}\nq1 forgotten move: {b}\nq1 not named by rustc, told by the upgrade of each document: a new default (OldDefault), `format` in one more operation (WasAside, NowRead)");
    assert!(a.contains("/?args/add/amount") || a.contains("/amount") || a.contains("count"), "{a}"); assert!(b.contains("does not ask it any more"), "{b}");
}
