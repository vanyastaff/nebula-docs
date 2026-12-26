//! Question 1: `cargo test -p demo --test q1 -- --nocapture`
//! `core.datetime` gets a second release (`demo/src/q1.rs`): `format` is owed for one more operation,
//! `tz_offset_seconds` moves from `format` to `parse`, `input` is called `instant`, a silent `unit` is
//! hours and no longer days. 200 stored nodes, a third with an expression; an old and a new build
//! write them in turns. The builds know only their own editions; what they pass on is a pack.
use demo::q1::{v1, v2};
use nebula_form::serde_json::{Value, from_value, json};
use nebula_form::*;
use std::collections::{BTreeMap, BTreeSet};

const OPS: [&str; 5] = ["format", "parse", "add", "subtract", "diff"];
/// The document, its sources, and what the expressions give in the run.
fn node(i: usize) -> (Value, Value, BTreeMap<String, Value>) {
    let op = OPS[i % 5];
    let mut d = json!({"op": op, "data": {"mark": format!("w-data{i}")}});
    let mut put = |k: &str, v: Value| d[k] = v;
    if op != "diff" {
        put("input", json!(format!("w-in{i}")))
    }
    match op {
        "format" => {
            put("format", json!(format!("w-f{i}")));
            if i % 2 == 0 {
                put("tz_offset_seconds", json!(i * 60))
            }
        }
        "parse" if i % 4 != 0 => put("format", json!(format!("w-p{i}"))),
        "add" | "subtract" => put("amount", json!(i)),
        "diff" => {
            put("from", json!(format!("w-a{i}")));
            put("to", json!(format!("w-b{i}")))
        }
        _ => {}
    }
    if i % 5 > 1 && i % 2 == 0 {
        put("unit", json!("minutes"))
    }
    // What was typed before the operation was changed stands aside.
    if op == "add" && i % 7 == 0 {
        put("format", json!(format!("w-old{i}")))
    }
    let (mut sources, mut results) = (json!([]), BTreeMap::new());
    if i % 3 == 0 {
        let keys: Vec<String> = d.as_object().unwrap().keys().filter(|k| *k != "data").cloned().collect();
        let p = format!("/{}", keys[(i / 3) % keys.len()]);
        results.insert(format!("$x{p}"), d.pointer(&p).unwrap().clone());
        *d.pointer_mut(&p).unwrap() = json!(null);
        sources = json!([{"kind": "expression", "path": p, "text": format!("$x{p}")}])
    }
    (d, sources, results)
}
struct Build {
    kinds: Kinds,
    form: Form,
    own: Shelf,
}
impl Build {
    fn new(form: &Form, chain: &[Edition]) -> Build {
        let mut own = Shelf::default();
        own.chain(chain);
        Build { kinds: demo::kinds(), form: form.clone(), own }
    }
    /// The code's view; `None`: it is not right.
    fn run(&self, shelf: &Shelf, s: &Stored, v: &Vault, results: &BTreeMap<String, Value>) -> Option<Value> {
        let t = open(s, &self.form, &self.kinds, v).unwrap();
        let named = t
            .sources()
            .iter()
            .filter_map(|p| match &p.source.from {
                From::Expression { text } => Some((p.path.clone(), results[text].clone())),
                _ => None,
            })
            .collect();
        let valid = check(&self.form, &self.kinds, t).ok()?;
        let r = settle_moved(shelf, &self.form, &self.kinds, &valid, &named).ok()?;
        let mut o = r.tree().json();
        if let Some(v) = o.as_object_mut().unwrap().remove("instant") {
            o["input"] = v
        }
        Some(o)
    }
}
fn words(v: &Value, out: &mut BTreeSet<String>) {
    match v {
        Value::String(s) if s.starts_with("w-") => drop(out.insert(s.clone())),
        Value::Array(a) => a.iter().for_each(|v| words(v, out)),
        Value::Object(o) => o.values().for_each(|v| words(v, out)),
        _ => {}
    }
}
#[test]
fn q1() {
    use Rooted;
    let (e1, e2) = (v1::DateTime::edition(), v2::DateTime::edition());
    assert_eq!(v2::DateTime::chain()[0].form.id(), e1.form.id(), "the sealed file is the first release");
    let old = Build::new(&e1.form, std::slice::from_ref(e1));
    let new = Build::new(&e2.form, &[e1.clone(), e2.clone()]);
    let gaps = new.own.plan(&new.kinds, &e1.form.id(), &e2.form.id()).unwrap().gaps;
    println!("what the plan says before anybody moves:");
    for g in &gaps {
        println!("  {:?} {} {} {} ({})", g.harm, g.at, g.code, g.what, g.why.as_deref().unwrap_or("-"))
    }
    // Two places have another name in the new form.
    let told: BTreeSet<String> = gaps.iter().map(|g| g.at.replace("/instant", "/input")).collect();
    let (mut same, mut told_n, mut silent, mut person, mut early) = (0, 0, vec![], 0, 0);
    let (mut lost, mut other_after, mut back_right, mut turns) = (vec![], vec![], 0, 0);
    for i in 0..200 {
        let (d, s, results) = node(i);
        let mut v = Vault::new();
        let t = Tree::read(d, from_value(s).unwrap()).unwrap();
        let valid = check(&e1.form, &old.kinds, t).unwrap_or_else(|r| panic!("{i} {:?}", r.lines()));
        let first = valid.draft().clone().stow(vec![], &mut v).unwrap();
        let before = old.run(&old.own, &first, &v, &results).unwrap();
        let m = upgrade(&new.own, &new.kinds, &first, &e2.form.id(), &mut v).unwrap();
        // What the new code gets, against what the old one got.
        match (&m.now, new.run(&new.own, &m.stored, &v, &results)) {
            (Err(_), _) => person += 1,
            (Ok(_), None) => early += 1,
            (Ok(_), Some(after)) => {
                let keys: BTreeSet<&String> = before.as_object().unwrap().keys().chain(after.as_object().unwrap().keys()).collect();
                let differs: Vec<_> = keys.into_iter().filter(|k| before.get(*k) != after.get(*k)).collect();
                match differs.iter().all(|k| told.contains(&format!("/{k}"))) {
                    _ if differs.is_empty() => same += 1,
                    true => told_n += 1,
                    false => silent.push((i, before.clone(), after)),
                }
            }
        }
        // In turns: new, old, new, old. Each one edits what it shows.
        let mut all = BTreeSet::new();
        words(&first.to_json(), &mut all);
        let mut now = first;
        for turn in 0..4 {
            let me = if turn % 2 == 0 { &new } else { &old };
            // The document comes as a pack; the reader has nothing but his own editions.
            let shelf = if now.form == me.form.id() { me.own.clone() } else if turn % 2 == 0 { new.own.clone() } else {
                let pack = new.own.pack_for(&now, &me.form.id()).unwrap();
                let wire = nebula_form::serde_json::to_string(&pack).unwrap();
                let mut kinds = demo::kinds();
                let (mut shelf, doc) = nebula_form::serde_json::from_str::<Pack>(&wire).unwrap().unpack(&mut kinds).unwrap();
                assert_eq!(doc, now);
                shelf.put(&me.form);
                shelf
            };
            let m = match upgrade(&shelf, &me.kinds, &now, &me.form.id(), &mut v) {
                Ok(m) => m,
                Err(e) => panic!("{i} turn {turn}: {e}"),
            };
            let mut t = open(&m.stored, &me.form, &me.kinds, &v).unwrap();
            t.put("/data/turn", json!(turn).into());
            if let Err(r) = &m.now {
                // A person answers what is asked.
                assert!(r.wrong.iter().all(|f| f.path == "/format"), "{i} turn {turn} {:?}", r.lines());
                t.put("/format", json!("%+").into());
            }
            now = match save(&me.form, &me.kinds, &m.stored, t, &mut v) {
                Ok(s) => s.stored,
                Err(e) => panic!("{i} turn {turn}: {e:?}"),
            };
            turns += 1;
            if std::env::var("SHOW").is_ok_and(|n| n == i.to_string()) {
                println!("node {i} after turn {turn}: {}", now.to_json())
            }
        }
        let mut left = BTreeSet::new();
        words(&now.to_json(), &mut left);
        lost.extend(all.difference(&left).map(|w| (i, w.clone())));
        let mut after = old.run(&old.own, &now, &v, &results);
        if let Some(a) = &mut after {
            a["data"].as_object_mut().unwrap().remove("turn");
        }
        let mut want = before;
        if want["op"] == "parse" && want.get("format").is_none() {
            want["format"] = json!("%+")
        }
        match after {
            Some(a) if a == want => back_right += 1,
            a => other_after.push((i, want, a)),
        }
    }
    println!("200 nodes: the same {same}; other and told {told_n}; other in silence {}; a person is asked {person}; told in the run {early}", silent.len());
    println!("{turns} turns of two builds: words lost {}, back in the old build and the same {back_right}, other {}", lost.len(), other_after.len());
    for x in silent.iter().take(4) {
        println!("  silent {x:?}")
    }
    for x in other_after.iter().take(6) {
        println!("  other {x:?}")
    }
    assert_eq!((same, told_n, person), (120, 70, 10));
    assert!(silent.is_empty() && lost.is_empty() && other_after.is_empty());
}
/// What the author's own test says, without the words that he wrote about it.
#[test]
fn q1_preflight_is_quiet_because_everything_has_a_word() {
    assert_eq!(preflight::<v2::DateTime>(&demo::kinds()), []);
    let lines = include_str!("../src/q1.rs").lines().filter(|l| l.ends_with("// 2")).count();
    println!("lines that the author touched: {lines}");
    assert_eq!(lines, 5);
}
