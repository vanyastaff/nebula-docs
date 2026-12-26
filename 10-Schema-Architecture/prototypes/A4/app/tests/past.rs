//! Judge 3: a stored table of forms beside A. The old build knows only its own type and the table.
#![allow(dead_code)]
use form::*;
use serde_json::{Value, json};
fn say<T>(r: &Report<T>) -> String { format!("{} {:?}", if r.valid.is_some() { "VALID" } else { "no" }, r.notes.iter().filter(|n| n.error).map(|n| format!("{} {}", n.at, n.code)).collect::<Vec<_>>()) }
fn first<T: Form>(p: &mut Past, d: Draft) -> (Stored, Vec<Taken>) { let id = p.put(T::SHAPE); let r = check::<T>(d); assert!(r.valid.is_some(), "{:?}", r.notes); (Stored { draft: Draft { form: Some(id), ..r.draft }, kept: vec![] }, r.secrets) }
fn open<T: Form>(p: &Past, s: &Stored) -> Opened { p.open(T::SHAPE, &Known::default(), s.clone()).unwrap() }
fn db(p: &Past) -> Past { serde_json::from_str(&serde_json::to_string(p).unwrap()).unwrap() }

/// q1's release of core.datetime: 200 nodes made by the new build, opened by the old one, and forward again.
#[test] fn datetime_goes_back_and_forward() {
    use app::datetime::{v1, v2};
    let mut p = Past::default(); p.put(v1::DateTimeInput::SHAPE); let new = p.put(v2::DateTimeInput::SHAPE); let p = db(&p);
    let (mut ok, mut same, mut named, mut forward, mut bad) = (0, 0, 0, 0, vec![]);
    for i in 0..200 {
        let e = i % 3 == 0; let input = if e { Value::Null } else { json!(format!("t{i}")) };
        let (mut d, at) = match i % 5 { 0 => (json!({"op": "format", "input": input, "format": "%Y"}), "/input"), 1 => (json!({"op": "parse", "input": input, "tz_offset_seconds": 60}), "/input"), 2 => (json!({"op": "add", "input": input, "count": i, "format": "%d"}), "/input"), 3 => (json!({"op": "subtract", "input": input, "count": i, "unit": "hours"}), "/input"), _ => (json!({"op": "diff", "from": input, "to": "b"}), "/from") };
        if i % 7 == 0 && i % 5 == 4 { d["unit"] = json!("weeks") }
        let mut d = Draft::new(d); if e { d = d.expression(at, "$x") } d.form = Some(new.clone());
        let r = check::<v2::DateTimeInput>(d); assert!(r.valid.is_some()); let s = Stored { draft: r.draft, kept: vec![] };
        let b = open::<v1::DateTimeInput>(&p, &s); let r = check::<v1::DateTimeInput>(b.stored.draft.clone());
        if r.valid.is_some() { ok += 1 } else { bad.push(say(&r)) } if b.stored.kept.is_empty() { same += 1 } else { named += 1 }
        let f = open::<v2::DateTimeInput>(&p, &b.stored); let mut want = s.draft.data.clone(); if want.get("unit").is_none() && f.stored.draft.data.get("unit").is_some() { want["unit"] = json!("days") }
        assert!(check::<v2::DateTimeInput>(f.stored.draft.clone()).valid.is_some()); if f.stored.draft.data == want && f.stored.draft.sources == s.draft.sources && f.stored.kept.is_empty() { forward += 1 } else if bad.len() < 3 { bad.push(format!("{} -> {} {:?} kept {:?}", s.draft.data, f.stored.draft.data, f.changes, f.stored.kept)) }
    }
    println!("A datetime: old build opens {ok} of 200, nothing kept {same}, kept by name {named}; forward again the same {forward}; {bad:?}");
    assert_eq!((ok, forward), (200, 200));
}
mod r { use form::*;
    #[form] #[derive(Debug, Clone, PartialEq)] pub struct Row1 { pub id: String, pub note: Option<String> }
    #[form(name = "Row1")] #[derive(Debug, Clone, PartialEq)] pub struct Row2 { #[was("id")] pub key: String, pub note: Option<String>, pub extra: Option<String> }
    #[form] #[derive(Debug)] pub struct Net { pub host: String }
    #[form(name = "Net")] #[derive(Debug)] pub struct Net2 { pub host: String, #[was("/port")] pub port: u16 }
    #[form(name = "R")] #[derive(Debug)] pub struct R1 { pub net: Net, pub port: u16, pub rows: Vec<Row1>, pub token: Secret }
    #[form(name = "R")] #[derive(Debug)] pub struct R2 { pub net: Net2, pub rows: Vec<Row2>, #[was("token")] pub password: Secret, pub second: Option<Secret> }
}
/// The panic of A as delivered is in `panic.rs`.
#[test] fn rows_groups_and_secrets() {
    let mut p = Past::default(); p.put(r::R1::SHAPE); let mut v = Vault::default();
    println!("rustc would say: {:?}", covers_now("R@1", &release(1, r::R1::SHAPE), r::R2::SHAPE));
    let (s, sec) = first::<r::R2>(&mut p, Draft::new(json!({"net": {"host": "h", "port": 5}, "rows": [{"key": "a", "extra": "E"}, {"key": null, "note": "n"}], "password": "K1", "second": "K2"})).expression("/rows/1/key", "$k")); v.keep(sec);
    let p = db(&p); let b = open::<r::R1>(&p, &s); v.moved(&b.changes);
    println!("A rows back: {} {:?}\n  kept {:?}", b.stored.draft.data, b.changes, b.stored.kept);
    let mut e = Env::new(); e.vault = &v; let c = check_with::<r::R1>(b.stored.draft.clone(), &e); println!("  {}", say(&c)); assert!(c.valid.is_some());
    let f = open::<r::R2>(&p, &b.stored); let mut v = v.clone(); v.moved(&f.changes); let mut e = Env::new(); e.vault = &v; let c = check_with::<r::R2>(f.stored.draft.clone(), &e);
    println!("A rows forward: {} back {:?} kept {:?} {}", f.stored.draft.data, f.back, f.stored.kept, say(&c)); assert!(c.valid.is_some()); assert_eq!(f.stored.draft.data["rows"], s.draft.data["rows"]);
}
/// The table holds a form with a stranger's kind, and the stranger is gone.
#[test] fn plugin_absent() {
    let with = Known { words: acme::WORDS, kinds: acme::KINDS };
    let doc = |extra: bool| { let mut l = vec![json!({"ask": "iban", "type": {"is": "text"}, "absent": "refused", "limits": {"acme.iban@1": null}}), json!({"ask": "when", "type": describe(<acme::Cron as Form>::SHAPE)["root"].clone(), "absent": "null"})]; if extra { l.push(json!({"ask": "note", "type": {"is": "text"}, "absent": "null"})) } json!({"form_version": 3, "root": {"is": "record", "name": "P", "items": l}}) };
    let (f1, f2) = (parse(&doc(false), &with).unwrap(), parse(&doc(true), &with).unwrap()); let mut p = Past::default(); p.put(&f1); let id = p.put(&f2); let p = db(&p);
    let mut d = Draft::new(json!({"iban": "DE89370400440532013000", "when": "0 6 * * 1", "note": "N"})); d.form = Some(id);
    let away = parse(&doc(false), &Known::default()).unwrap(); let b = p.open(&away, &Known::default(), Stored { draft: d, kept: vec![] }).unwrap();
    let r = check_shape(Ref::Own(std::sync::Arc::new(away)), b.stored.draft.clone()); println!("A plugin absent, back: {} kept {} -> {}", b.stored.draft.data, b.stored.kept.len(), say(&r)); assert!(r.valid.is_none());
    let f = p.open(&f2, &with, b.stored).unwrap(); println!("A plugin back, forward: {} -> {}", f.stored.draft.data, say(&check_shape(Ref::Own(std::sync::Arc::new(f2)), f.stored.draft.clone()))); assert_eq!(f.stored.draft.data["note"], "N");
    let mut j = serde_json::to_value(&p).unwrap(); for (_, e) in j.as_object_mut().unwrap() { e["doc"]["root"]["items"][0]["absent"] = json!("null") } let p: Past = serde_json::from_value(j).unwrap(); println!("A edited table: {:?}", p.open(&f1, &with, f.stored).map(|_| ()));
}

/// The case in which C gives a kept value to another row (`C3/demo/tests/j3_rows.rs`).
#[test] fn a_kept_value_does_not_change_its_row() {
    let f = |extra: bool| { let mut l = vec![json!({"ask": "id", "type": {"is": "text"}, "absent": "refused"})]; if extra { l.push(json!({"ask": "extra", "type": {"is": "text"}, "absent": "null"})) } parse(&json!({"form_version": 3, "root": {"is": "record", "name": "L", "items": [{"ask": "rows", "absent": "empty", "type": {"is": "list", "of": {"is": "record", "name": "W", "items": l}}}]}}), &Known::default()).unwrap() };
    let (a, b, k) = (f(false), f(true), Known::default()); let mut p = Past::default(); p.put(&a); let id = p.put(&b);
    let mut d = Draft::new(json!({"rows": [{"id": "one", "extra": "E1"}, {"id": "two", "extra": "E2"}]})); d.form = Some(id);
    let mut s = p.open(&a, &k, Stored { draft: d, kept: vec![] }).unwrap().stored; assert_eq!(s.draft.data, json!({"rows": [{"id": "one"}, {"id": "two"}]}));
    let same = p.open(&b, &k, s.clone()).unwrap(); println!("A forward, untouched {} kept {}", same.stored.draft.data, same.stored.kept.len()); assert_eq!(same.stored.draft.data["rows"][1]["extra"], "E2");
    s.draft.data["rows"].as_array_mut().unwrap().remove(0); let f = p.open(&b, &k, s).unwrap(); println!("A forward, row 0 removed {} kept {}", f.stored.draft.data, f.stored.kept.len()); assert_eq!((f.stored.draft.data["rows"][0].get("extra"), f.stored.kept.len()), (None, 2));
}
