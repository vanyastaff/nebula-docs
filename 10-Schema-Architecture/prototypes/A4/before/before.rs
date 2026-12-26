#![allow(dead_code)]
//! The demands of the verdict, said in the words of round 2. Every test here is meant to FAIL on `proto/A2` (`sh before/run.sh`); what they ask for is green in `app/tests/round3.rs`.
use form::*; use serde_json::{Value, json};
fn codes<T>(r: &Report<T>) -> Vec<String> { r.notes.iter().filter(|n| n.error).map(|n| format!("{} {}", n.at, n.code)).collect() }
fn covers<A: Form, B: Form>() -> Result<(), String> { covers_now("f@1", &release(1, A::SHAPE), B::SHAPE) }
#[form] struct E { name: String, token: Secret }
#[test] fn h1() { assert_eq!(codes(&check::<E>(Draft::new(json!({"name": "", "token": ""})))), ["/name required", "/token required"]) }
#[form] struct L { #[ask(literal)] sql: String }
#[test] fn h2() { let d = Draft { sources: serde_json::from_value(json!([{"kind": "reference", "path": "/sql", "node": "n", "output": "o"}])).unwrap(), ..Draft::new(json!({"sql": null})) }; assert!(check::<L>(d).valid.is_some()) }
#[form] struct F { file: File }
#[test] fn h3() { for f in [json!("https://example.com/two.pdf"), json!({"$type": "file", "name": "a.txt", "data": "aGk="})] { assert!(check::<F>(Draft::new(json!({"file": f}))).valid.is_some()) } }
#[form(ordered(min, max))] struct Lim { min: u32, on: bool, #[when(on)] max: Option<u32> }
#[test] fn r1() { assert_eq!(codes(&check::<Lim>(Draft::new(json!({"min": 50, "on": true, "max": 3})))), [" ordered"]) }
mod w { use form::*; #[form(name = "S")] pub struct S1 { pub key: String } #[form(name = "S")] pub struct S2 { pub key: Secret } #[form(name = "S")] pub struct S0 { pub key: Option<Secret> } #[form(name = "S")] pub struct J { pub key: Option<Json> }
  #[form(name = "W", ordered(min, max))] pub struct W1 { pub min: u32, pub max: u32 } #[form(name = "W", ordered(low, max))] pub struct W2 { #[was("min")] pub low: u32, pub max: u32 }
  #[form] pub enum Op { Get, Put, Del }
  #[form(name = "Args", by(op: Op))] pub enum A1 { #[when(op is Op::Get)] Get { tz: Option<String> }, #[when(op is Op::Put)] Put { key: Option<String> }, Rest }
  #[form(name = "Args", by(op: Op))] pub enum A2 { #[when(op is Op::Get)] Get, #[when(op is Op::Put)] Put { tz: Option<String>, key: Option<String> }, Rest }
  #[form(name = "F")] pub struct F1 { pub op: Op, #[cases] pub args: A1 } #[form(name = "F")] pub struct F2 { pub op: Op, #[cases] pub args: A2 } }
#[test] fn r2() { assert!(covers::<w::S1, w::S2>().is_err()) }
#[test] fn a_secret_becomes_any_json() { assert!(covers::<w::S0, w::J>().is_err()) }
#[test] fn y1_a_field_changes_its_arm() { assert!(covers::<w::F1, w::F2>().is_err()) }
#[test] fn y2_a_rename_under_a_rule() { assert_eq!(covers::<w::W1, w::W2>(), Ok(())) }
#[form] struct Keyed { mode: String, value: Option<Secret>, signing: Option<Secret> } #[form] struct K { r: Keyed }
#[test] fn r3() { let mut v = Vault::default(); let r = check::<K>(Draft::new(json!({"r": {"mode": "plain", "value": "V", "signing": "S"}}))); let mut d = r.draft.data; v.keep(r.secrets); d["r"]["mode"] = json!("other"); let mut e = Env::new(); e.vault = &v; assert_eq!(codes(&check_with::<K>(Draft::new(d), &e)), Vec::<String>::new()) }
#[form(at_least_one(title, estimate))] #[derive(Debug)] struct Up { title: Patch<String>, estimate: Patch<u8> }
#[test] fn h4_null_is_no_answer() { assert!(check::<Up>(Draft::new(json!({"title": null, "estimate": 3}))).valid.is_none()) }
#[test] fn h4_null_of_an_expression_clears_nothing() { let v = check::<Up>(Draft::new(json!({"title": null, "estimate": 3})).expression("/title", "$x")).valid.unwrap(); assert!(v.fill(&[("/title".to_owned(), Value::Null)].into()).valid.is_none()) }
#[form(ordered(a, b), ordered(c, d))] struct Twice { a: u32, b: u32, c: u32, d: u32 }
#[test] fn a_document_forgets_the_first_of_two_rules() { let s = parse(&describe(Twice::SHAPE), &Known::default()).unwrap(); assert_eq!(codes(&check_shape(Ref::Own(std::sync::Arc::new(s)), Draft::new(json!({"a": 5, "b": 1, "c": 1, "d": 2})))), [" ordered"]) }
