//! The organiser's own check: four shipped forms of main that nobody ported during the tournament.
//! The same documents run through the real `nebula-plugin-core` and `nebula-credential` (see `own_main.rs`).
#![allow(dead_code)]
use form::*; use serde_json::Value;

#[form] #[derive(Debug, Clone, Copy, PartialEq)] pub enum Unit { Milliseconds, Seconds, Minutes, Hours, Days, Weeks }
#[form] #[derive(Debug, Clone, Copy, PartialEq)] pub enum Mode { #[ask("For a duration")] For, #[ask("Until an instant")] Until }
#[form(by(mode: Mode))] #[derive(Debug, PartialEq)]
pub enum DelaySpec {
    #[when(mode is Mode::For)] For { #[ask(range = 1..)] amount: i64, unit: Unit },
    Until { #[ask("Resume at", example = "2026-06-19T00:00:00Z")] datetime: Instant },
}
#[form] #[derive(Debug, PartialEq)]
pub struct DelayInput { #[ask("Wait")] pub mode: Mode, #[cases] pub spec: DelaySpec, /** Passed through unchanged after the wait. */ pub data: Option<Value> }

#[form] #[derive(Debug, Clone, Copy, PartialEq)] pub enum StepOp { Chunk, Flatten, Take, Skip }
#[form(by(op: StepOp))] #[derive(Debug, PartialEq)]
pub enum ArrayOp {
    #[when(op is StepOp::Chunk)] Chunk { #[ask(range = 1..)] size: u64 },
    #[when(op is StepOp::Flatten)] Flatten { #[ask(default = 1)] depth: u64 },
    #[when(op is StepOp::Take)] Take { count: u64 },
    Skip { count: u64 },
}
#[form] #[derive(Debug, PartialEq)] pub struct Step { pub op: StepOp, #[cases] pub args: ArrayOp }
#[form] #[derive(Debug, PartialEq)] pub struct ArrayInput { pub data: Vec<Value>, pub operations: Vec<Step> }

#[form] #[derive(Debug, Clone, Copy, PartialEq)] pub enum SortOrder { #[ask("Ascending")] Asc, #[ask("Descending")] Desc }
#[form] #[derive(Debug, Clone, Copy, PartialEq)] pub enum NullsOrder { Greatest, First, Last }
#[form] #[derive(Debug, PartialEq)]
pub struct SortKey { #[ask(empty)] pub field: String, #[ask(default = SortOrder::Asc)] pub order: SortOrder, #[ask(default = NullsOrder::Greatest)] pub nulls: NullsOrder, pub case_insensitive: bool }
#[form] #[derive(Debug, PartialEq)] pub struct SortInput { pub data: Vec<Value>, #[ask(items = 1..)] pub keys: Vec<SortKey> }

#[form] #[derive(Debug)] pub struct Basic { pub username: String, pub password: Secret }

fn say<T: Form + std::fmt::Debug>(d: &Value) -> String { let r = check::<T>(Draft::new(d.clone())); match r.valid { Some(_) => "ok".into(), None => format!("no {:?}", r.notes.iter().filter(|n| n.error).map(|n| format!("{} {}", n.at, n.code)).collect::<Vec<_>>()) } }
#[test] fn four_forms_against_main() {
    for s in [DelayInput::SHAPE, ArrayInput::SHAPE, SortInput::SHAPE, Basic::SHAPE] { println!("lint {:?} advice {:?}", lint(s), advice(s)); }
    let c: Vec<(String, Value)> = serde_json::from_str(&std::fs::read_to_string("tests/own_cases.json").unwrap()).unwrap();
    for (f, d) in &c { println!("ROW {f} {d} => {}", match f.as_str() { "delay" => say::<DelayInput>(d), "array" => say::<ArrayInput>(d), "sort" => say::<SortInput>(d), _ => say::<Basic>(d) }); }
}
