//! Judge 3: `core.datetime` with main's enum word for word, but for attributes, and with main's field `data`; one key with two limits.
#![allow(dead_code)]
use form::*; use serde_json::{Value, json};
#[form] #[derive(Debug, Clone, Copy, PartialEq)] pub enum Unit { Milliseconds, Seconds, Minutes, Hours, Days, Weeks }
#[form] #[derive(Debug, Clone, Copy, PartialEq)] pub enum Op { Format, Parse, Add, Subtract, Diff }
#[form(by(op: Op))] #[derive(Debug, PartialEq)]
pub enum DateTimeOp {
    #[when(op is Op::Format)] Format { input: String, #[ask(empty)] format: String, tz_offset_seconds: Option<i32> },
    #[when(op is Op::Parse)] Parse { input: String, format: Option<String> },
    #[when(op is Op::Add)] Add { input: String, #[ask(range = 0..)] amount: i64, unit: Unit },
    #[when(op is Op::Subtract)] Subtract { input: String, #[ask(range = 0..)] amount: i64, unit: Unit },
    Diff { from: String, to: String, unit: Unit },
}
#[form] #[derive(Debug, PartialEq)] pub struct DateTimeInput { pub data: Option<Value>, pub op: Op, #[cases] pub args: DateTimeOp }
#[form] #[derive(Debug, Clone, Copy, PartialEq)] pub enum Freq { Daily, Weekly }
#[form(by(freq: Freq))] #[derive(Debug, PartialEq)] pub enum Every { #[when(freq is Freq::Daily)] Daily { #[ask(range = 1..=365)] every: u32 }, Weekly { #[ask(range = 1..=52)] every: u32 } }
#[form] #[derive(Debug, PartialEq)] pub struct Plan { pub freq: Freq, #[cases] pub every: Every }
#[test] fn datetime_as_main_has_it() {
    for (d, ok) in [(json!({"op": "format", "input": "a", "format": "%Y", "tz_offset_seconds": 60}), true), (json!({"op": "format", "input": "a", "format": "", "data": {"k": 1}}), true), (json!({"op": "format", "input": "a"}), false), (json!({"op": "parse", "input": "a"}), true), (json!({"op": "parse", "input": "a", "format": null}), true), (json!({"op": "add", "input": "a", "amount": 2, "unit": "days"}), true), (json!({"op": "add", "input": "a", "amount": -2, "unit": "days"}), false), (json!({"op": "subtract", "input": "a", "amount": 2}), false), (json!({"op": "diff", "from": "a", "to": "b", "unit": "weeks"}), true), (json!({"op": "diff", "from": "a", "unit": "weeks"}), false), (json!({"input": "a"}), false), (json!({"op": "parse", "input": "a", "data": []}), true)] {
        let r = check::<DateTimeInput>(Draft::new(d.clone())); println!("{d} -> {} {:?}", r.valid.is_some(), r.notes.iter().map(|n| format!("{} {}", n.at, n.code)).collect::<Vec<_>>()); assert_eq!(r.valid.is_some(), ok);
    }
}
#[test] fn one_key_two_limits() { for (f, n, ok) in [("daily", 300, true), ("weekly", 300, false), ("weekly", 52, true)] { assert_eq!(check::<Plan>(Draft::new(json!({"freq": f, "every": n}))).valid.is_some(), ok); } }
/// One key with another default, and `n` required in one arm only. (Another kind under one key is refused by A too: "two arms store `at` in two shapes".)
#[form(by(freq: Freq))] #[derive(Debug, PartialEq)] pub enum Own { #[when(freq is Freq::Daily)] Daily { #[ask(default = 1)] n: u32, m: Option<u32> }, Weekly { #[ask(default = 7)] n: u32, m: u32 } }
#[form] #[derive(Debug, PartialEq)] pub struct Other { pub freq: Freq, #[cases] pub own: Own }
#[test] fn one_key_two_defaults() {
    let v = |j| check::<Other>(Draft::new(j)).valid.map(|v| format!("{v:?}")); println!("{:?}\n{:?}", v(json!({"freq": "daily"})), v(json!({"freq": "weekly", "m": 3})));
    assert!(v(json!({"freq": "daily"})).unwrap().contains("Int(1)")); assert!(v(json!({"freq": "weekly", "m": 3})).unwrap().contains("Int(7)")); assert!(v(json!({"freq": "weekly"})).is_none());
}
