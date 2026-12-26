//! Question 1: the next release of `core.datetime`. `v1` is what main ships, with a meaning for a
//! silent `tz_offset_seconds` and `unit`. The lines that the author touches end in `// 2`.
#![allow(clippy::duplicated_attributes)]
use nebula_form::serde_json::Value;
use nebula_form_derive::Form;
use std::collections::BTreeMap;
type Object = BTreeMap<String, Value>;
#[derive(Form, Debug, Clone, Copy, PartialEq)]
pub enum Unit {
    Seconds,
    Minutes,
    Hours,
    Days,
}
#[derive(Form, Debug, Clone, Copy, PartialEq)]
pub enum Op {
    Format,
    Parse,
    Add,
    Subtract,
    Diff,
}
pub mod v1 {
    use super::*;
    #[derive(Form, Debug, PartialEq)]
    #[form(id = "core.datetime", unreleased)]
    pub struct DateTime {
        pub data: Option<Object>,
        #[ask(label = "Operation")]
        pub op: Op,
        #[ask(when(op != Op::Diff), must)]
        pub input: Option<String>,
        #[ask(when(op == Op::Format || op == Op::Parse), must(op == Op::Format), empty)]
        pub format: Option<String>,
        #[ask(when(op == Op::Format), absent = 0)]
        pub tz_offset_seconds: Option<i32>,
        #[ask(limit = 0..=9223372036854775807, when(op == Op::Add || op == Op::Subtract), must)]
        pub amount: Option<i64>,
        #[ask(when(op == Op::Add || op == Op::Subtract || op == Op::Diff), absent = Unit::Days)]
        pub unit: Option<Unit>,
        #[ask(when(op == Op::Diff), must)]
        pub from: Option<String>,
        #[ask(when(op == Op::Diff), must)]
        pub to: Option<String>,
    }
}
pub mod v2 {
    use super::*;
    #[derive(Form, Debug, PartialEq)]
    #[form(id = "core.datetime", sealed = "forms/core.datetime.json")]
    pub struct DateTime {
        pub data: Option<Object>,
        #[ask(label = "Operation")]
        pub op: Op,
        #[ask(when(op != Op::Diff), must, was = "input")] // 2
        pub instant: Option<String>, // 2
        #[ask(when(op == Op::Format || op == Op::Parse), must(op == Op::Format || op == Op::Parse), empty, breaks = "parse reads by a format now")] // 2
        pub format: Option<String>,
        #[ask(when(op == Op::Parse), absent = 0, breaks = "the offset is for parse now")] // 2
        pub tz_offset_seconds: Option<i32>,
        #[ask(limit = 0..=9223372036854775807, when(op == Op::Add || op == Op::Subtract), must)]
        pub amount: Option<i64>,
        #[ask(when(op == Op::Add || op == Op::Subtract || op == Op::Diff), absent = Unit::Hours)] // 2
        pub unit: Option<Unit>,
        #[ask(when(op == Op::Diff), must)]
        pub from: Option<String>,
        #[ask(when(op == Op::Diff), must)]
        pub to: Option<String>,
    }
}
