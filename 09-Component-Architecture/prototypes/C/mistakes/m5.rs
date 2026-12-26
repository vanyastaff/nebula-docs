// an operation on the wrong connection
#![allow(unused)]
#[macro_use] extern crate stops;
use stops::{contract::*, nodes::{jobs::{Submit, GetRun, RunState, Submitted0}, connections::*, wires::*, Query, Charge}};
pub fn wrong(db: &Use<Databricks>) { db.call(Query { sql: String::new(), parameters: vec![] }); }
