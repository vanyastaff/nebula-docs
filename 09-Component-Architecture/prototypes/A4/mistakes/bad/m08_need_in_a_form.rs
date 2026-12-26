//! A connection as a part of a plain form.
#![allow(unused, dead_code)]
use nb_sdk::*; use plug_github::*; use plug_http::*;
#[derive(Form)] struct Copy { into: On<Github>, table: String }
fn main() {}
