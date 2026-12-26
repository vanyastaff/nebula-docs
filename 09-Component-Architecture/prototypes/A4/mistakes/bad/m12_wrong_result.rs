//! A result that is no kind.
#![allow(unused, dead_code)]
use nb_sdk::*; use plug_github::*; use plug_http::*;
struct Rows(Vec<Json>);
#[verbs] impl A for On<Github> { #[verb("a", "A")]
async fn a(&self) -> Result<Rows> { Ok(Rows(vec![])) } }
fn main() {}
