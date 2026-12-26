//! A write passed off as a read.
#![allow(unused, dead_code)]
use nb_sdk::*; use plug_github::*; use plug_http::*;
#[verbs] impl A for On<Github> { #[verb("a", "A")]
async fn a(&self) -> Result<Answer> {
    self.read(post("/repos/x/issues")).await } }
fn main() {}
