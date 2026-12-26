//! A charge that never says where the once-key goes.
#![allow(unused, dead_code)]
use nb_sdk::*; use plug_github::*; use plug_http::*;
#[verbs] impl A for On<Github> { #[verb("a", "A")]
async fn a(&self, pay: Step<Once>) -> Result<Answer> {
    self.send(pay, post("/v1/charges")).await } }
fn main() {}
