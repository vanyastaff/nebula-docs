//! A long job without a way to end it.
#![allow(unused, dead_code)]
use nb_sdk::*; use plug_github::*; use plug_http::*;
#[derive(Form)] struct Export { id: u64 }
#[verbs] impl A for On<Github> { #[verb("a", "A")]
async fn a(&self, start: Step<Write>) -> Result<Ticket<Export>> {
    self.send(start, post("/export")).await?.json().map(Ticket) } }
fn main() {}
