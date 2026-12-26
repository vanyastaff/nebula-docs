//! A foreign crate reaches for the client.
#![allow(unused, dead_code)]
use nb_sdk::*; use plug_github::*; use plug_http::*;
#[verbs] impl A for On<Github> { #[verb("a", "A")]
async fn a(&self) -> Result<Answer> {
    self.cell.now().client.clone(); todo!() } }
fn main() {}
