//! A question whose answer has no address.
#![allow(unused, dead_code)]
use nb_sdk::*; use plug_github::*; use plug_http::*;
#[verbs] impl A for On<Github> { #[verb("a", "A")]
async fn a(&self, tell: Step<Again>) -> Result<Question<bool>> {
    self.send(tell, post("/ask")).await?; Ok(Question(std::marker::PhantomData)) } }
fn main() {}
