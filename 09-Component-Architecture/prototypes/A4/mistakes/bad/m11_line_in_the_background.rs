//! The line taken along into a task that outlives the call.
#![allow(unused, dead_code)]
use nb_sdk::*; use plug_github::*; use plug_http::*;
fn spawn(f: impl Future<Output = ()> + Send + 'static) {}
#[verbs] impl A for On<Github> { #[verb("a", "A")]
async fn a(&self, issue: Step<Write>) -> Result<()> {
    spawn(async move { let _ = self.send(issue, post("/x")).await; });
    Ok(()) } }
fn main() {}
