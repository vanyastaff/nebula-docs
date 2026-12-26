//! A second request without a second step.
#![allow(unused, dead_code)]
use nb_sdk::*; use plug_github::*; use plug_http::*;
#[verbs] impl A for On<Github> { #[verb("a", "A")]
async fn a(&self, repo: String, issue: Step<Write>) -> Result<()> {
    self.send(issue, post(path!("/repos/{+repo}/issues"))).await?;
    self.send(issue, post(path!("/repos/{+repo}/labels"))).await?;
    Ok(()) } }
fn main() {}
