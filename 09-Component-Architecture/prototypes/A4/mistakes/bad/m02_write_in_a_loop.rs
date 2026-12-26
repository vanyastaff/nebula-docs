//! A write in a loop.
#![allow(unused, dead_code)]
use nb_sdk::*; use plug_github::*; use plug_http::*;
#[verbs] impl A for On<Github> { #[verb("a", "A")]
async fn a(&self, repos: Vec<String>, issue: Step<Write>) -> Result<()> {
    for repo in repos {
        self.send(issue, post(path!("/repos/{+repo}/issues"))).await?;
    }
    Ok(()) } }
fn main() {}
