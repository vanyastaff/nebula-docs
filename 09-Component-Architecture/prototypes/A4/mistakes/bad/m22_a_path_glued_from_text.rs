//! A path put together with `format!`: nobody has escaped the issue.
#![allow(unused, dead_code)]
use nb_sdk::*; use plug_http::*;
#[verbs] impl A for On<HttpApi> { #[verb("a", "A")]
async fn a(&self, issue: String) -> Result<Json> {
    Ok(self.read(get(format!("/issues/{issue}"))).await?.body) } }
fn main() {}
