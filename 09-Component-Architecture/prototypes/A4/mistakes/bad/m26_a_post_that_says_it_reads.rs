//! "This POST only reads" is a promise that the card has to show: without `Look<PostRead>` in the signature there is no way to send it.
#![allow(unused, dead_code)]
use nb_sdk::*; use plug_http::*;
#[verbs] impl A for On<HttpApi> { #[verb("a", "A")]
async fn a(&self) -> Result<Json> {
    Ok(self.read(post_that_only_reads("/search", Json::text("q"))).await?.body) } }
fn main() {}
