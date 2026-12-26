// contract.lock of this crate says `m/news@1 /label: text`.
use nb_sdk::*; use plug_http::HttpApi;
#[verbs] impl X for On<HttpApi> { #[verb("news", "News")] async fn news(&self, tag: String) -> Result<()> { let _ = tag; Ok(()) } }
plugin! { key: "m", lock: "bad/contract.lock", verbs: [<On<HttpApi> as X>::VERBS], things: [] }
fn main() {}
