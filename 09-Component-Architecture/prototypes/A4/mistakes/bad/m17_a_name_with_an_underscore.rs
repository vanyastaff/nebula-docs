// rustc says "prefix it with an underscore" about an argument that is not used. Here that would be a new field in every stored document.
use nb_sdk::*; use plug_http::HttpApi;
#[verbs] impl X for On<HttpApi> { #[verb("x", "X")] async fn x(&self, _calendar: String) -> Result<()> { Ok(()) } }
fn main() {}
