use nb_sdk::*; use plug_http::HttpApi; use plug_strange::CopyObject;
#[verbs] impl X for On<HttpApi> { #[verb("x", "X")] async fn x(&self, ask: String, copy: Step<CopyObject>) -> Result<()> { let ask: CopyObject = Form::read(&Json::text(ask))?; self.send(copy, ask).await.map(drop) } }
fn main() {}
