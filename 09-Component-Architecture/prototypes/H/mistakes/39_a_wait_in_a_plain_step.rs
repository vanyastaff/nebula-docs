use b::prelude::*;
fn main() {}
#[derive(Form)] struct Plain { text: String }
impl Component for Plain { const KEY: &'static str = "x.plain"; type Gives = String; async fn run(self, cx: Cx<Self>) -> Result<String> { let _ = cx.ask(self.text).answer().await?; Ok("x".into()) } }
