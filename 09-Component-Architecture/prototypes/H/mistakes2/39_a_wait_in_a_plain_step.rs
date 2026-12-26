use b::prelude::*;
fn main() {}
#[derive(Form)] struct Plain { text: String }
#[component("x.plain")]
impl Plain {
    async fn run(self, cx: Cx<Self>) -> Result<String> { let _ = cx.ask(self.text).answer().await?; Ok("x".into()) }
}
