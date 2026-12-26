use b::{json::Json, nodes::*, prelude::*};
fn main() {}
#[derive(Form)] struct Export { api: Use<Api> }
impl Component for Export { const KEY: &'static str = "x.export"; type Gives = Started<String>;  async fn run(self, cx: Cx<Self>) -> Result<Started<String>> { Ok(Started { ticket: "j".into(), end: Later::nothing() }) } }
