use b::{json::Json, nodes::*, prelude::*};
fn main() {}
#[derive(Form)] struct Export { api: Use<Api> }
#[component("x.export")]
impl Export {
    async fn run(self, cx: Cx<Self>) -> Result<Started<String>> { Ok(Started { ticket: "j".into(), end: Later::nothing() }) }
}
