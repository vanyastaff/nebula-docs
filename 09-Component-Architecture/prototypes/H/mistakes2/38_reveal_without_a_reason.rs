use b::{json::Json, nodes::*, prelude::*};
fn main() {}
#[derive(Form)] struct Loud { password: Secret }
#[component("x.loud")]
impl Loud {
    async fn run(self, cx: Cx<Self>) -> Result<String> { Ok(cx.reveal(&self.password).to_string()) }
}
const ALL: &[ComponentDefinition] = entries![Loud];
