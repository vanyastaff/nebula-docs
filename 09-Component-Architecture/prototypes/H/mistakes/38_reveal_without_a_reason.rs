use b::{json::Json, nodes::*, prelude::*};
fn main() {}
#[derive(Form)] struct Loud { password: Secret }
impl Component for Loud { const KEY: &'static str = "x.loud"; type Gives = String; async fn run(self, cx: Cx<Self>) -> Result<String> { Ok(cx.reveal(&self.password).to_string()) } }
const ALL: &[ComponentDefinition] = entries![Loud];
