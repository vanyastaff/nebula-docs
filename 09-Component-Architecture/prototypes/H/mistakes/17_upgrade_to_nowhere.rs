use b::{json::Json, nodes::*, prelude::*};
fn main() {}
#[derive(Form)] struct Fan { to: Rows<TableRef> }
impl Component for Fan { const KEY: &'static str = "x.fan"; type Gives = String; const VERSION: u32 = 2; const UPGRADES: &'static [Upgrade] = &[Upgrade::to(2, &[Step::Move { from: "/to/*/database", to: "/to/*/dbb" }])]; async fn run(self, cx: Cx<Self>) -> Result<String> { Ok("".into()) } }
const CATALOG: &[ComponentDefinition] = entries![Fan];
