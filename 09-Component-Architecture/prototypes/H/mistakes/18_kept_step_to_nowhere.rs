use b::{json::Json, nodes::*, prelude::*};
fn main() {}
#[derive(Form)] struct J { api: Use<Api> }
impl Job for J { type Ticket = String; type Out = String; async fn look(self, _: &String, _: &Ops<Self>) -> Result<Look<String>> { Ok(Look::Running { again_in_s: 1 }) } }
impl Component for J { const KEY: &'static str = "x.j"; type Gives = Started<String>; const VERSION: u32 = 2; const UPGRADES: &'static [Upgrade] = &[Upgrade::to(2, &[]).kept(&[Step::Move { from: "/ticket", to: "/ticket/id" }])]; async fn run(self, cx: Cx<Self>) -> Result<Started<String>> { Ok(Started { ticket: "j".into(), end: Later::nothing() }) } }
const CATALOG: &[ComponentDefinition] = entries![J];
