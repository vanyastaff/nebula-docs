use b::{nodes::*, prelude::*};
fn main() {}
#[derive(Form)] struct Key { key: Secret }
impl Component for Key { const KEY: &'static str = "x.key"; type Gives = String; async fn run(self, _: Cx<Self>) -> Result<String> { Ok(String::new()) } }
impl Revokes for Key { async fn revoke(self, _: (), _: &Ops<Self>) -> Result<()> { Ok(()) } }
