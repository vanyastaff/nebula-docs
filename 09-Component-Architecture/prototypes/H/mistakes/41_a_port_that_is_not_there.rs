use b::prelude::*;
fn main() {}
#[derive(Ports)] enum Side { Yes(String), No(String) }
#[derive(Form)] struct Which { text: String }
impl Component for Which { const KEY: &'static str = "x.which"; type Gives = Pick<Side>; async fn run(self, _: Cx<Self>) -> Result<Pick<Side>> { Ok(Pick(Side::Yse(self.text))) } }
