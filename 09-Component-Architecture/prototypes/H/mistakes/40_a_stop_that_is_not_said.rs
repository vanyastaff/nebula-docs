use b::prelude::*;
fn main() {}
#[derive(Form)] struct Quiet { text: String }
impl Component for Quiet { const KEY: &'static str = "x.quiet"; type Gives = String; async fn run(self, _: Cx<Self>) -> Result<String> { Ok(Stops::Finished(self.text)) } }
