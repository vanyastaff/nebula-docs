use b::{nodes::*, prelude::*};
fn main() {}
#[derive(Form)] struct One { host: String }
impl Component for One { const KEY: &'static str = "x.one"; type Gives = String; async fn run(self, _: Cx<Self>) -> Result<String> { Ok(self.host) } }
impl Resets<String> for One { async fn reset(_: &String, _: &Pass<Opening>) -> Result<(), Miss> { Ok(()) } }
