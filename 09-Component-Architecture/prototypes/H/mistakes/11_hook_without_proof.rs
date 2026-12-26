use b::{json::Json, nodes::*, prelude::*};
fn main() {}
#[derive(Form)] struct H { api: Use<Api> }
impl Hook for H { type Sub = String; type Event = Push; async fn accept(self, _: &String, _: Letter, _: &Ops<Self>) -> Result<Heard<Push>> { Ok(Heard::Nothing) } }
