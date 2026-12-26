use b::{json::Json, nodes::*, prelude::*};
fn main() {}
#[derive(Form)] struct H { api: Use<Api> }
#[component("x.h")]
impl H {
    async fn run(self, cx: Cx<Self>) -> Result<Webhook<String>> { Ok(Webhook::pasted(String::new())) }
    async fn accept(self, _: &String, _: Letter) -> Result<Heard<Push>> { Ok(Heard::Nothing) }
}
