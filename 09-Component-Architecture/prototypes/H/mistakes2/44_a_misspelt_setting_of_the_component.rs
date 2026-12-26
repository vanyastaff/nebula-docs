use b::{json::Json, nodes::*, prelude::*};
fn main() {}
#[derive(Form)] struct A1 { api: Use<Api> }
#[component("x.a", ofers(dyn SignHttp))]
impl A1 {
    async fn run(self) -> Result<Json> { Ok(Json::Null) }
}
