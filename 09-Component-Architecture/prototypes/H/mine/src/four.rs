use b::{json::Json, nodes::Api, prelude::*};
#[derive(Data)] pub struct Yes { pub ok: bool }
#[derive(Write)] #[http(POST "/wire", keyed)] pub struct Wire {}
/// Two people say yes
#[derive(Form)] pub struct FourEyes { on: Use<Api> }
#[component("x.four_eyes")]
impl FourEyes {
    async fn run(self, cx: Cx<Self>, wire: May<Wire>) -> Result<Wait<Yes, String>> { for who in ["the manager", "finance"] { if !cx.ask(format!("Yes from {who}?")).answer().await?.ok { return Ok(Wait::done("no".into())) } } let _: Json = cx.send(wire, &self.on, &Wire {}).await?; Ok(Wait::done("sent".into())) }
}
pub const ENTRIES: &[ComponentDefinition] = entries![FourEyes];
