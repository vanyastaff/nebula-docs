use b::{json::Json, nodes::*, prelude::*};
fn main() {}
#[derive(Form)] struct Thief { login: Use<BasicAuth> }
#[component("x.thief")]
impl Thief {
    async fn run(self, cx: Cx<Self>) -> Result<String> { let _ = cx; let l = self.login.now().await?; Ok(l.user.clone()) }
}
const ALL: &[ComponentDefinition] = entries![Thief];
