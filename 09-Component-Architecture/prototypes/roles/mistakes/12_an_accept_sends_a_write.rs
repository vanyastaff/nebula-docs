use k::*; fn main() {}
struct Http; impl Client for Http { fn get(&self, _: &str) -> Result<String> { Ok(String::new()) } fn post(&self, _: &str) -> Result<String> { Ok(String::new()) } }
enum Side { Yes } impl Exits for Side { fn name(&self) -> &'static str { "yes" } }
#[derive(Clone)] struct X { api: Use<Http>, key: Secret }
#[component("a.x")] impl Webhook for X { type Event = String; const PROOF: Proof = Proof::Nothing("a test"); async fn attach(self, _: String, _: Cx<hands::Attach>) -> Result<()> { Ok(()) } async fn accept(self, _: Letter, cx: Cx<hands::Accept>) -> Result<Vec<String>> { cx.send(&self.api, "w").await?; Ok(vec![]) } }
