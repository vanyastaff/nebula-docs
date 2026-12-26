use k::*; fn main() {}
struct Http; impl Client for Http { fn get(&self, _: &str) -> Result<String> { Ok(String::new()) } fn post(&self, _: &str) -> Result<String> { Ok(String::new()) } }
enum Side { Yes } impl Exits for Side { fn name(&self) -> &'static str { "yes" } }
#[derive(Clone)] struct X { api: Use<Http>, key: Secret }
#[component("a.x")] impl Choice for X { type Exits = Side; async fn choose(self, cx: Cx<hands::Choice>) -> Result<Chosen<Side>> { cx.send(&self.api, "w").await?; Ok(Chosen::Go(Side::Yes)) } }
