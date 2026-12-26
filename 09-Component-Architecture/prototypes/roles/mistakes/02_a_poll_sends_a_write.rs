use k::*; fn main() {}
struct Http; impl Client for Http { fn get(&self, _: &str) -> Result<String> { Ok(String::new()) } fn post(&self, _: &str) -> Result<String> { Ok(String::new()) } }
enum Side { Yes } impl Exits for Side { fn name(&self) -> &'static str { "yes" } }
#[derive(Clone)] struct X { api: Use<Http>, key: Secret }
#[component("a.x")] impl Poll for X { type Event = String; type Cursor = i64; async fn poll(self, _: Option<i64>, cx: Cx<hands::Poll>) -> Result<Polled<String, i64>> { cx.send(&self.api, "w").await?; Err(String::new()) } }
