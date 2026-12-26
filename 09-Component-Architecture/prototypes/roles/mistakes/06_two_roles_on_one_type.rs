use k::*; fn main() {}
struct Http; impl Client for Http { fn get(&self, _: &str) -> Result<String> { Ok(String::new()) } fn post(&self, _: &str) -> Result<String> { Ok(String::new()) } }
enum Side { Yes } impl Exits for Side { fn name(&self) -> &'static str { "yes" } }
#[derive(Clone)] struct X { api: Use<Http>, key: Secret }
#[component("a.x")] impl Step for X { type Gives = String; async fn run(self, _: Cx<hands::Step>) -> Result<String> { Err(String::new()) } }
impl Choice for X { type Exits = Side; async fn choose(self, _: Cx<hands::Choice>) -> Result<Chosen<Side>> { Ok(Chosen::Go(Side::Yes)) } }
