use k::*; fn main() {}
struct Http; impl Client for Http { fn get(&self, _: &str) -> Result<String> { Ok(String::new()) } fn post(&self, _: &str) -> Result<String> { Ok(String::new()) } }
enum Side { Yes } impl Exits for Side { fn name(&self) -> &'static str { "yes" } }
#[derive(Clone)] struct X { api: Use<Http>, key: Secret }
impl Component for X { const KEY: &'static str = "a.x"; const VERSION: u32 = 1; type Role = role::Poll; }
