use b::{json::Json, nodes::*, prelude::*};
fn main() {}
#[derive(Write)] #[http(POST "/a", keyed)] struct A {}
#[derive(Form)] struct C { host: String }
#[component("x.c")]
impl C {
    async fn run(self) -> Result<Open<HttpClient>> { Ok(Open(HttpClient::new(self.host, Auth::Nobody))) }
    async fn check(live: std::sync::Arc<HttpClient>, pass: &Pass<Looks>, a: May<A>) -> Result<String, Miss> { Ok(String::new()) }
}
