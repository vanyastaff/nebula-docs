use form::{form, Secret};
#[form] struct Param { name: String }
#[form("http.request")]
struct RequestInput { path: String, query: Vec<Param>, token: Option<Secret>, verify: bool, #[ask(default = 3, range = 1..=100)] max_attempts: u32 }
fn main() {}
