use form::{form, Secret};
#[form] struct Pair { name: String }
#[form("http.request", ordered(max_attempts, wait))]
struct RequestInput { path: String, query: Vec<Pair>, token: Option<Secret>, verify: bool, #[ask(default = 3, range = 1..=100)] max_attempts: u32, #[ask(default = 9)] wait: u32 }
fn main() {}
