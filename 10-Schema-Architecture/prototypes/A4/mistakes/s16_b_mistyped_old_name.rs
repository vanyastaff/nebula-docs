use form::{form, Secret};
#[form] struct Pair { name: String }
#[form("http.request")]
struct RequestInput { path: String, query: Vec<Pair>, token: Option<Secret>, verify: bool, #[was("max_atempts")] #[ask(default = 3, range = 1..=100)] max_tries: u32 }
fn main() {}
