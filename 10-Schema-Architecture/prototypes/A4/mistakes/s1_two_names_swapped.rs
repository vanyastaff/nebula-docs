use form::{form, Secret};
#[form] struct Pair { name: String }
#[form("http.request")]
struct RequestInput { #[was("token")] path: String, query: Vec<Pair>, #[was("path")] token: Option<Secret>, verify: bool, #[ask(default = 3, range = 1..=100)] max_attempts: u32 }
fn main() {}
