use form::{form, Secret};
#[form] struct Pair { name: String }
#[form]
enum Tls { Verify, Off }
#[form("http.request")]
struct RequestInput { path: String, query: Vec<Pair>, token: Option<Secret>, #[was("verify", true => Tls::Verify)] tls: Tls, #[ask(default = 3, range = 1..=100)] max_attempts: u32 }
fn main() {}
