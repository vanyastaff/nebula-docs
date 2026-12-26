use form::{form, forms};
#[form("http.requests")] struct RequestInput { path: String }
forms!(RequestInput);
fn main() {}
