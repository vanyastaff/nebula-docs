use form::form;
use app::rich::{Google, Tabs};
#[form] struct S { login: form::Use<Google>, sheets: String, #[ask(from(Tabs, login))] tab: String }
fn main() {}
