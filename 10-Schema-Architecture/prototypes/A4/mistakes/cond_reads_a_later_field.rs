use form::{form, Secret};
#[form(by(model: String))] enum T { #[when(model in ["o3"])] A { x: u32 }, B }
#[form] struct Chat { #[cases] tuning: T, model: String }
fn main() {}
