use form::{form, Secret};
#[form(by(model: String))] enum T { #[when(model in ["o3"])] A { x: u32 }, B }
#[form] struct Chat { modell: String, #[cases] tuning: T }
fn main() {}
