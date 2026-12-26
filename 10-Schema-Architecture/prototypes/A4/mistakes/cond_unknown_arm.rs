use form::{form, Secret};
#[form] enum Auth { Basic { user: String }, None }
#[form(by(auth: Auth))] enum T { #[when(auth is Auth::Basik)] A { x: u32 }, B }
fn main() {}
