use form::form;
use app::rich::{Sheets};
struct Slack; impl form::Component for Slack { const KEY: &'static str = "slack"; }
#[form] struct S { login: form::Use<Slack>, #[ask(from(Sheets, login))] sheet: String }
fn main() {}
