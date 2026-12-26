use nb_sdk::*; use plug_http::{HttpApi, HttpWrite, delete};
#[derive(Form)] struct H { id: u64 } #[derive(Form)] struct E { id: String } impl Event for E { fn once(&self) -> String { self.id.clone() } }
impl Ends for H { type On = HttpApi; fn end(&self) -> HttpWrite { delete("/h") } }
impl Hears for H { type Event = E; fn hear(&self, _: &Letter) -> Result<Heard<E>> { Ok(Heard::Nothing) } }
fn main() {}
