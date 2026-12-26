use b::{nodes::*, prelude::*};
fn main() {}
#[derive(Form)] struct One { host: String }
#[component("x.one")]
impl One {
    async fn run(self) -> Result<String> { Ok(self.host) }
    async fn reset(_: &String, _: &Pass<Opening>) -> Result<(), Miss> { Ok(()) }
}
