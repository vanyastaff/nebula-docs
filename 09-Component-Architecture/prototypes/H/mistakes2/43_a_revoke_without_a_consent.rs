use b::{nodes::*, prelude::*};
fn main() {}
#[derive(Form)] struct Key { key: Secret }
#[component("x.key")]
impl Key {
    async fn run(self) -> Result<String> { Ok(String::new()) }
    async fn revoke(self, _: ()) -> Result<()> { Ok(()) }
}
