use b::prelude::*;
fn main() {}
#[derive(Form)] struct Quiet { text: String }
#[component("x.quiet")]
impl Quiet {
    async fn run(self) -> Result<String> { Ok(Stops::Finished(self.text)) }
}
