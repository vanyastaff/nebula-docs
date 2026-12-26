use b::{json::Json, nodes::*, prelude::*};
fn main() {}
#[derive(Form)] struct L { host: String }
struct Line;
#[component("x.l")]
impl L {
    async fn run(self) -> Result<Listening<Line>> { Ok(Listening(Line)) }
}
const ALL: &[ComponentDefinition] = entries![L];
