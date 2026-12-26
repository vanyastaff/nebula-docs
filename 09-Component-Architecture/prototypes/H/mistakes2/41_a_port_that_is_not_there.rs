use b::prelude::*;
fn main() {}
#[derive(Ports)] enum Side { Yes(String), No(String) }
#[derive(Form)] struct Which { text: String }
#[component("x.which")]
impl Which {
    async fn run(self) -> Result<Pick<Side>> { Ok(Pick(Side::Yse(self.text))) }
}
