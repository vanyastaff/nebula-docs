//! Compiles against `prototypes/H` (the winner). The same mistake is refused in `mistakes/01` here.
use b::{nodes::*, prelude::*};
fn main() {}
#[derive(Write)] #[http(POST "/x", keyed)] pub struct Tell { text: String }
#[derive(Ports)] pub enum Side { Yes(String) }
/// A
/// B
#[derive(Form)] pub struct P { api: Use<Api> }
#[component("a.pick")]
impl P { async fn run(self, cx: Cx<Self>, tell: May<Tell>) -> Result<Pick<Side>> { cx.send(tell, &self.api, &Tell { text: "x".into() }).await?; Ok(Pick(Side::Yes("a".into()))) } }
