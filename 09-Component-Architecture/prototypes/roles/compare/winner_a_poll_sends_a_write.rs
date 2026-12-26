//! Compiles against `prototypes/H` (the winner). The same mistake is refused in `mistakes/02` here.
use b::{nodes::*, prelude::*};
fn main() {}
#[derive(Write)] #[http(POST "/x", keyed)] pub struct Tell { text: String }
#[derive(Data)] pub struct Ev { id: String }
impl Event for Ev { fn id(&self) -> String { self.id.clone() } }
/// A
/// B
#[derive(Form)] pub struct P { api: Use<Api> }
#[component("a.poll")]
impl P { async fn run(self, cx: Cx<Self>, tell: May<Tell>) -> Result<Polled<Ev, i64>> { cx.send(tell, &self.api, &Tell { text: "x".into() }).await?; Err(Fault::bad("x")) } }
