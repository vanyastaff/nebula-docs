use b::{json::Json, nodes::*, prelude::*};
fn main() {}
trait SignHttp3: Send + Sync {}
impl Ability for dyn SignHttp3 { type Live = dyn SignHttp3; const KEY: &'static str = "http.sign"; const MAJOR: u32 = 3; type Before = Lifts<dyn SignHttp2>; }
