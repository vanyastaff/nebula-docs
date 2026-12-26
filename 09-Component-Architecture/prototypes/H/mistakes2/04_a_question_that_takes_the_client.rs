use b::{json::Json, nodes::*, prelude::*};
fn main() {}
mod sdk { pub struct S3Client; impl S3Client { pub async fn put(&self) {} } }
#[derive(Data)] struct Peek {}
impl Operation for Peek { const KEY: &'static str = "x.peek"; type Live = Gate<sdk::S3Client>; type Does = Looks; type Out = ();
    async fn send(self, s3: &Gate<sdk::S3Client>, pass: &Pass<Looks>) -> Result<Answer<()>, Miss> { s3.raw(pass).put().await; Ok(Answer::of(())) } }
