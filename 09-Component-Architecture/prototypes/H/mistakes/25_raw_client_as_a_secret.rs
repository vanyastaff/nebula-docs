use b::{json::Json, nodes::*, prelude::*};
fn main() {}
mod sdk { pub struct S3Client; impl S3Client { pub async fn put(&self) {} } }
#[derive(Form)] struct Bucket { region: String }
impl Component for Bucket { const KEY: &'static str = "x.bucket"; type Gives = Grant<sdk::S3Client>;  async fn run(self, cx: Cx<Self>) -> Result<Grant<sdk::S3Client>> { Ok(Grant { secret: sdk::S3Client, until: None }) } }
