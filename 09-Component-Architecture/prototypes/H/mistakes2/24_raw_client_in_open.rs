use b::{json::Json, nodes::*, prelude::*};
fn main() {}
mod sdk { pub struct S3Client; impl S3Client { pub async fn put(&self) {} } }
#[derive(Form)] struct Bucket { region: String }
#[component("x.bucket")]
impl Bucket {
    async fn run(self, cx: Cx<Self>) -> Result<Open<sdk::S3Client>> { Ok(Open(sdk::S3Client)) }
}
