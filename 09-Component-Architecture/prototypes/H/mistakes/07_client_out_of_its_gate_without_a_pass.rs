use b::{json::Json, nodes::*, prelude::*};
fn main() {}
mod sdk { pub struct S3Client; impl S3Client { pub async fn put(&self) {} } }
fn f(s3: &Gate<sdk::S3Client>) -> &sdk::S3Client { &s3.raw }
fn g() -> Pass<Never> { Pass::new(String::new()) }
