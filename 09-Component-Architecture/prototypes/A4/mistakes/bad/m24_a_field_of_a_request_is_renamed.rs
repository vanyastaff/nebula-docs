//! contract.lock of this crate says `m/copy@1 /copy/(ask)/from: text`: stored runs hold requests with this field.
#![allow(unused, dead_code)]
use nb_sdk::*; use plug_http::*;
use plug_far::{fake::S3Client, s3::{Bucket, S3, miss}};
#[derive(Form)] pub struct Copy { source: String, to: String } impl Ask for Copy { type Answer = String; }
impl Bring for Copy { type Wire = S3; const KEY: &'static str = "m.copy"; const CLASS: Class = Class::Again; async fn go(self, s: &S3Client, _: &str, _: &Pass) -> Result<String, Miss> { s.copy_object(&self.source, &self.to).await.map_err(miss) } }
#[verbs] impl X for On<Bucket> { #[verb("copy", "Copy")] async fn copy(&self, a: String, copy: Step<Copy>) -> Result<String> { self.send(copy, Copy { to: format!("{a}.copy"), source: a }).await } }
plugin! { key: "m", lock: "bad/request.lock", actions: [X for Bucket] }
fn main() {}
