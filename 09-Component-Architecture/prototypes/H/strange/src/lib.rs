//! A stranger: a request that the owner of the bucket never thought of, for a connection of another crate.
use b::prelude::*; use bucket::{Bucket, S3Client, miss};
#[derive(Data)] pub struct Copy { pub from: String, pub to: String }
impl Operation for Copy { const KEY: &'static str = "strange.copy"; type Live = Gate<S3Client>; type Does = Same; type Out = String;
    fn line(&self) -> String { format!("COPY {} {}", self.from, self.to) }
    async fn send(self, s3: &Gate<S3Client>, pass: &Pass<Same>) -> Result<Answer<String>, Miss> { s3.raw(pass).copy_object(&self.from, &self.to).await.map(Answer::of).map_err(miss) } }
/// A read over an SDK: nobody has made a client that can only look, so it says `Claims` and stands in the catalog.
#[derive(Data)] pub struct Fetch { pub name: String }
impl Operation for Fetch { const KEY: &'static str = "strange.fetch"; type Live = Gate<S3Client>; type Does = Claims; type Out = String;
    async fn send(self, s3: &Gate<S3Client>, pass: &Pass<Claims>) -> Result<Answer<String>, Miss> { s3.raw(pass).get_object(&self.name).await.map(Answer::of).map_err(miss) } }
/// Copy an object
#[derive(Form)] pub struct CopyTo { s3: Use<Bucket>, from: String, to: String }
#[component("strange.copy_to")]
impl CopyTo {
    async fn run(self, cx: Cx<Self>, fetch: May<Fetch>, copy: May<Copy>) -> Result<String> { cx.send(fetch, &self.s3, &Fetch { name: self.from.clone() }).await?; cx.send(copy, &self.s3, &Copy { from: self.from, to: self.to }).await }
}
