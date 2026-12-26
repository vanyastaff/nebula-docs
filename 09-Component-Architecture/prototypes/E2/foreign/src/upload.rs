use plugin_http::Api;
use sdk::{http::*, *};
form! { pub struct UploadForm { file: String } }
form! { pub struct Part { file: String, id: String, n: i64 } }
form! { pub struct Chunk { data: String, last: bool } }
#[component(Job, key = "store.upload", name = "Upload a file", about = "Sends a file of unknown length in parts", config = UploadForm, needs = Only<Api>)]
pub struct UploadFile;
impl Job for UploadFile {
    type Ticket = Part;
    type Output = i64;
    async fn submit(f: UploadForm, n: &Only<Api>, _: &Cx) -> Result<Part, Fault> {
        Ok(Part { id: n.on.run(Post::to("/uploads")).await?, file: f.file, n: 0 })
    }
    async fn poll(t: &Part, n: &Only<Api>, _: &Cx) -> Result<Progress<Part, i64>, Fault> {
        let chunk: Chunk = n.on.run(Get::to(format!("/files/{}?part={}", t.file, t.n))).await?;
        n.on.run(Put::<()>::to(format!("/uploads/{}/{}", t.id, t.n)).body(chunk.data.into())).await?;
        if !chunk.last {
            return Ok(Progress::Moved(Part { n: t.n + 1, ..t.clone() }));
        }
        n.on.run(PostOnce::<()>::to(format!("/uploads/{}/complete", t.id))).await?;
        Ok(Progress::Done(t.n + 1))
    }
    async fn cancel(t: &Part, n: &Only<Api>) -> Result<(), Fault> {
        n.on.run(Delete::to(format!("/uploads/{}", t.id))).await
    }
}
