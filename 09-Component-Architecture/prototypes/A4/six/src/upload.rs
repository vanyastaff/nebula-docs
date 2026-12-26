use nb_sdk::*;
use plug_http::{HttpTarget, HttpWrite, delete, get, path, post, put};

/// A file store.
#[connection("author.store", "Store")]
pub fn Store(base_url: String) -> Result<HttpTarget> {
    HttpTarget::to(base_url)
}
#[derive(Form)]
struct Upload {
    id: String,
}
impl Ends for Upload {
    type On = Store;
    fn end(&self) -> HttpWrite {
        delete(path!("/uploads/{self.id}"))
    }
}
#[derive(Form)]
struct Chunk {
    data: String,
    last: bool,
}
#[verbs]
impl Uploads for On<Store> {
    /// Sends a file of unknown length in parts.
    #[verb("upload", "Upload a file")]
    async fn upload(&self, file: String, start: Step<Write>, open: Hold<Upload>, part: Steps<Again>, complete: Step<Again>) -> Result<u32> {
        let up = self.keep(open, self.send(start, post("/uploads")).await?.json()?)?;
        let mut n = 0;
        loop {
            let chunk: Chunk = self.read(get(path!("/files/{file}")).query("part", n)).await?.json()?;
            self.send(part.at(n)?, put(path!("/uploads/{up.id}/{n}")).json(chunk.data.write())).await?;
            n += 1;
            if chunk.last {
                break;
            }
        }
        self.send(complete, post(path!("/uploads/{up.id}/complete")).json(n.write())).await?;
        up.closed()?;
        Ok(n)
    }
}
