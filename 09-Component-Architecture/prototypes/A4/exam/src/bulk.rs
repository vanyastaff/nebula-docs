//! Wait, look, clean up in one body: the clock wakes it as often as it asks (the case of judge 2).
use nb_sdk::*;
use plug_http::{HttpApi, delete, get, path, post, put};

#[derive(Form)]
pub struct Job { id: String }
#[derive(Form)]
pub struct Info { state: String }

#[verbs]
impl Bulk for On<HttpApi> {
    /// Loads rows with one job, waits for it and deletes it.
    #[verb("load", "Load rows with a job")]
    async fn load(&self, csv: String, now: Now, create: Step<Write>, upload: Step<Again>, remove: Step<Again>) -> Result<Asks<(), String>> {
        let job: Job = self.send(create, post("/jobs")).await?.json()?;
        self.send(upload, put(path!("/jobs/{job.id}")).json(csv.write())).await?;
        let info: Info = self.read(get(path!("/jobs/{job.id}"))).await?.json()?;
        if info.state == "busy" { return Ok(now.wake_in(30)) }
        self.send(remove, delete(path!("/jobs/{job.id}"))).await?;
        Ok(Asks::Done(info.state))
    }
}
plugin! { key: "bulk", lock: "locks/bulk.lock", actions: [Bulk for HttpApi] }
