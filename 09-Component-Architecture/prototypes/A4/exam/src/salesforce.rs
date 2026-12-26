//! Salesforce Bulk API 2.0: create a job, upload rows, close it, poll, read what failed, delete the job.
use nb_sdk::*;
use plug_http::{HttpApi, HttpWrite, delete, get, patch, path, post, put};

#[derive(Form)]
pub struct BulkJob { id: String }
#[derive(Form)]
pub struct Info { state: String, #[name = "numberRecordsProcessed"] processed: Option<u64> }
#[derive(Form)]
pub struct Failed { rows: Vec<String> }
#[derive(Form)]
pub struct Loaded { processed: u64, failed: Vec<String> }

impl Ends for BulkJob {
    type On = HttpApi;
    fn end(&self) -> HttpWrite { delete(path!("/jobs/ingest/{self.id}")) }
}
impl Job for BulkJob {
    type Gives = Loaded;
    const TIDY: bool = true;
    async fn check(&self, on: &On<HttpApi>) -> Result<Progress<Loaded>> {
        let info: Info = on.read(get(path!("/jobs/ingest/{self.id}"))).await?.json()?;
        Ok(match info.state.as_str() {
            "JobComplete" => {
                let failed: Failed = on.read(get(path!("/jobs/ingest/{self.id}/failedResults"))).await?.json()?;
                Progress::Ended(Loaded { processed: info.processed.unwrap_or(0), failed: failed.rows })
            }
            "Failed" | "Aborted" => Progress::Died(format!("the job ended as {}", info.state)),
            _ => Progress::Going { again_in: 30 },
        })
    }
}
#[verbs]
impl Salesforce for On<HttpApi> {
    /// Loads many rows with one job. The job is deleted in the end, however it ends.
    #[verb("bulk_load", "Load many rows")]
    async fn bulk_load(&self, object: String, csv: String, create: Step<Write>, open: Hold<BulkJob>, upload: Step<Again>, close: Step<Again>) -> Result<Ticket<BulkJob>> {
        let job: BulkJob = self.send(create, post("/jobs/ingest").json(Json::map([("object", object.write()), ("operation", "insert".to_string().write())]))).await?.json()?;
        let id = job.id.clone();
        let held = self.keep(open, job)?;
        self.send(upload, put(path!("/jobs/ingest/{id}/batches")).json(csv.write())).await?;
        self.send(close, patch(path!("/jobs/ingest/{id}")).json(Json::map([("state", "UploadComplete".to_string().write())]))).await?;
        held.closed()?;
        Ok(self.ticket(BulkJob { id }))
    }
}
plugin! { key: "salesforce", lock: "locks/salesforce.lock", actions: [Salesforce for HttpApi] }
