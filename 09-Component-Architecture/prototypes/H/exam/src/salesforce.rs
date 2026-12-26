//! Salesforce Bulk API 2.0: create a job, upload rows, close it, poll, read what failed, delete the job.
use b::{nodes::Api, prelude::*};

#[derive(Data)]
pub struct Made { id: String }
#[derive(Data)]
pub struct Info { state: String, #[form(name = "numberRecordsProcessed")] processed: Option<i64> }
#[derive(Data)]
pub struct Failed { rows: Vec<String> }
#[derive(Data)]
pub struct Loaded { processed: i64, failed: Vec<String> }

#[derive(Write)]
#[http(POST "/jobs/ingest", never, gives = Made)]
pub struct CreateJob { object: String, operation: String }
#[derive(Write)]
#[http(PUT "/jobs/ingest/{id}/batches", same)]
pub struct Upload { id: String, csv: String }
#[derive(Write)]
#[http(PATCH "/jobs/ingest/{id}", same)]
pub struct Close { id: String, state: String }
#[derive(Write)]
#[http(DELETE "/jobs/ingest/{id}", same)]
pub struct DeleteJob { id: String }

/// Load many rows
/// One job. It is deleted when it is done, when the upload fails and when the run is cancelled
#[derive(Form)]
pub struct BulkLoad { salesforce: Use<Api>, object: String, csv: String }
#[component("salesforce.bulk_load")]
impl BulkLoad {
    async fn run(self, cx: Cx<Self>, create: May<CreateJob>, upload: May<Upload>, close: May<Close>, delete: May<DeleteJob>) -> Result<Started<String>> {
        let on = &self.salesforce;
        let id = cx.send(create, on, &CreateJob { object: self.object, operation: "insert".into() }).await?.id;
        cx.hold(cx.later(&delete, on, &DeleteJob { id: id.clone() })?);
        cx.send(upload, on, &Upload { id: id.clone(), csv: self.csv }).await?;
        cx.send(close, on, &Close { id: id.clone(), state: "UploadComplete".into() }).await?;
        Ok(Started { end: cx.later(&delete, on, &DeleteJob { id: id.clone() })?, ticket: id })
    }
    async fn look(self, id: &String, cx: &Ops<Self>, delete: May<DeleteJob>) -> Result<Look<Loaded>> {
        let info: Info = cx.look(&self.salesforce, Get::to("/jobs/ingest/{}").at(id)).await?;
        Ok(match info.state.as_str() {
            "JobComplete" => {
                let failed: Failed = cx.look(&self.salesforce, Get::to("/jobs/ingest/{}/failedResults").at(id)).await?;
                cx.send(delete, &self.salesforce, &DeleteJob { id: id.clone() }).await?;
                Look::Done(Loaded { processed: info.processed.unwrap_or(0), failed: failed.rows })
            }
            "Failed" | "Aborted" => Look::Failed(format!("the job ended as {}", info.state)),
            _ => Look::Running { again_in_s: 30 },
        })
    }
}
