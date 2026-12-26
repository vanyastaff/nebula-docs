//! The job runs at Databricks, the ticket is made on GitHub.
#![allow(unused, dead_code)]
use nb_sdk::*; use plug_github::*; use plug_http::*; use plug_more::{Databricks, SparkRun};
#[verbs] impl A for On<Github> { #[verb("a", "A")]
async fn a(&self, there: On<Databricks>, start: Step<Once>) -> Result<Ticket<SparkRun>> {
    let run: SparkRun = there.send(start, post("/jobs/runs/submit").once_in("idempotency_token")).await?.json()?;
    Ok(self.ticket(run)) } }
fn main() {}
