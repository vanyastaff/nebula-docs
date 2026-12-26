// a stop is forgotten
#![allow(unused)]
#[macro_use] extern crate stops;
use stops::{contract::*, nodes::{jobs::{Submit, GetRun, RunState, Submitted0}, connections::*, wires::*, Query, Charge}};
form! { pub struct Job { cluster: Use<Databricks>, notebook: String } }
stops! { pub enum JobStops / JobAt for Job { Submitted => Call<Submit>, Watching { run: String } => Call<GetRun> } }
impl Node for Job {
    const KEY: &'static str = "x.job"; type Stops = JobStops; type Output = String;
    fn metadata() -> Metadata { Metadata::new("", "") }
    fn next(&self, at: JobAt) -> Next<Self> {
        match at {
            JobAt::Begin => wait(self.cluster.call(Submit { notebook: self.notebook.clone() }), Submitted {}),
            JobAt::Submitted(_, job) => { let run = job?.run; wait(self.cluster.call(GetRun { run: run.clone() }), Watching { run }) }
        }
    }
}
