//! The lock of plug-exam's jira, after a merge that lost `/issue: text`.
#![allow(unused, dead_code)]
use nb_sdk::*; use plug_http::*;
#[verbs] impl Jira for On<HttpApi> { #[verb("move_issue", "Move an issue")]
async fn move_issue(&self, key: String, status: String, go: Step<Write>) -> Result<String> { Ok(key) } }
plugin! { key: "jira", lock: "bad/lost.lock", actions: [Jira for HttpApi] }
fn main() {}
