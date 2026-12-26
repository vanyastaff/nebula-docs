//! The component of `jira.rs` without a function macro: a type, its identity, and what it does. The catalog cannot tell the two apart.
use nb_sdk::*;
use plug_http::{HttpApi, get, path, post};
use crate::jira::Transitions;

/// Moves an issue to another status, if the workflow of the project allows it now.
#[derive(Inputs)]
pub struct MoveIssue { pub on: On<HttpApi>, pub issue: String, pub status: String, pub go: Step<Write> }
impl Component for MoveIssue {
    const KEY: &'static str = "move_issue";
    const METADATA: Metadata = Metadata::new("Move an issue", "Moves an issue to another status, if the workflow of the project allows it now.");
}
impl Action for MoveIssue {
    type Gives = String;
    async fn run(self) -> Result<String> {
        let path = path!("/rest/api/3/issue/{self.issue}/transitions");
        let all: Transitions = self.on.read(get(&path)).await?.json()?;
        let id = all.way(&self.status).ok_or_else(|| Fault::wrong("it cannot go there now"))?;
        let body = Json::map([("transition", Json::map([("id", id.write())]))]);
        self.on.send(self.go, post(path).json(body)).await?;
        Ok(id)
    }
}
pub const ENTRY: Entry = verb::<MoveIssue>();
