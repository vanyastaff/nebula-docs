//! Jira: move an issue to a status by its name.
use nb_sdk::*;
use plug_http::{HttpApi, get, path, post};

#[derive(Form)]
pub struct Status { name: String }
#[derive(Form)]
pub struct Transition { id: String, to: Status }
#[derive(Form)]
pub struct Transitions { transitions: Vec<Transition> }
impl Transitions { pub fn way(self, to: &str) -> Option<String> { self.transitions.into_iter().find(|t| t.to.name == to).map(|t| t.id) } }

#[verbs]
impl Jira for On<HttpApi> {
    /// Moves an issue to another status, if the workflow of the project allows it now.
    #[verb("move_issue", "Move an issue")]
    async fn move_issue(&self, issue: String, status: String, go: Step<Write>) -> Result<String> {
        let path = path!("/rest/api/3/issue/{issue}/transitions");
        let all: Transitions = self.read(get(&path)).await?.json()?;
        let id = all.way(&status).ok_or_else(|| Fault::wrong(format!("{issue} cannot go to {status} now")))?;
        let body = Json::map([("transition", Json::map([("id", id.write())]))]);
        let there = get(path!("/rest/api/3/issue/{issue}")).query("fields", "status");
        self.send(go, post(path).json(body).found_at(there).says("/fields/status/name", status.write())).await?;
        Ok(id)
    }
}
plugin! { key: "jira", lock: "locks/jira.lock", actions: [Jira for HttpApi] }
