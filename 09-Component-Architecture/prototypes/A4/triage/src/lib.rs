//! A foreign crate. It owns neither `Github` nor `On`, and adds verbs with the same spelling as the owner.
use nb_sdk::*;
use plug_github::{Github, Issue};
use plug_http::{path, post};

#[verbs]
impl Triage for On<Github> {
    /// Opens an issue, labels it and gives it to people.
    #[verb("open_triaged", "Open a triaged issue")]
    async fn open_triaged(&self, repo: String, title: String, labels: Vec<String>, people: Vec<String>,
        issue: Step<Write>, label: Step<Again>, assign: Step<Again>) -> Result<Issue>
    {
        let made: Issue = self.send(issue, post(path!("/repos/{+repo}/issues")).json(Json::map([("title", title.write())]))).await?.json()?;
        let at = path!("/repos/{+repo}/issues/{made.number}");
        self.send(label, post(at.then("/labels")).json(labels.write())).await?;
        self.send(assign, post(at.then("/assignees")).json(people.write())).await?;
        Ok(made)
    }
    /// The same with the last two at once.
    #[verb("open_triaged_fast", "Open a triaged issue, faster")]
    async fn open_triaged_fast(&self, repo: String, title: String, labels: Vec<String>, people: Vec<String>, issue: Step<Write>, label: Step<Again>, assign: Step<Again>) -> Result<Issue> {
        let made: Issue = self.send(issue, post(path!("/repos/{+repo}/issues")).json(Json::map([("title", title.write())]))).await?.json()?;
        let at = path!("/repos/{+repo}/issues/{made.number}");
        let (a, b) = both(self.send(label, post(at.then("/labels")).json(labels.write())), self.send(assign, post(at.then("/assignees")).json(people.write()))).await;
        a.and(b).map(|_| made)
    }
}
plugin! { key: "triage", lock: "contract.lock", verbs: [<On<Github> as Triage>::VERBS], things: [] }
