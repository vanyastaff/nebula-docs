use nb_sdk::*;
use plug_github::{Github, Issue};
use plug_http::{get, path, post, put};

#[derive(Form)]
struct Hits {
    items: Vec<Issue>,
}
#[verbs]
impl Upsert for On<Github> {
    /// Updates the issue with this title or opens it, then comments on it.
    #[verb("upsert_issue", "Upsert an issue")]
    async fn upsert_issue(&self, repo: String, title: String, text: String, note: String,
        create: Step<Write>, update: Step<Again>, comment: Step<Write>) -> Result<Issue> {
        let hits: Hits = self.read(get("/search/issues").query("q", format!("repo:{repo} {title}"))).await?.json()?;
        let body = Json::map([("title", title.write()), ("body", text.write())]);
        let issue: Issue = match hits.items.into_iter().find(|i| i.title == title) {
            Some(old) => self.send(update, put(path!("/repos/{+repo}/issues/{old.number}")).json(body)).await?.json()?,
            None => self.send(create, post(path!("/repos/{+repo}/issues")).json(body)).await?.json()?,
        };
        let at = path!("/repos/{+repo}/issues/{issue.number}/comments");
        self.send(comment, post(at).json(Json::map([("body", note.write())]))).await?;
        Ok(issue)
    }
}
