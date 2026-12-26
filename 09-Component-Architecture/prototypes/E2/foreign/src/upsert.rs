use plugin_http::Api;
use sdk::{http::*, *};
form! { pub struct Issue { number: i64, title: String } }
form! { pub struct UpsertForm { repo: String, title: String, text: String, note: String } }
#[component(Call, key = "github.upsert_issue", name = "Upsert an issue", about = "Updates the issue with this title or opens it, then comments on it",
    config = UpsertForm, needs = Only<Api>)]
pub struct UpsertIssue;
impl Call for UpsertIssue {
    type Output = Issue;
    async fn run(f: UpsertForm, n: &Only<Api>, _: &Cx) -> Result<Issue, Fault> {
        let (api, issues) = (&n.on, format!("/repos/{}/issues", f.repo));
        let hits: Vec<Issue> = api.run(Get::to(format!("/search/issues?q=repo:{} {}", f.repo, f.title))).await?;
        let body = json!({"title": (f.title.clone()), "text": (f.text)});
        let made: Issue = match hits.into_iter().find(|i| i.title == f.title) {
            Some(old) => api.run(Patch::to(format!("{issues}/{}", old.number)).body(body)).await?,
            None => api.run(Post::to(issues.clone()).body(body)).await?,
        };
        let note = Post::<Json>::to(format!("{issues}/{}/comments", made.number)).body(json!({"text": (f.note)}));
        api.run_as("comment", note).await?;
        Ok(made)
    }
}
