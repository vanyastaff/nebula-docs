use nb_sdk::*;
use plug_github::Github;
use plug_http::{get, path};

#[derive(Form, Debug)]
pub struct Row {
    pub number: u64,
    pub title: String,
}
impl Event for Row {
    fn once(&self) -> String {
        self.number.to_string()
    }
}
#[verbs]
impl Rows for On<Github> {
    async fn after(&self, repo: &str, from: u64) -> Result<Vec<Row>> {
        self.read(get(path!("/repos/{+repo}/rows")).query("after", from)).await?.json()
    }
    /// All issues, page by page.
    #[verb("list_rows", "List issues")]
    async fn list_rows(&self, repo: String, since: Since<u64>) -> Result<Page<Row, u64>> {
        let rows = self.after(&repo, since.mark().copied().unwrap_or(0)).await?;
        let next = rows.last().map(|r| r.number);
        Ok(since.page(rows, next))
    }
    /// Starts a run for each new issue.
    #[verb("new_row", "New issue")]
    async fn new_row(&self, repo: String, since: Since<u64>) -> Result<Feed<Row, u64>> {
        let from = since.mark().copied().unwrap_or(0);
        let rows = self.after(&repo, from).await?;
        let mark = rows.last().map_or(from, |r| r.number);
        Ok(since.feed(rows, mark))
    }
}
