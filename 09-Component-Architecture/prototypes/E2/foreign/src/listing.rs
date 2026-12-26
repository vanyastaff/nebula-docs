use plugin_http::Api;
use sdk::{http::*, *};
form! { pub struct Row { number: i64 } }
form! { pub struct Repo { repo: String } }
async fn rows(f: &Repo, n: &Only<Api>, after: i64) -> Result<(Vec<Row>, i64), Fault> {
    let rows: Vec<Row> = n.on.run(Get::to(format!("/repos/{}/rows?after={after}", f.repo))).await?;
    let next = rows.last().map_or(after, |r| r.number);
    Ok((rows, next))
}
#[component(Paged, key = "github.list_rows", name = "List issues", about = "All issues, page by page", config = Repo, needs = Only<Api>)]
pub struct ListRows;
impl Paged for ListRows {
    type Item = Row;
    type Cursor = i64;
    async fn page(f: &Repo, n: &Only<Api>, from: Option<i64>, _: &Cx) -> Result<Page<Row, i64>, Fault> {
        let (items, next) = rows(f, n, from.unwrap_or(0)).await?;
        Ok(Page { next: (!items.is_empty()).then_some(next), items })
    }
}
#[component(Poll, key = "github.new_row", name = "New issue", about = "Starts a run for each new issue", config = Repo, needs = Only<Api>)]
pub struct NewRow;
impl Poll for NewRow {
    type Event = Row;
    type Cursor = i64;
    fn id(r: &Row) -> String {
        r.number.to_string()
    }
    async fn poll(f: &Repo, n: &Only<Api>, after: Option<i64>) -> Result<Found<Row, i64>, Fault> {
        let (events, next) = rows(f, n, after.unwrap_or(0)).await?;
        Ok(Found { events, next })
    }
}
