use plugin_postgres::{Pg, Postgres};
use sdk::*;
form! {
    #[component(Operation, on = Postgres, name = "Query", about = "Reads rows")]
    pub struct Query {
        sql: String,
        args: Vec<Json>,
    }
}
impl Operation<Postgres> for Query {
    type Does = does::Read;
    type Output = Json;
    const KEY: &'static str = "postgres.query";
    async fn send(&self, db: &Pg, cx: &Inside) -> Result<Json, Miss> {
        net::look(cx, db.user(), self.sql.clone())
    }
}
