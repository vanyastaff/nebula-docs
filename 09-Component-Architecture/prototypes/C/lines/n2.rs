#[derive(Data)]
pub struct Query {
    sql: String,
    parameters: Vec<Value>,
}
#[derive(Data)]
pub struct Rows {
    rows: Vec<Value>,
}
#[operation(key = "postgres.query", name = "Query PostgreSQL", effect = Read, on = Database, output = Rows)]
impl Query {
    fn request(&self, _: &Once) -> Result<Statement, Fault> {
        Ok(Statement::read(&self.sql, &self.parameters))
    }
}
