#[derive(Data)]
pub struct Query {
    sql: String,
    parameters: Vec<Value>,
}
#[derive(Data)]
pub struct Rows {
    rows: Vec<Value>,
}
impl Operation for Query {
    const KEY: &'static str = "postgres.query";
    const EFFECT: Effect = Effect::Read;
    type On = Database;
    type Output = Rows;
    fn metadata() -> Metadata {
        Metadata::new("Query PostgreSQL", "Reads rows with one SQL statement")
    }
    fn request(&self, _: &Once) -> Result<Statement, Fault> {
        Ok(Statement::read(&self.sql, &self.parameters))
    }
}
