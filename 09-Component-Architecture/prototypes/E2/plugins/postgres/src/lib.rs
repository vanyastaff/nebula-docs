//! R1 with an optional tunnel (R3), N2, and a transaction as a scope (N18).
use sdk::*;
use std::sync::{Arc, atomic::{AtomicBool, Ordering::SeqCst}};
/// Opens a connection to a host from somewhere else. An ability of resources, defined outside the engine's crates.
pub trait Dial: Send + Sync { fn through(&self, host: &str) -> String; }
resource_ability!(dyn Dial = "net.dial@1");
form! { pub struct LoginSetup { user: String, password: String } }
pub struct Login;
impl Component for Login { type Kind = kind::Credential; type Config = LoginSetup; type Needs = (); const KEY: &'static str = "postgres.login"; fn metadata() -> Metadata { Metadata::new("Postgres login", "User and password") } }
impl Credential for Login { type Live = LoginSetup; type State = LoginSetup; async fn obtain(s: &LoginSetup, _: &()) -> Result<LoginSetup, Fault> { Ok(s.clone()) } fn live(s: &LoginSetup) -> LoginSetup { s.clone() } }

form! { pub struct DatabaseConfig { host: String } }
needs! { pub struct DatabaseNeeds { login: On<Login>, via: Option<On<dyn Dial>> } }
#[derive(Clone)] pub struct Pg { host: String, user: String, via: Option<String>, tx: bool, closed: Arc<AtomicBool> }
impl Pg {
    pub fn direct(host: &str, user: &str) -> Self { Self { host: host.into(), user: user.into(), via: None, tx: false, closed: Arc::default() } } pub fn user(&self) -> &str { &self.user }
    fn line(&self, sql: &str) -> Result<(&str, String), Miss> { if self.closed.load(SeqCst) { return Err(Miss::NotSent("the pool is closed".into())) } Ok((self.via.as_deref().unwrap_or(&self.host), format!("{}{} {sql}", self.user, if self.tx { " tx" } else { "" }))) }
}
#[component(Resource, key = "postgres.database", name = "Postgres", about = "A database", config = DatabaseConfig, needs = DatabaseNeeds)]
pub struct Postgres;
impl Resource for Postgres {
    type Live = Pg;
    async fn open(c: &DatabaseConfig, n: &DatabaseNeeds, cx: &Inside) -> Result<Pg, Fault> {
        let via = n.via.as_ref().map(|t| t.reach(cx)).transpose()?.map(|t| t.through(&c.host));
        let l = n.login.now()?;
        Ok(Pg { via, ..Pg::direct(&c.host, &format!("{}:{}", l.user, l.password)) })
    }
    async fn cut(pool: &Pg) { pool.closed.store(true, SeqCst) }
}
// N2. The request is the form and the node. A query runs in a read-only transaction, so it may call itself a read.
form! { #[component(Operation, on = Postgres, name = "Query", about = "Reads rows")] pub struct Query { sql: String, args: Vec<Json> } }
impl Operation<Postgres> for Query {
    type Does = does::Read; type Output = Json; const KEY: &'static str = "postgres.query";
    async fn send(&self, db: &Pg, cx: &Inside) -> Result<Json, Miss> { let (host, line) = db.line(&self.sql)?; net::look(cx, host, line) }
}
form! { #[component(Operation, on = Postgres, name = "Execute", about = "Runs one statement that changes something")] pub struct Execute { sql: String, args: Vec<Json> } }
impl Operation<Postgres> for Execute {
    type Does = does::Write; type Output = Json; const KEY: &'static str = "postgres.execute";
    async fn send(&self, db: &Pg, cx: &Inside<does::Write>) -> Result<Json, Miss> { let (host, line) = db.line(&self.sql)?; net::call(cx, host, line) }
}
#[component(Scope, key = "postgres.transaction", name = "Transaction", about = "All or nothing", needs = Only<Postgres>)]
pub struct Transaction;
pub struct Held { db: On<Postgres>, session: Arc<Pg> }
form! { pub struct Begin {} } form! { pub struct Close { commit: bool } }
impl Operation<Postgres> for Begin { type Does = does::Read; type Output = Vec<String>; const KEY: &'static str = "pg.begin";
    async fn send(&self, db: &Pg, cx: &Inside) -> Result<Json, Miss> { net::look(cx, &db.host, format!("{} BEGIN", db.user))?; Ok(json!([(db.host.as_str()), (db.user.as_str())])) } }
impl Operation<Postgres> for Close { type Does = does::Write; type Output = (); const KEY: &'static str = "pg.close";
    async fn send(&self, db: &Pg, cx: &Inside<does::Write>) -> Result<Json, Miss> { net::call(cx, &db.host, format!("{} {}", db.user, if self.commit { "COMMIT" } else { "ROLLBACK" })) } }
impl Scope for Transaction {
    type Held = Held; type Lends = Postgres;
    async fn enter(_: &(), n: &Only<Postgres>) -> Result<Held, Fault> { let at = n.on.run(Begin {}).await?; Ok(Held { db: n.on.clone(), session: Arc::new(Pg { tx: true, ..Pg::direct(&at[0], &at[1]) }) }) }
    fn lend(held: &Held) -> Arc<Pg> { held.session.clone() }
    async fn leave(held: &Held, end: End) -> Result<(), Fault> { held.db.run(Close { commit: matches!(end, End::Commit) }).await }
}

// S6: the list of tables depends on the chosen database and the chosen schema.
form! { pub struct InSchema { schema: String } } form! { pub struct Look { sql: String } }
impl Operation<Postgres> for Look { type Does = does::Read; type Output = String; const KEY: &'static str = "pg.look"; async fn send(&self, db: &Pg, cx: &Inside) -> Result<Json, Miss> { net::look(cx, &db.host, self.sql.clone()) } }
pub struct Tables;
impl Options for Tables { type Needs = Only<Postgres>; type Seen = InSchema;
    async fn list(seen: InSchema, needs: &Only<Postgres>) -> Result<Vec<String>, Fault> { Ok(needs.on.run(Look { sql: format!("tables of {}", seen.schema) }).await?.split(',').map(Into::into).collect()) } }
form! { pub struct InsertForm { schema: String, table: OneOf<Tables>, row: Json } }
pub struct Insert;
impl Component for Insert { type Kind = kind::Call; type Config = InsertForm; type Needs = Only<Postgres>; const KEY: &'static str = "postgres.insert"; fn metadata() -> Metadata { Metadata::new("Insert", "Adds a row") } }
impl Call for Insert { type Output = Json; async fn run(f: InsertForm, n: &Only<Postgres>, _: &Cx) -> Result<Json, Fault> { n.on.run(Execute { sql: format!("insert into {}.{}", f.schema, f.table.0), args: vec![f.row] }).await } }
