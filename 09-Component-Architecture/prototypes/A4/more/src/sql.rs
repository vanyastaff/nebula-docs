//! A second wire (`postgres`), a third that only carries others (`ssh`), and the verbs of a database: N2, S2, S6, R1, R3.
use nb_sdk::*;
use plug_http::BasicAuth;
use std::sync::{Arc, Mutex};

pub struct Sql;
#[derive(Form, Clone)] pub struct Select { select: String, values: Vec<Json> }
#[derive(Form, Clone)] pub struct Execute { execute: String, values: Vec<Json> }
#[derive(Form, Debug)] pub struct Rows { pub rows: Vec<Json> }
#[derive(Form, Debug)] pub struct Changed { pub changed: u64 }
impl Ask for Select { type Answer = Rows; }
impl Ask for Execute { type Answer = Changed; }
pub fn select(sql: impl Into<String>, values: Vec<Json>) -> Select { Select { select: sql.into(), values } }
pub fn execute(sql: impl Into<String>, values: Vec<Json>) -> Execute { Execute { execute: sql.into(), values } }
pub fn ident(s: &str) -> Result<String> { if !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') { Ok(format!("\"{s}\"")) } else { Err(Fault::wrong("not a name of a table")) } }
pub trait Dial: Send + Sync { fn dial(&self, host: &str, pass: &Pass) -> Result<String>; }
impl Reach for dyn Dial { const KEY: &'static str = "net.dial"; type Live = dyn Dial; }

pub struct PgTarget { host: String, login: On<BasicAuth>, via: Option<On<dyn Dial>> }
impl Target for PgTarget { type Wire = Sql; fn place(&self) -> String { self.host.clone() } }
pub enum PgClient { Pool(PgTarget), Session { host: String, user: String, told: Mutex<Vec<(String, String, String)>> } }
/// Instead of a database: what was said to which host, by whom.
pub static SAID: Mutex<Vec<(String, String, String)>> = Mutex::new(Vec::new());
impl Wire for Sql {
    const KEY: &'static str = "postgres";
    type Target = PgTarget; type Client = PgClient; type Read = Select; type Write = Execute; type Keyed = NoKey<Changed>;
    async fn open(to: PgTarget, _: &Pass) -> Result<PgClient> { Ok(PgClient::Pool(to)) }
    async fn read(c: &PgClient, s: Select, pass: &Pass) -> Result<Rows, Miss> { c.say(format!("BEGIN READ ONLY; {}", s.select), pass)?; Ok(Rows { rows: vec![Json::map([("table_name", Json::text("orders"))])] }) }
    async fn write(c: &PgClient, ask: Put<Sql>, pass: &Pass) -> Result<Changed, Miss> { match ask { Put::Write(e) => { c.say(e.execute, pass)?; Ok(Changed { changed: 1 }) } Put::Keyed(k, _) => k.never() } }
    fn shut(_: &PgClient) {}                                                       // the real one closes every physical connection
}
impl PgClient {
    /// Per physical connection: through the tunnel of now, with the login of now, not of `open`.
    fn who(&self, pass: &Pass) -> Result<(String, String)> { Ok(match self { PgClient::Session { host, user, .. } => (host.clone(), user.clone()),
        PgClient::Pool(to) => { let at = to.host.split('/').next().unwrap_or(""); (match &to.via { None => to.host.clone(), Some(v) => v.now(at, pass)?.dial(&to.host, pass)? }, to.login.now(at, pass)?.pair(pass).0) } }) }
    fn say(&self, sql: String, pass: &Pass) -> Result<()> { let (host, user) = self.who(pass)?; match self { PgClient::Pool(_) => SAID.lock(), PgClient::Session { told, .. } => told.lock() }.unwrap_or_else(std::sync::PoisonError::into_inner).push((host, user, sql)); Ok(()) }
}
impl Sessions for Sql {
    const UNDOES: bool = true;
    async fn begin(c: &PgClient, pass: &Pass) -> Result<PgClient> { let (host, user) = c.who(pass)?; Ok(PgClient::Session { host, user, told: Mutex::default() }) }
    async fn end(s: &PgClient, keep: bool, _: &Pass) -> Result<(), Miss> { if let (PgClient::Session { told, .. }, true) = (s, keep) { let mut t = told.lock().unwrap_or_else(std::sync::PoisonError::into_inner); SAID.lock().unwrap_or_else(std::sync::PoisonError::into_inner).append(&mut t) } Ok(()) }
}
/// The tunnel: a connection whose wire has no requests of its own and offers `dyn Dial`.
pub struct Ssh; pub struct SshTarget { host: String, login: On<BasicAuth> } pub struct SshSession(SshTarget);
impl Target for SshTarget { type Wire = Ssh; fn place(&self) -> String { self.host.clone() } }
impl Dial for SshSession { fn dial(&self, host: &str, pass: &Pass) -> Result<String> { Ok(format!("{}@{}>{host}", self.0.login.now(&self.0.host, pass)?.pair(pass).0, self.0.host)) } }
impl Wire for Ssh { const KEY: &'static str = "ssh"; type Target = SshTarget; type Client = SshSession; type Read = NoKey<()>; type Write = NoKey<()>; type Keyed = NoKey<()>;
    async fn open(to: SshTarget, _: &Pass) -> Result<SshSession> { Ok(SshSession(to)) }
    async fn read(_: &SshSession, n: NoKey<()>, _: &Pass) -> Result<(), Miss> { n.never() }
    async fn write(_: &SshSession, ask: Put<Ssh>, _: &Pass) -> Result<(), Miss> { match ask { Put::Write(n) | Put::Keyed(n, _) => n.never() } }
    fn shut(_: &SshSession) {}
    const OFFERS: &'static [Ability<SshSession>] = &[ability::<SshSession, dyn Dial>()]; }
impl Gives<dyn Dial> for SshSession { fn up(s: Arc<Self>) -> Arc<dyn Dial> { s } }
/// A server that lets connections through.
#[connection("ssh.bastion", "SSH tunnel")] pub fn Bastion(host: String, login: On<BasicAuth>) -> Result<SshTarget> { Ok(SshTarget { host, login }) }

/// A database, its limits and its login.
#[connection("postgres.database", "PostgreSQL")]
pub fn Postgres(host: String, database: String, login: On<BasicAuth>, via: Option<On<dyn Dial>>) -> Result<PgTarget> { Ok(PgTarget { host: format!("{host}/{database}"), login, via }) }

#[verbs]
impl Queries for On<Postgres> {
    /// Reads rows with one SQL statement.
    #[verb("query", "Query PostgreSQL", version = 2, upgrades = query_from)]
    async fn query(&self, sql: String, parameters: Option<Vec<Json>>) -> Result<Vec<Json>> { Ok(self.read(select(sql, parameters.unwrap_or_default())).await?.rows) }
    /// The tables of a schema: a dropdown, and a tool as well.
    #[verb("tables", "List tables")]
    async fn tables(&self, schema: Option<String>) -> Result<Vec<Choice>> {
        let rows = self.read(select("SELECT table_name FROM information_schema.tables WHERE table_schema = $1", vec![Json::text(schema.unwrap_or_else(|| "public".into()))])).await?.rows;
        rows.iter().map(|r| { let t = String::read(r.get("table_name"))?; Ok(Choice { value: t.clone(), label: t }) }).collect()
    }
    /// Changes data with one SQL statement.
    #[verb("execute", "Change data in PostgreSQL")]
    async fn execute(&self, sql: String, parameters: Option<Vec<Json>>, change: Step<Write>) -> Result<u64> { Ok(self.send(change, execute(sql, parameters.unwrap_or_default())).await?.changed) }
    /// One transaction for the nodes that stand on it.
    #[verb("transaction", "Transaction")]
    async fn transaction(&self) -> Result<Open<Postgres>> { self.begin().await }
    /// Copies a table into another database.
    #[verb("copy_table", "Copy a table", version = 2, upgrades = copy_from)]
    async fn copy_table(&self, schema: Option<String>, #[options(tables)] table: String, into: On<Postgres>, write: Step<Again>) -> Result<u64> {
        let _ = schema;
        let rows = self.read(select(format!("SELECT * FROM {}", ident(&table)?), vec![])).await?.rows;
        Ok(into.send(write, execute(format!("INSERT INTO {} SELECT * FROM json_populate_recordset($1) ON CONFLICT DO NOTHING", ident(&table)?), vec![rows.write()])).await?.changed)
    }
}
/// One row of `spread`. A row that names no database goes to the only one there is.
#[derive(Form)] pub struct RowFor { to: Option<String>, id: u64, text: String }
/// Writes each row into the database it names. The names are bound by a person; the statement stands here once.
#[verb("spread", "Write to several databases", version = 2, upgrades = spread_from)]
pub async fn spread(rows: Vec<RowFor>, table: String, dbs: Among<Postgres>, put_row: Steps<Again>) -> Result<u32> {
    let sql = format!("INSERT INTO {} VALUES ($1, $2) ON CONFLICT DO NOTHING", ident(&table)?);
    for r in &rows { dbs.get(r.to.as_deref())?; }                                  // all names first, so nothing is sent if one is wrong
    for r in &rows { dbs.get(r.to.as_deref())?.send(put_row.at(r.id)?, execute(&sql, vec![r.id.write(), r.text.write()])).await?; }
    Ok(rows.len() as u32)
}
/// Version 1 had one database for all rows.
fn spread_from() -> Upgrades { Upgrades::none().from(1).listed("/db", "/dbs", "main") }
fn query_from() -> Upgrades { Upgrades::none().from(1).moved("/statement", "/sql") }
fn copy_from() -> Upgrades { Upgrades::none().from(1).moved("/name", "/table").moved("/target", "/into") }
