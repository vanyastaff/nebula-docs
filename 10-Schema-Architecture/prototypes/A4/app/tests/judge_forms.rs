#![allow(dead_code)]
//! The shipped forms of nebula, ported.
use form::*;
use serde_json::{Value, json};
use std::collections::BTreeMap;
type Object = BTreeMap<String, Value>;
//#begin http.api
#[form("http.api")]
pub struct ApiConfig {
    /// Address of the API. Requests are sent below it and nowhere else.
    #[ask("Base URL", example = "https://api.example.com/v1")]
    pub base_url: String,
    /// Used when an API key is bound.
    #[ask("API key header", default = "X-API-Key")]
    pub api_key_header: String,
    #[ask("Request timeout (ms)", default = 30_000)]
    pub request_timeout_ms: u64,
    #[ask("Connect timeout (ms)", default = 5_000)]
    pub connect_timeout_ms: u64,
    #[ask("Max response bytes", default = 1_048_576)]
    pub max_response_bytes: u64,
    #[ask("User agent", default = "nebula")]
    pub user_agent: String,
    /// For an API behind a private certificate authority.
    #[ask("Extra root certificates (PEM)", widget = "textarea")]
    pub extra_root_certificates_pem: Vec<String>,
}
//#end
//#begin postgres.config
#[form]
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum TlsMode {
    #[ask("Verify the server's certificate")]
    Verify,
    #[ask("Encrypt only, any certificate")]
    Encrypt,
    #[ask("Off, for a trusted network")]
    Off,
}
#[form("postgres.database")]
pub struct DatabaseConfig {
    #[ask("Host", example = "db.example.com", pattern = r"^[^\s/@?#]+$")]
    pub host: String,
    #[ask("Port", default = 5432, range = 1..)]
    pub port: u16,
    #[ask("Database", example = "orders", length = 1..)]
    pub database: String,
    #[ask("TLS", default = TlsMode::Verify)]
    pub tls: TlsMode,
    /// For a server whose certificate is signed by a private authority.
    #[ask("Extra root certificates (PEM)", widget = "textarea")]
    pub extra_root_certificates_pem: Vec<String>,
    /// The server stops a longer statement, which then changed nothing.
    #[ask("Statement timeout (ms)", default = 30_000, range = 1..=240_000)]
    pub statement_timeout_ms: u64,
    /// A statement with a larger answer fails and changes nothing.
    #[ask("Max result bytes", default = 1_048_576, range = 1..)]
    pub max_result_bytes: u64,
}
//#end
//#begin postgres.statement
#[form("postgres.query")]
pub struct StatementInput {
    /// One statement. Write $1, $2 and so on for values and list them below.
    #[ask("SQL", literal, code = "sql", widget = "textarea", example = "SELECT id, total FROM orders WHERE customer = $1")]
    pub sql: String,
    /// Values of $1, $2 and so on, in this order. They are sent apart from the SQL.
    pub parameters: Vec<Value>,
}
//#end
//#begin core.datetime
#[form]
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Unit { Milliseconds, Seconds, Minutes, Hours, Days, Weeks }
#[form]
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Op { Format, Parse, Add, Subtract, #[ask("Difference")] Diff }
#[form(by(op: Op))]
#[derive(Debug, PartialEq)]
pub enum DateTimeOp {
    #[when(op is Op::Format)]
    Format { input: String, format: String, #[ask("UTC offset, seconds")] tz_offset_seconds: Option<i32> },
    #[when(op is Op::Parse)]
    Parse { input: String, format: Option<String> },
    #[when(op is Op::Add)]
    Add { input: String, #[ask(range = 0..)] amount: i64, unit: Unit },
    #[when(op is Op::Subtract)]
    Subtract { input: String, #[ask(range = 0..)] amount: i64, unit: Unit },
    Diff { from: String, to: String, unit: Unit },
}
#[form("core.datetime")]
#[derive(Debug, PartialEq)]
pub struct DateTimeInput {
    pub data: Option<Object>,
    #[ask("Operation")]
    pub op: Op,
    #[cases]
    pub args: DateTimeOp,
}
//#end
//#begin core.if core.switch
#[form]
#[derive(Debug, PartialEq)]
pub enum ConditionOp { Eq, Ne, Gt, Gte, Lt, Lte, Exists, NotExists, Truthy }
#[form]
#[derive(Debug, PartialEq)]
pub enum Condition {
    Leaf { field: String, op: ConditionOp, value: Option<Value> },
    All { all: Vec<Condition> },
    Any { any: Vec<Condition> },
    Not { not: Box<Condition> },
}
#[form("core.if")]
pub struct IfInput { pub data: Option<Object>, pub condition: Condition }
#[form]
pub struct SwitchCase { pub condition: Condition, pub port: String }
#[form("core.switch")]
pub struct SwitchInput { pub data: Option<Object>, pub cases: Vec<SwitchCase> }
//#end
//#begin credentials
#[form]
pub enum AuthStyle { Header, PostBody }
#[form]
pub struct OAuth2Client { #[ask("Client ID", length = ..=4096)] pub client_id: String, pub client_secret: Secret }
#[form("oauth2", outer)]
pub enum OAuth2Properties {
    AuthorizationCode {
        client: OAuth2Client,
        #[ask(length = ..=8192, pattern = "^https?://")]
        auth_url: String,
        #[ask(length = ..=8192, pattern = "^https?://")]
        token_url: String,
        scopes: Vec<String>,
        #[ask(length = ..=8192, pattern = "^https?://")]
        redirect_uri: String,
        auth_style: AuthStyle,
    },
    ClientCredentials {
        client: OAuth2Client,
        #[ask(length = ..=8192, pattern = "^https?://")]
        token_url: String,
        scopes: Vec<String>,
        auth_style: AuthStyle,
    },
}
#[form("signing_key")]
pub struct SigningKey {
    /// The signing secret (HMAC key, webhook signing secret).
    #[ask("Signing key")]
    pub key: Secret,
    /// Algorithm identifier (e.g. `hmac-sha256`, `sigv4`).
    #[ask("Algorithm")]
    pub algorithm: String,
}
#[form("shared_key")]
pub struct SharedKey {
    /// The pre-shared symmetric key material.
    #[ask("Pre-shared key")]
    pub key: Secret,
}
//#end
fn say<T: Form>(id: &str, d: Value) {
    let r = check::<T>(Draft::new(d));
    let n: Vec<String> = r.notes.iter().map(|n| format!("{}{} {}", if n.error { "" } else { "~" }, n.at, n.code)).collect();
    println!("{id:34} {}  {n:?} aside {:?}", if r.valid.is_some() { "ok " } else { "NO " }, r.aside);
}
#[test]
fn shipped() {
    for s in [ApiConfig::SHAPE, DatabaseConfig::SHAPE, StatementInput::SHAPE, DateTimeInput::SHAPE, IfInput::SHAPE, SwitchInput::SHAPE, OAuth2Properties::SHAPE, SigningKey::SHAPE, SharedKey::SHAPE] { println!("lint {:?}", lint(s)); }
    say::<ApiConfig>("api min", json!({"base_url": "https://x"}));
    say::<ApiConfig>("api null optional", json!({"base_url": "https://x", "user_agent": null}));
    say::<DatabaseConfig>("db min", json!({"host": "h", "database": "d"}));
    say::<DatabaseConfig>("db port 0", json!({"host": "h/x", "database": "", "port": 0, "statement_timeout_ms": 240001}));
    say::<StatementInput>("sql", json!({"sql": "select 1", "parameters": [1, null, {"a": 1}]}));
    say::<StatementInput>("sql params null", json!({"sql": "select 1", "parameters": null}));
    say::<DateTimeInput>("dt format", json!({"op": "format", "input": "2026-06-19T00:00:00Z", "format": ""}));
    say::<DateTimeInput>("dt parse null", json!({"op": "parse", "input": "x", "format": null, "data": null}));
    say::<DateTimeInput>("dt add no amount", json!({"op": "add", "input": "x", "unit": "days"}));
    say::<DateTimeInput>("dt neg", json!({"op": "add", "input": "x", "unit": "days", "amount": -1}));
    say::<DateTimeInput>("dt diff", json!({"op": "diff", "from": "x", "to": "y", "unit": "days"}));
    say::<DateTimeInput>("dt data list", json!({"op": "diff", "from": "x", "to": "y", "unit": "days", "data": [1]}));
    say::<IfInput>("if stored today", json!({"data": {"status": "active"}, "condition": {"field": "status", "op": "eq", "value": "active"}}));
    say::<IfInput>("if respelled", json!({"data": {"status": "active"}, "condition": {"mode": "leaf", "value": {"field": "status", "op": "eq", "value": "active"}}}));
    say::<SwitchInput>("switch today", json!({"cases": [{"condition": {"all": [{"field": "a", "op": "truthy"}]}, "port": "a"}]}));
    say::<OAuth2Properties>("oauth2 today", json!({"client_credentials": {"client": {"client_id": "a", "client_secret": "S"}, "token_url": "https://t", "auth_style": "header"}}));
    say::<OAuth2Properties>("oauth2 bad url", json!({"client_credentials": {"client": {"client_id": "a", "client_secret": "S"}, "token_url": "ftp:/t", "auth_style": "header"}}));
    say::<SigningKey>("signing", json!({"key": "S", "algorithm": "sigv4"}));
    say::<SharedKey>("shared empty", json!({"key": ""}));
}
#[test] fn empties() { say::<StatementInput>("sql empty", json!({"sql": ""})); say::<ApiConfig>("base_url empty", json!({"base_url": ""})); say::<OAuth2Properties>("oauth2 empty secret", json!({"client_credentials": {"client": {"client_id": "", "client_secret": ""}, "token_url": "https://t", "auth_style": "header"}})); assert!(check::<SharedKey>(Draft::new(json!({"key": ""}))).valid.is_none()); } // the code got a key of 0 characters
