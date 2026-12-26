#![allow(dead_code)]
use nebula_form::serde_json::{Value, json};
use nebula_form::*;
use nebula_form_derive::Form;
use std::collections::BTreeMap;
type Object = BTreeMap<String, Value>;
//#begin http.api
#[derive(Form)]
#[form(id = "http.api", unreleased)]
pub struct ApiConfig {
    /// Address of the API. Requests are sent below it and nowhere else.
    #[ask(label = "Base URL", example = "https://api.example.com/v1")]
    pub base_url: String,
    /// Used when an API key is bound.
    #[ask(label = "API key header", absent = "X-API-Key")]
    pub api_key_header: String,
    #[ask(label = "Request timeout (ms)", absent = 30_000)]
    pub request_timeout_ms: u64,
    #[ask(label = "Connect timeout (ms)", absent = 5_000)]
    pub connect_timeout_ms: u64,
    #[ask(label = "Max response bytes", absent = 1_048_576)]
    pub max_response_bytes: u64,
    #[ask(label = "User agent", absent = "nebula")]
    pub user_agent: String,
    /// For an API behind a private certificate authority.
    #[ask(label = "Extra root certificates (PEM)", look = textarea)]
    pub extra_root_certificates_pem: Vec<String>,
}
//#end
//#begin postgres.config
#[derive(Form, Debug, Clone, Copy, PartialEq)]
pub enum TlsMode {
    #[ask(label = "Verify the server's certificate")]
    Verify,
    #[ask(label = "Encrypt only, any certificate")]
    Encrypt,
    #[ask(label = "Off, for a trusted network")]
    Off,
}
#[derive(Form)]
#[form(id = "postgres.database", unreleased)]
pub struct DatabaseConfig {
    #[ask(label = "Host", example = "db.example.com", matches = r"^[^\s/@?#]+$")]
    pub host: String,
    #[ask(label = "Port", absent = 5432, limit = 1..=65535)]
    pub port: u16,
    #[ask(label = "Database", example = "orders", length = 1..=63)]
    pub database: String,
    #[ask(label = "TLS", absent = TlsMode::Verify)]
    pub tls: TlsMode,
    /// For a server whose certificate is signed by a private authority.
    #[ask(label = "Extra root certificates (PEM)", look = textarea)]
    pub extra_root_certificates_pem: Vec<String>,
    /// The server stops a longer statement, which then changed nothing.
    #[ask(label = "Statement timeout (ms)", absent = 30_000, limit = 1..=240_000)]
    pub statement_timeout_ms: u64,
    /// A statement with a larger answer fails and changes nothing.
    #[ask(label = "Max result bytes", absent = 1_048_576)]
    pub max_result_bytes: u64,
}
//#end
//#begin postgres.statement
#[derive(Form)]
#[form(id = "postgres.query", unreleased)]
pub struct StatementInput {
    /// One statement. Write $1, $2 and so on for values and list them below.
    #[ask(label = "SQL", fixed, look = textarea, example = "SELECT id, total FROM orders WHERE customer = $1")]
    pub sql: String,
    /// Values of $1, $2 and so on, in this order. They are sent apart from the SQL.
    pub parameters: Vec<Value>,
}
//#end
//#begin core.datetime
#[derive(Form, Debug, Clone, Copy, PartialEq)]
pub enum Unit { Milliseconds, Seconds, Minutes, Hours, Days, Weeks }
#[derive(Form, Debug, Clone, Copy, PartialEq)]
pub enum Op { Format, Parse, Add, Subtract, #[ask(label = "Difference")] Diff }
#[derive(Form, Debug, PartialEq)]
#[form(id = "core.datetime", unreleased)]
pub struct DateTimeInput {
    pub data: Option<Object>,
    #[ask(label = "Operation")]
    pub op: Op,
    #[ask(when(op != Op::Diff), must)]
    pub input: Option<String>,
    #[ask(when(op == Op::Format || op == Op::Parse))]
    pub format: Option<String>,
    #[ask(label = "UTC offset, seconds", when(op == Op::Format))]
    pub tz_offset_seconds: Option<i32>,
    #[ask(limit = 0..=9223372036854775807, when(op == Op::Add || op == Op::Subtract), must)]
    pub amount: Option<i64>,
    #[ask(when(op == Op::Add || op == Op::Subtract || op == Op::Diff), must)]
    pub unit: Option<Unit>,
    #[ask(when(op == Op::Diff), must)]
    pub from: Option<String>,
    #[ask(when(op == Op::Diff), must)]
    pub to: Option<String>,
}
//#end
//#begin core.if core.switch
#[derive(Form, Debug, Clone, Copy, PartialEq)]
pub enum ConditionOp { Eq, Ne, Gt, Gte, Lt, Lte, Exists, NotExists, Truthy }
#[derive(Form, Debug, PartialEq)]
pub enum Condition {
    Leaf { field: String, op: ConditionOp, value: Option<Value> },
    All { all: Vec<Condition> },
    Any { any: Vec<Condition> },
    Not { not: Box<Condition> },
}
#[derive(Form)]
#[form(id = "core.if", unreleased)]
pub struct IfInput { pub data: Option<Object>, pub condition: Condition }
#[derive(Form)]
pub struct SwitchCase { pub condition: Condition, pub port: String }
#[derive(Form)]
#[form(id = "core.switch", unreleased)]
pub struct SwitchInput { pub data: Option<Object>, pub cases: Vec<SwitchCase> }
//#end
//#begin credentials
#[derive(Form, Debug, Clone, Copy, PartialEq)]
pub enum AuthStyle { Header, PostBody }
#[derive(Form)]
pub struct OAuth2Client { #[ask(label = "Client ID", length = 0..=4096)] pub client_id: String, pub client_secret: Secret }
#[derive(Form)]
#[form(id = "oauth2", unreleased)]
pub enum OAuth2Properties {
    AuthorizationCode {
        client: OAuth2Client,
        #[ask(length = 0..=8192, matches = "^https?://")]
        auth_url: String,
        #[ask(length = 0..=8192, matches = "^https?://")]
        token_url: String,
        scopes: Vec<String>,
        #[ask(length = 0..=8192, matches = "^https?://")]
        redirect_uri: String,
        auth_style: AuthStyle,
    },
    ClientCredentials {
        client: OAuth2Client,
        #[ask(length = 0..=8192, matches = "^https?://")]
        token_url: String,
        scopes: Vec<String>,
        auth_style: AuthStyle,
    },
}
#[derive(Form)]
#[form(id = "signing_key", unreleased)]
pub struct SigningKey {
    /// The signing secret (HMAC key, webhook signing secret).
    #[ask(label = "Signing key")]
    pub key: Secret,
    /// Algorithm identifier (e.g. `hmac-sha256`, `sigv4`).
    #[ask(label = "Algorithm")]
    pub algorithm: String,
}
#[derive(Form)]
#[form(id = "shared_key", unreleased)]
pub struct SharedKey {
    /// The pre-shared symmetric key material.
    #[ask(label = "Pre-shared key")]
    pub key: Secret,
}
//#end
fn say<T: Rooted>(id: &str, d: Value) {
    match check(&T::edition().form, &Kinds::core(), d.into()) {
        Ok(v) => println!("{id:34} ok   {:?} aside {:?}", v.report.lines(), v.report.aside),
        Err(r) => println!("{id:34} NO   {:?} aside {:?}", r.lines(), r.aside),
    }
}
#[test]
fn shipped() {
    let k = Kinds::core();
    for e in [ApiConfig::edition(), DatabaseConfig::edition(), StatementInput::edition(), DateTimeInput::edition(), IfInput::edition(), SwitchInput::edition(), OAuth2Properties::edition(), SigningKey::edition(), SharedKey::edition()] { println!("lint {:?}", e.admit(&k)); }
    say::<ApiConfig>("api min", json!({"base_url": "https://x"}));
    say::<ApiConfig>("api null optional", json!({"base_url": "https://x", "user_agent": null}));
    say::<DatabaseConfig>("db min", json!({"host": "h", "database": "d"}));
    say::<DatabaseConfig>("db port 0", json!({"host": "h/x", "database": "", "port": 0, "statement_timeout_ms": 240001}));
    say::<StatementInput>("sql", json!({"sql": "select 1", "parameters": [1, null, {"a": 1}]}));
    say::<StatementInput>("sql params null", json!({"sql": "select 1", "parameters": null}));
    say::<DateTimeInput>("dt format", json!({"op": "format", "input": "2026-06-19T00:00:00Z", "format": ""}));
    say::<DateTimeInput>("dt format without format", json!({"op": "format", "input": "2026-06-19T00:00:00Z"}));
    say::<DateTimeInput>("dt parse format", json!({"op": "parse", "input": "x", "format": "%Y", "data": null}));
    say::<DateTimeInput>("dt add no amount", json!({"op": "add", "input": "x", "unit": "days"}));
    say::<DateTimeInput>("dt neg", json!({"op": "add", "input": "x", "unit": "days", "amount": -1}));
    say::<DateTimeInput>("dt diff", json!({"op": "diff", "from": "x", "to": "y", "unit": "days"}));
    say::<DateTimeInput>("dt data list", json!({"op": "diff", "from": "x", "to": "y", "unit": "days", "data": [1]}));
    say::<IfInput>("if stored today", json!({"data": {"status": "active"}, "condition": {"field": "status", "op": "eq", "value": "active"}}));
    say::<IfInput>("if respelled", json!({"data": {"status": "active"}, "condition": {"mode": "leaf", "value": {"field": "status", "op": "eq", "value": "active"}}}));
    say::<SwitchInput>("switch today", json!({"cases": [{"condition": {"all": [{"field": "a", "op": "truthy"}]}, "port": "a"}]}));
    say::<OAuth2Properties>("oauth2 today", json!({"client_credentials": {"client": {"client_id": "a", "client_secret": "S"}, "token_url": "https://t", "auth_style": "header"}}));
    say::<OAuth2Properties>("oauth2 respelled", json!({"mode": "client_credentials", "value": {"client": {"client_id": "a", "client_secret": "S"}, "token_url": "https://t", "auth_style": "header"}}));
    say::<SigningKey>("signing", json!({"key": "S", "algorithm": "sigv4"}));
    say::<SharedKey>("shared empty", json!({"key": ""}));
}
#[test] fn empties() { say::<StatementInput>("sql empty", json!({"sql": ""})); say::<ApiConfig>("base_url empty", json!({"base_url": ""})); say::<SharedKey>("shared empty", json!({"key": ""})); let mut s = json!([{"kind":"expression","path":"/parameters","text":"x"}]); let _ = s.take(); }
