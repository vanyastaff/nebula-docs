//! The nine forms that main ships, as an author writes them here. The JSON of a record is main's; an
//! enum says `mode` and `value`.
use nebula_form::serde_json::Value;
use nebula_form::*;
use nebula_form_derive::Form;
use std::collections::BTreeMap;
type Object = BTreeMap<String, Value>;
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
#[derive(Form)]
#[form(id = "postgres.query", unreleased)]
pub struct StatementInput {
    /// One statement. Write $1, $2 and so on for values and list them below.
    #[ask(label = "SQL", fixed, look = textarea, example = "SELECT id, total FROM orders WHERE customer = $1")]
    pub sql: String,
    /// Values of $1, $2 and so on, in this order. They are sent apart from the SQL.
    pub parameters: Vec<Value>,
}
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
    /// `""` is a format: it gives `""`. With `parse` it is reserved and may be left out.
    #[ask(when(op == Op::Format || op == Op::Parse), must(op == Op::Format), empty)]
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
