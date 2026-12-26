#![allow(dead_code)]
//! The forms of the report that are not in `app/src` (`http.request` is `forms::t1`, `core.datetime` is `datetime`).
use form::{Draft, Env, Patch, Report, Secret, Vault, advice, check, check_with, form, lint, over};
use serde_json::{Value, json};
fn codes<T>(r: &Report<T>) -> Vec<(&str, &str)> { r.notes.iter().filter(|n| n.error).map(|n| (n.at.as_str(), n.code.as_str())).collect() }

#[form] #[derive(Debug, Clone, Copy, PartialEq)]
pub enum TlsMode { #[ask("Verify the server's certificate")] Verify, #[ask("Encrypt only, any certificate")] Encrypt, #[ask("Off, for a trusted network")] Off }
#[form("postgres.database", patch = DatabaseEdit)] #[derive(Debug)]
pub struct DatabaseConfig {
    #[ask(example = "db.example.com", pattern = r"^[^\s/@?#]+$")]
    pub host: String,
    #[ask(default = 5432, range = 1..)]
    pub port: u16,
    #[ask(example = "orders")]
    pub database: String,
    #[ask("TLS", default = TlsMode::Verify)]
    pub tls: TlsMode,
    /// For a server whose certificate is signed by a private authority.
    #[ask("Extra root certificates (PEM)", widget = "textarea")]
    pub extra_root_certificates_pem: Vec<String>,
    /// The server stops a longer statement, which then changed nothing.
    #[ask("Statement timeout (ms)", default = 30_000, range = 1..=240_000)]
    pub statement_timeout_ms: u64,
}

#[form] #[derive(Debug)]
pub enum AuthStyle { Header, PostBody }
#[form("oauth2")] #[derive(Debug)]
pub enum OAuth2 {
    #[ask(given_for(client_secret, auth_url, token_url, redirect_uri))]
    AuthorizationCode {
        client_id: String,
        client_secret: Secret,
        #[ask(format = "url")] auth_url: String,
        #[ask(format = "url")] token_url: String,
        #[ask(format = "url")] redirect_uri: String,
        scopes: Vec<String>,
        #[ask(default = AuthStyle::Header)] auth_style: AuthStyle,
    },
    #[ask(given_for(client_secret, token_url))]
    ClientCredentials {
        client_id: String,
        client_secret: Secret,
        #[ask(format = "url")] token_url: String,
        scopes: Vec<String>,
        #[ask(default = AuthStyle::Header)] auth_style: AuthStyle,
    },
}

#[form("issue.edit", at_least_one(title, body, labels))] #[derive(Debug)]
pub struct EditIssue {
    #[ask(range = 1..)]
    pub number: u32,
    #[ask(length = ..=80)]
    pub title: Patch<String>,
    pub body: Patch<String>,
    pub labels: Patch<Vec<String>>,
}

#[form] #[derive(Debug, Clone, Copy, PartialEq)]
pub enum Channel { Mail, Bank, Hook }
#[form(by(channel: Channel, strict: bool))] #[derive(Debug, PartialEq)]
pub enum Way {
    #[when(channel is Channel::Mail)] Mail { #[ask(format = "email")] address: String, copy: Vec<String> },
    #[when(channel is Channel::Bank && strict)] Checked { #[ask(pattern = "^[A-Z]{2}[0-9]{2}")] iban: String, owner: String },
    #[when(channel is Channel::Bank)] Bank { #[ask(pattern = "^[A-Z]{2}[0-9]{2}")] iban: String },
    Hook { #[ask(format = "url")] url: String },
}
#[form(by(strict: bool))] #[derive(Debug)]
pub struct Payee { pub id: String, pub channel: Channel, #[cases] pub way: Way }
#[form("payout.send")] #[derive(Debug)]
pub struct SendPayout { pub strict: bool, #[ask(items = 1.., unique_by(id), by(strict))] pub receivers: Vec<Payee> }

#[test]
fn six_forms_answer() {
    assert!([lint(DatabaseConfig::S), lint(OAuth2::S), lint(EditIssue::S), lint(SendPayout::S)].iter().all(Vec::is_empty) && advice(OAuth2::S).is_empty());
    assert_eq!(codes(&check::<DatabaseConfig>(Draft::new(json!({"host": "h/x", "database": "", "port": 0})))), [("/database", "required"), ("/host", "pattern"), ("/port", "range")]);
    // an update of a kept configuration: a draft comes out, and the whole form has the last word
    let kept = Draft::new(json!({"host": "db", "database": "d", "port": 6000})); let edit = Draft::new(json!({"port": {"mode": "clear"}, "host": {"mode": "set", "value": "db2"}}));
    assert!(check::<DatabaseEdit>(edit.clone()).valid.is_some()); assert_eq!(check::<DatabaseConfig>(over(&kept, &edit)).valid.unwrap().ready().unwrap().take().unwrap().port, 5432);
    // a kept client secret does not go to another server
    let r = check::<OAuth2>(Draft::new(json!({"mode": "client_credentials", "value": {"client_id": "a", "client_secret": "S", "token_url": "https://a"}}))); let mut v = Vault::default(); let mut d = r.draft.data.clone(); v.keep(r.secrets);
    d["value"]["token_url"] = json!("https://evil"); let mut e = Env::new(); e.vault = &v; assert_eq!(codes(&check_with::<OAuth2>(Draft::new(d), &e)), [("/value/client_secret", "secret_for_another")]);
    let r = check::<SendPayout>(Draft::new(json!({"strict": true, "receivers": [{"id": "1", "channel": "bank", "iban": "DE89370400440532013000"}, {"id": "1", "channel": "mail", "address": "x"}]})));
    assert_eq!(codes(&r), [("/receivers", "unique_by"), ("/receivers/0/owner", "required"), ("/receivers/1/address", "format")]);
    let _: Option<Value> = None;
}
trait S { const S: &'static form::Shape; }
impl<T: form::Form> S for T { const S: &'static form::Shape = T::SHAPE; }
