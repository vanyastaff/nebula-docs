//! The forms of the trial. No comments beyond the help texts, because they are counted.
use form::{Component, Patch, Secret, Use, form};
use serde_json::Value;
use std::collections::BTreeMap;

pub mod t1 {
    use super::*;
    #[form(uppercase)]
    #[derive(Debug, Clone, Copy, PartialEq)]
    pub enum HttpMethod { Get, Post, Put, Patch, Delete, Head, Options }
    #[form]
    #[derive(Debug, PartialEq)]
    pub struct Parameter {
        pub name: String,
        pub value: String,
    }
    #[form]
    #[derive(Debug, PartialEq)]
    pub enum Body {
        None,
        #[ask("JSON")]
        Json { #[ask("JSON")] json: Value },
        Form { #[ask(widget = "key_value")] fields: Vec<Parameter> },
        Text {
            #[ask(widget = "textarea")]
            text: String,
            #[ask(default = "text/plain; charset=utf-8", example = "application/xml")]
            content_type: String,
        },
    }
    #[form("http.request")]
    #[derive(Debug, PartialEq)]
    pub struct RequestInput {
        #[ask(default = HttpMethod::Get)]
        pub method: HttpMethod,
        /// Starts with / and is added to the base URL of the resource.
        #[ask(example = "/orders/42")]
        pub path: String,
        #[ask(widget = "key_value")]
        pub query: Vec<Parameter>,
        /// The credential comes from the resource and cannot be set here.
        #[ask(widget = "key_value", unique_by(name))]
        pub headers: Vec<Parameter>,
        #[ask(default = Body::None)]
        pub body: Body,
        /// For POST and PATCH, when the API supports the Idempotency-Key header.
        #[ask(example = "order-42")]
        pub idempotency_key: Option<String>,
        /// Pass on an answer such as 404 or 422 instead of failing.
        #[ask("Return refusals")]
        pub accept_rejections: bool,
        #[ask("Attempts", default = 3, range = 1..=10)]
        pub max_attempts: u32,
    }
}
pub mod t3 {
    use super::*;
    pub struct HttpSign;
    impl Component for HttpSign { const KEY: &'static str = "http.sign"; }
    #[form(uppercase)]
    #[derive(Debug, Clone, Copy, PartialEq)]
    pub enum Hash { Sha256, Sha512 }
    #[form]
    #[derive(Debug, Clone, Copy, PartialEq)]
    pub enum Place { Header, Query }
    #[form("http.auth")]
    #[derive(Debug)]
    pub enum Auth {
        None,
        Basic { user: String, password: Secret },
        Bearer { token: Secret },
        ApiKey {
            #[ask(default = Place::Header)]
            place: Place,
            name: String,
            key: Secret,
        },
        Digest { user: String, password: Secret },
        Hmac {
            #[ask(length = 16..)]
            key: Secret,
            #[ask(default = Hash::Sha256)]
            hash: Hash,
        },
        ClientCert {
            #[ask(widget = "textarea")]
            cert: String,
            #[ask(widget = "textarea")]
            key: Secret,
        },
        Login { login: Use<HttpSign> },
    }
}
pub mod t4 {
    use super::*;
    #[form]
    #[derive(Debug, PartialEq)]
    pub enum Effort { Low, Medium, High }
    #[form(by(model: String))]
    #[derive(Debug, PartialEq)]
    pub enum Tuning {
        #[when(model in ["o3", "o4-mini"])]
        Thinking {
            effort: Effort,
            #[ask(default = 4096, range = 1024..)]
            budget: u32,
        },
        Sampling { #[ask(default = 1, range = 0..=2)] temperature: u32 },
    }
    #[form]
    #[derive(Debug, PartialEq)]
    pub struct Tool {
        pub name: String,
        /// The JSON Schema of its input.
        pub input: Value,
    }
    #[form(by(model: String))]
    #[derive(Debug, PartialEq)]
    pub struct Options {
        #[ask(items = ..=4)]
        pub stop: Vec<String>,
        #[cases]
        pub tuning: Tuning,
        #[when(!matches(model, "^o1"))]
        #[ask(unique_by(name))]
        pub tools: Option<Vec<Tool>>,
        /// The JSON Schema of the answer.
        pub answer: Option<Value>,
    }
    #[form("llm.chat")]
    #[derive(Debug, PartialEq)]
    pub struct Chat {
        pub model: String,
        #[ask(widget = "textarea")]
        pub prompt: String,
        #[ask(by(model))]
        pub options: Options,
    }
}
pub mod t7 {
    use super::*;
    #[form("sheet.filter")]
    #[derive(Debug, PartialEq)]
    pub enum Filter {
        All { of: Vec<Filter> },
        Any { of: Vec<Filter> },
        Not { of: Box<Filter> },
        Is { field: String, value: Value },
    }
    /// Two forms that contain each other.
    #[form]
    #[derive(Debug, PartialEq)]
    pub struct Folder { pub name: String, pub files: Vec<File> }
    #[form]
    #[derive(Debug, PartialEq)]
    pub struct File { pub title: String, pub attached: Vec<Folder> }
}
pub mod t8 {
    use super::*;
    #[form]
    #[derive(Debug, PartialEq)]
    pub enum EnvValue { Plain { text: String }, Number { value: i64 } }
    pub type Environment = BTreeMap<String, EnvValue>;
    #[form]
    #[derive(Debug, PartialEq)]
    pub struct Line { pub sku: String, #[ask(range = 1..)] pub count: u32 }
    pub type Lines = Vec<Line>;
}
pub mod t10 {
    use super::*;
    #[form]
    #[derive(Debug, PartialEq)]
    pub enum Tls {
        #[ask("Verify the certificate")]
        Verify {
            #[ask("Extra root certificates (PEM)", widget = "textarea")]
            extra_roots: Vec<String>,
        },
        #[ask("Encrypt only, any certificate")]
        Encrypt,
        #[ask("Off, for a trusted network")]
        Off,
    }
    #[form("postgres.pool", ordered(min, max))]
    #[derive(Debug, PartialEq)]
    pub struct Pool {
        #[ask(default = 0)]
        pub min: u32,
        #[ask(default = 10, range = 1..=1000)]
        pub max: u32,
        #[ask("Wait (ms)", default = 30_000, range = 1..=240_000)]
        pub wait_ms: u64,
        #[ask(default = Tls::Verify)]
        pub tls: Tls,
    }
}
/// The mixed form: a union with secrets, list rows with their own computed case, a connection, a dictionary, a stranger's check and kind.
pub mod mixed {
    use super::*;
    pub struct Database;
    impl Component for Database { const KEY: &'static str = "postgres.database"; }
    #[form]
    #[derive(Debug, PartialEq)]
    pub enum Channel { Mail, Bank, #[was("hook")] Webhook }
    #[form(by(channel: Channel, strict: bool))]
    #[derive(Debug)]
    pub enum Target {
        #[when(channel is Channel::Mail)]
        Mail { #[was("mail")] address: String, copy: Vec<String> },
        #[when(channel is Channel::Bank && strict)]
        #[was(when(never))]
        Checked { #[ask(with(acme::iban_of("DE")))] #[was(beyond = ask)] iban: String },
        #[when(channel is Channel::Bank)]
        Bank { #[ask(with(acme::IBAN))] #[was(beyond = ask)] iban: String },
        Hook { url: String, #[ask("Signing key")] sign: Secret },
    }
    #[form(by(strict: bool))]
    #[derive(Debug)]
    pub struct Receiver {
        pub id: String,
        pub channel: Channel,
        #[cases]
        pub target: Target,
    }
    #[form("orders.payout", patch = PayoutEdit)]
    #[derive(Debug)]
    pub struct Payout {
        #[was("database")]
        pub db: Use<Database>,
        #[ask(literal, code = "sql", widget = "code")]
        pub sql: String,
        pub strict: bool,
        #[was("to")]
        #[was(beyond = ask)]
        #[ask(by(strict), unique_by(id), items = 1..=50)]
        pub receivers: Vec<Receiver>,
        #[ask(default = super::t3::Auth::None)]
        pub auth: super::t3::Auth,
        #[was(beyond = ask)]
        pub when: Option<acme::Cron>,
        pub labels: BTreeMap<String, String>,
        #[ask(start = 100)]
        pub limit: Option<u32>,
    }
    #[form(patch = IssueEdit, at_least_one(title, body))]
    #[derive(Debug)]
    pub struct Issue { pub title: String, pub body: Option<String> }
    pub type Edit = Patch<String>;
}
pub mod output {
    use super::*;
    #[form]
    #[derive(Debug)]
    pub struct Paging { #[ask(default = 1)] pub page: u32, #[ask(default = 50, range = 1..=100)] pub size: u32 }
    #[form]
    #[derive(Debug)]
    pub struct Search { pub text: String, #[flat] pub paging: Paging }
    #[form(output)]
    #[derive(Debug)]
    pub struct Contact { pub id: String, pub name: String, pub age: Option<u32> }
    #[form(open)]
    #[derive(Debug)]
    pub struct Webhook { pub event: String, #[rest] pub rest: form::JsonMap<String, Value> }
}
pub mod more {
    use super::*;
    /// T2
    #[form("postgres.query")]
    #[derive(Debug)]
    pub struct Query { pub db: Use<mixed::Database>, #[ask(literal, code = "sql")] pub sql: String, pub parameters: Vec<Value> }
    /// T5
    #[form("issue.update", at_least_one(title, body, labels))]
    #[derive(Debug)]
    pub struct UpdateIssue { pub number: u32, pub title: Patch<String>, pub body: Patch<String>, pub labels: Patch<Vec<String>> }
    /// T9
    #[form("schedule")]
    #[derive(Debug)]
    pub enum When { Every { #[ask(range = 1..=1440)] minutes: u32 }, Cron { text: acme::Cron, #[ask(start = "UTC")] zone: String }, #[ask("On dates")] Dates { #[ask(items = 1.., each(length = 10..=10))] on: Vec<String> } }
    /// T11
    #[form("oauth.app")]
    #[derive(Debug)]
    pub struct OAuthApp { pub client_id: String, pub client_secret: Secret, #[ask(widget = "textarea")] pub private_key: Option<Secret>, pub scopes: Vec<String> }
}
