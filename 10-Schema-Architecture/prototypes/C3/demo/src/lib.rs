//! The forms of the trial.
pub mod nine;
pub mod q1;
pub mod rich;
pub mod v1;
use nebula_form::serde_json::Value;
use nebula_form::{Component, Kinds, Patch, Secret, Use};
use nebula_form_derive::Form;
use std::collections::BTreeMap;
use std::time::Duration;

pub fn kinds() -> Kinds {
    Kinds::core().with(acme::IbanKind).with(acme::CronKind)
}
#[derive(Debug, Clone, PartialEq)]
pub struct Postgres;
/// The open connection: schema -> table -> columns with their kinds.
pub struct Database(pub BTreeMap<String, BTreeMap<String, Vec<(String, &'static str)>>>);
impl Component for Postgres {
    const KEY: &'static str = "postgres.database";
    type Live = Database;
}

pub mod t1 {
    use super::*;
    #[derive(Debug, Clone, PartialEq, Form)]
    #[form(keys = "UPPERCASE")]
    pub enum Method {
        Get,
        Post,
        Put,
        Patch,
        Delete,
        Head,
        Options,
    }
    #[derive(Debug, Clone, PartialEq, Form)]
    pub struct Parameter {
        pub name: String,
        pub value: String,
    }
    #[derive(Debug, Clone, PartialEq, Form)]
    pub enum Body {
        None,
        Json {
            json: Value,
        },
        Form {
            #[ask(look = key_value)]
            fields: Vec<Parameter>,
        },
        Text {
            #[ask(look = textarea)]
            text: String,
            #[ask(absent = "text/plain; charset=utf-8")]
            content_type: String,
        },
    }
    #[derive(Debug, Clone, PartialEq, Form)]
    #[form(id = "http.request", sealed = "forms/http.request.json")]
    pub struct RequestInput {
        #[ask(absent = Method::Get)]
        pub method: Method,
        /// Starts with / and is added to the base URL of the resource.
        #[ask(example = "/orders/42")]
        pub path: String,
        #[ask(look = key_value)]
        pub query: Vec<Parameter>,
        /// The credential comes from the resource and cannot be set here.
        #[ask(look = key_value, unique_by = name)]
        pub headers: Vec<Parameter>,
        #[ask(absent = Body::None)]
        pub body: Body,
        #[ask(example = "order-42")]
        pub idempotency_key: Option<String>,
        #[ask(label = "Return refusals", absent = false)]
        pub accept_rejections: bool,
        #[ask(label = "Attempts", absent = 3, limit = 1..=10)]
        pub max_attempts: u32,
    }
}

pub mod t3 {
    use super::*;
    #[derive(Debug, Clone, PartialEq, Form)]
    pub enum Hash {
        Sha256,
        Sha512,
    }
    #[derive(Debug, Clone, PartialEq, Form)]
    pub enum Auth {
        None,
        Basic {
            user: String,
            password: Secret,
        },
        Bearer {
            token: Secret,
        },
        Header {
            name: String,
            value: Secret,
        },
        Query {
            name: String,
            value: Secret,
        },
        Digest {
            user: String,
            password: Secret,
        },
        Hmac {
            key: Secret,
            #[ask(absent = Hash::Sha256)]
            hash: Hash,
        },
        ClientCert {
            cert: String,
            #[ask(look = textarea)]
            key: Secret,
        },
    }
    #[derive(Debug, Clone, PartialEq, Form)]
    #[form(id = "http.auth", unreleased)]
    pub struct AuthInput {
        #[ask(absent = Auth::None)]
        pub auth: Auth,
    }
}

pub mod t4 {
    use super::*;
    #[derive(Debug, Clone, PartialEq, Form)]
    pub enum Effort {
        Low,
        Medium,
        High,
    }
    #[derive(Debug, Clone, PartialEq, Form)]
    pub struct Message {
        pub role: String,
        pub text: String,
    }
    #[derive(Debug, Clone, PartialEq, Form)]
    pub struct Tool {
        pub name: String,
        pub schema: Value,
    }
    #[derive(Debug, Clone, PartialEq, Form)]
    pub struct Options {
        #[ask(must)]
        pub effort: Option<Effort>,
        #[ask(limit = 0.0..=2.0)]
        pub temperature: Option<f64>,
        pub max_tokens: Option<u32>,
    }
    #[derive(Debug, Clone, PartialEq, Form)]
    pub enum Answer {
        Text,
        Json { schema: Value },
    }
    #[derive(Debug, Clone, PartialEq, Form)]
    #[form(id = "llm.chat", unreleased)]
    pub struct Chat {
        pub model: String,
        pub messages: Vec<Message>,
        #[ask(unique_by = name)]
        pub tools: Vec<Tool>,
        #[ask(within(
            effort: when(model.matches("^o[0-9]")),
            temperature: when(!model.matches("^o[0-9]")),
        ))]
        pub options: Options,
        #[ask(absent = Answer::Text)]
        pub answer: Answer,
    }
}

pub mod t7 {
    use super::*;
    #[derive(Debug, Clone, PartialEq, Form)]
    pub enum Op {
        Eq,
        Less,
        Contains,
    }
    #[derive(Debug, Clone, PartialEq, Form)]
    pub enum Filter {
        All {
            of: Vec<Filter>,
        },
        Any {
            of: Vec<Filter>,
        },
        Not {
            of: Box<Filter>,
        },
        Test {
            column: String,
            op: Op,
            value: Value,
        },
    }
    #[derive(Debug, Clone, PartialEq, Form)]
    #[form(id = "db.filter", unreleased)]
    pub struct Query {
        pub filter: Filter,
    }
    // Two forms that contain each other: one side says `later`.
    #[derive(Debug, Clone, PartialEq, Form)]
    pub struct Block {
        pub title: String,
        #[ask(later)]
        pub links: Vec<Link>,
    }
    #[derive(Debug, Clone, PartialEq, Form)]
    pub struct Link {
        pub url: String,
        pub block: Option<Box<Block>>,
    }
    #[derive(Debug, Clone, PartialEq, Form)]
    #[form(id = "page", unreleased)]
    pub struct Page {
        pub top: Block,
    }
}

pub mod t8 {
    use super::*;
    #[derive(Debug, Clone, PartialEq, Form)]
    pub struct Job {
        pub image: String,
        pub env: BTreeMap<String, String>,
        #[ask(must, length = 1..=3)]
        pub ports: Vec<u16>,
    }
    /// A list as the whole input.
    #[derive(Debug, Clone, PartialEq, Form)]
    #[form(id = "ci.jobs", unreleased)]
    pub struct Jobs(pub Vec<Job>);
    /// T5: keep, clear or set.
    #[derive(Debug, Clone, PartialEq, Form)]
    #[form(id = "issue.update", unreleased)]
    pub struct IssueUpdate {
        pub number: u64,
        pub title: Patch<String>,
        pub assignee: Patch<String>,
    }
}

pub mod t10 {
    use super::*;
    #[derive(Debug, Clone, PartialEq, Form)]
    #[form(id = "postgres.pool", unreleased, rule(ordered(min, max)))]
    pub struct Pool {
        #[ask(absent = 0)]
        pub min: u32,
        #[ask(absent = 10, start = 20, limit = 1..=200)]
        pub max: u32,
        #[ask(absent = Duration::from_secs(30))]
        pub acquire: Duration,
    }
}

/// The mixed form, edition 2: a union, rows, a component, secrets, a stranger's kinds.
pub mod payout {
    use super::*;
    use acme::{Cron, Iban};
    #[derive(Debug, Clone, PartialEq, Form)]
    pub struct Message {
        #[ask(was = "/subject")]
        pub title: String,
        pub footer: Option<String>,
    }
    #[derive(Debug, Clone, PartialEq, Form)]
    pub enum Format {
        Text,
        Html,
        Template { name: String },
    }
    #[derive(Debug, Clone, PartialEq, Form)]
    pub enum Speed {
        #[ask(was = "standard")]
        Normal,
        Instant,
    }
    #[derive(Debug, Clone, PartialEq, Form)]
    pub struct Line {
        #[ask(was = "/iban")]
        pub account: Iban,
        #[ask(limit = 0.01..=1000000.0)]
        pub amount: f64,
        #[ask(absent = Speed::Normal)]
        pub speed: Speed,
        #[ask(when(speed == Speed::Instant), must)]
        pub reason: Option<String>,
    }
    #[derive(Debug, Clone, PartialEq, Form)]
    #[form(
        id = "acme.payout",
        sealed = "forms/acme.payout.json",
        dropped("/preview")
    )]
    pub struct Payout {
        pub db: Use<Postgres>,
        pub message: Message,
        #[ask(absent = Format::Text, was("/rich", false = Format::Text, true = Format::Html))]
        pub format: Format,
        #[ask(absent = 5, limit = 1..=10, was = "/retries")]
        pub attempts: u32,
        #[ask(unique_by = account, must, length = 1..=500)]
        pub lines: Vec<Line>,
        #[ask(absent = t3::Auth::None)]
        pub auth: t3::Auth,
        #[ask(look = "acme.cron_editor|text")]
        pub schedule: Option<Cron>,
    }
}

/// S17: a condition in a row that reads its own row, an outer record and a chosen alternative.
pub mod s17 {
    use super::*;
    #[derive(Debug, Clone, PartialEq, Form)]
    pub enum Target {
        Mail { to: String },
        Sms { phone: String },
    }
    #[derive(Debug, Clone, PartialEq, Form)]
    #[form(rule(exactly_one(net, gross)))]
    pub struct Item {
        pub sku: String,
        pub net: Option<f64>,
        pub gross: Option<f64>,
        #[ask(when(net.given() && sku != "free".to_owned()), must)]
        pub tax: Option<f64>,
        #[ask(must)]
        pub vat_id: Option<String>,
        #[ask(must)]
        pub subject: Option<String>,
    }
    #[derive(Debug, Clone, PartialEq, Form)]
    #[form(id = "s17", unreleased)]
    pub struct Order {
        #[ask(absent = false)]
        pub company: bool,
        pub target: Target,
        #[ask(within(
            vat_id: when(company == true),
            subject: when(matches!(target, Target::Mail { .. }) || company == true),
        ))]
        pub items: Vec<Item>,
    }
}
