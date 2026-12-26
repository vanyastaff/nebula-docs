//! S1: the form as it is now. Releases 1 and 2 are in `forms.lock`.
use form::{Secret, form};
#[form]
#[derive(Debug, PartialEq)]
pub enum Speed { #[was("quick")] Fast, Slow }
#[form]
#[derive(Debug, PartialEq)]
pub struct Recipient { #[was("email")] pub address: String, pub name: Option<String> }
#[form]
#[derive(Debug, PartialEq)]
pub enum Format { Plain, Html }
#[form]
#[derive(Debug, PartialEq)]
pub struct Mail {
    #[was("/subject")] pub subject: String,
    #[was(absent = Format::Plain)] pub format: Format,
}
#[form]
#[derive(Debug, PartialEq)]
pub enum Tls { Verify { roots: Vec<String> }, Off }
#[form("orders.notify", gone("colour"))]
#[derive(Debug, PartialEq)]
pub struct Notify {
    pub recipients: Vec<Recipient>,
    pub mail: Mail,
    #[was("verify", true => Tls::Verify, false => Tls::Off)]
    pub tls: Tls,
    #[was("tries")]
    #[was(beyond = nearest)]
    #[ask(default = 5, range = 1..=10)]
    pub attempts: u32,
    #[ask(default = Speed::Slow)]
    pub speed: Speed,
    pub token: Option<Secret>,
    /// Was called `to` until release 2.
    #[was("to")]
    pub channel: String,
    /// The old name, with another meaning.
    #[was(absent = ask)]
    pub to: u32,
    #[was(absent = "robot")]
    pub sender: String,
    #[ask(default = 60)]
    pub wait: u32,
    pub extra: Option<form::Json>,
}
