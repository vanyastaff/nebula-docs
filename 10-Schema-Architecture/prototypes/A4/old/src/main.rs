#![allow(dead_code)]
//! The forms as they were, only to print the first sections of `forms.lock`. In a plugin the release tool prints them from the build it releases.
use form::{Form, Secret, form, lock_text};
mod r1 {
    use super::*;
    #[form] pub enum Speed { Quick, Slow }
    #[form] pub struct Recipient { pub email: String, pub name: Option<String> }
    #[form] pub struct Notify {
        pub recipients: Vec<Recipient>, pub subject: String, pub verify: bool, #[ask(default = 3, range = 1..=100)] pub tries: u32, #[ask(default = Speed::Quick)] pub speed: Speed,
        pub token: Option<Secret>, pub sender: Option<String>, pub colour: Option<String>, #[ask(default = 30)] pub wait: u32, pub to: String, pub extra: Option<form::Json> }
}
mod r2 {
    use super::*;
    #[form] pub enum Speed { Fast, Slow }
    #[form] pub struct Recipient { pub address: String, pub name: Option<String> }
    #[form] pub struct Mail { pub subject: String }
    #[form] pub struct Notify {
        pub recipients: Vec<Recipient>, pub mail: Mail, pub verify: bool, #[ask(default = 3, range = 1..=100)] pub attempts: u32, #[ask(default = Speed::Fast)] pub speed: Speed,
        pub token: Option<Secret>, pub sender: Option<String>, #[ask(default = 30)] pub wait: u32, pub to: String, pub extra: Option<form::Json> }
}
mod payout {
    use super::*;
    use form::Use;
    #[form] pub enum Channel { Mail, Bank, Hook }
    #[form(by(channel: Channel))] pub enum Target { #[when(channel is Channel::Mail)] Mail { mail: String, copy: Vec<String> }, #[when(channel is Channel::Bank)] Bank { iban: String }, Hook { url: String, sign: Secret } }
    #[form] pub struct Receiver { pub id: String, pub channel: Channel, #[cases] pub target: Target }
    #[form] pub struct Payout { pub database: Use<app::forms::mixed::Database>, #[ask(literal)] pub sql: String, pub to: Vec<Receiver>, #[ask(default = app::forms::t3::Auth::None)] pub auth: app::forms::t3::Auth, pub when: Option<String>, pub labels: std::collections::BTreeMap<String, String>, pub limit: Option<u32> }
}
fn main() {
    println!("# Released forms, written by the release tool. path, kind, type, when absent, limits; between them a tab.");
    print!("{}\n{}\n{}\n{}\n{}\n{}", lock_text("orders.payout", 1, payout::Payout::SHAPE), lock_text("orders.notify", 1, r1::Notify::SHAPE), lock_text("orders.notify", 2, r2::Notify::SHAPE), lock_text("http.request", 1, app::forms::t1::RequestInput::SHAPE), lock_text("sheet.filter", 1, app::forms::t7::Filter::SHAPE), lock_text("core.datetime", 1, app::datetime::v1::DateTimeInput::SHAPE));
}
