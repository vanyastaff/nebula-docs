//! The mixed form as it was in edition 1. In a real plugin this source is gone; here it makes the
//! first sealed edition (`cargo run -p demo --bin seal`).
use crate::{Postgres, t3};
use acme::Iban;
use nebula_form::Use;
use nebula_form_derive::Form;

#[derive(Debug, Clone, PartialEq, Form)]
pub enum Speed {
    Standard,
    Instant,
}
#[derive(Debug, Clone, PartialEq, Form)]
pub struct Line {
    pub iban: Iban,
    #[ask(limit = 0.01..=1000000.0)]
    pub amount: f64,
    #[ask(absent = Speed::Standard)]
    pub speed: Speed,
    #[ask(when(speed == Speed::Instant), must)]
    pub reason: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Form)]
#[form(id = "acme.payout", unreleased)]
pub struct Payout {
    pub db: Use<Postgres>,
    pub subject: String,
    #[ask(absent = false)]
    pub rich: bool,
    #[ask(absent = 3, limit = 1..=10)]
    pub retries: u32,
    #[ask(unique_by = iban, must, length = 1..=500)]
    pub lines: Vec<Line>,
    #[ask(absent = t3::Auth::None)]
    pub auth: t3::Auth,
    pub preview: Option<String>,
}
