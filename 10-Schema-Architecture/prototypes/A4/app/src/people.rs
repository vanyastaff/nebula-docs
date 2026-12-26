//! The two forms that a newcomer wrote in round 1 (`attack-people.md`), as they read now: 40 lines of hand-made kinds are gone.
pub mod cal {
use crate::rich::Google;
use form::{Date, Instant, Use, form};
#[form("gcal.create")]
pub struct CreateEvent {
    pub login: Use<Google>,
    pub calendar: String,
    pub summary: String,
    pub when: When,
    #[ask(unique_by(email))]
    pub attendees: Vec<Attendee>,
    #[ask(default = Repeat::Never)]
    pub repeat: Repeat,
    #[ask(default = Reminders::Default)]
    pub reminders: Reminders,
}
#[form]
pub enum When {
    Timed { at: Timed },
    AllDay { on: Days },
}
#[form(ordered(start, end))]
pub struct Timed { pub start: Instant, pub end: Instant, pub zone: Option<String> }
#[form(ordered(first, last))]
pub struct Days { pub first: Date, pub last: Date }
#[form]
pub struct Attendee { pub email: String, pub optional: bool }
#[form]
pub enum Day { Mo, Tu, We, Th, Fr, Sa, Su }
#[form]
pub enum Repeat { Never, Daily, Weekly { #[ask(items = 1..=7)] days: Vec<Day> }, Rule { text: String } }
#[form]
pub enum By { Email, Popup }
#[form]
pub struct Reminder { pub by: By, #[ask(range = 0..=40320)] pub minutes: u32 }
#[form]
pub enum Reminders { Default, Own { #[ask(items = 1..=5)] list: Vec<Reminder> } }
}
pub mod smtp {
use form::{Secret, form};
#[form]
pub enum Encryption { Plain, StartTls, Tls }
#[form(by(encryption: Encryption))]
pub enum Port {
    #[when(encryption is Encryption::Tls)]
    Tls { #[ask(default = 465)] port: u16 },
    #[when(encryption is Encryption::StartTls)]
    StartTls { #[ask(default = 587)] port: u16 },
    Plain { #[ask(default = 25)] port: u16 },
}
#[form]
pub enum Auth { None, Login { user: String, password: Secret } }
#[form("smtp")]
pub struct Smtp {
    pub host: String,
    #[ask(default = Encryption::StartTls)]
    pub encryption: Encryption,
    #[cases]
    pub port: Port,
    #[ask(default = Auth::None)]
    pub auth: Auth,
}
}
