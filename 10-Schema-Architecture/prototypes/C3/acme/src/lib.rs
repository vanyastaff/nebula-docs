//! A stranger's crate: an IBAN and a cron line. The core does not know them.
use nebula_form::serde_json::{Value, json};
use nebula_form::{Absence, Ask, Broken, Fault, Fit, Kind, On, Rank, Say, Sees, Stop, Tree, Ty, stands};

#[derive(Clone, Debug, PartialEq)]
pub struct Iban(pub String);
#[derive(Clone, Debug, PartialEq)]
pub struct Cron(pub String);

fn iban(s: &str) -> bool {
    let s: String = s.chars().filter(|c| *c != ' ').collect();
    if s.len() < 15 || !s.is_ascii() {
        return false;
    }
    let digits = s[4..].chars().chain(s[..4].chars()).map(|c| c.to_digit(36));
    let rest = digits.into_iter().try_fold(0u64, |n, d| {
        let d = d? as u64;
        Some((n * if d > 9 { 100 } else { 10 } + d) % 97)
    });
    rest == Some(1)
}
fn cron(s: &str) -> bool {
    let part = |p: &str| p.chars().all(|c| c.is_ascii_digit() || "*/,-".contains(c));
    s.split(' ').count() == 5 && s.split(' ').all(|p| !p.is_empty() && part(p))
}
macro_rules! text_kind {
    ($t:ident, $kind:ident, $id:literal, $ok:path, $like:literal, $why:literal, [$($s:literal),*]) => {
        pub struct $kind;
        impl Kind for $kind {
            fn id(&self) -> &'static str {
                $id
            }
            fn rev(&self) -> u32 {
                1
            }
            fn accepts(&self, args: &Value, on: &On<'_>) -> Result<(), String> {
                stands(args, &[], on, &["text"])
            }
            fn check(&self, _: &Value, look: &Sees<'_>) -> Result<(), Stop> {
                let ok = look.value()?.as_str().is_some_and($ok);
                if ok { Ok(()) } else { Err(Fault::new($id, json!({"like": $like})).into()) }
            }
            fn compare(&self, _: &Value, _: &Value) -> Fit {
                Fit::Fits
            }
            fn json_schema(&self, _: &Value) -> Say {
                Say::Looser(json!({"examples": [$like]}), $why)
            }
            fn rank(&self, _: &Value) -> Option<Rank> {
                None
            }
            fn samples(&self) -> Vec<Value> {
                vec![$(json!($s)),*]
            }
        }
        impl Ask for $t {
            const TY: Ty = Ty::Named { id: $id, rev: 1, args: "{}", over: &Ty::Text };
            const ABSENT: Absence = Absence::Must;
            fn take(v: Option<Tree>) -> Result<Self, Broken> {
                String::take(v).map($t)
            }
            fn tree(&self) -> Tree {
            (json!(self.0)).into()
        }
        }
    };
}
text_kind!(
    Iban,
    IbanKind,
    "acme.iban",
    iban,
    "DE89 3704 0044 0532 0130 00",
    "the checksum is not said",
    ["DE89370400440532013000", "DE00370400440532013000", "x"]
);
text_kind!(
    Cron,
    CronKind,
    "acme.cron",
    cron,
    "*/5 * * * *",
    "the ranges are not said",
    ["0 6 * * 1", "often"]
);
