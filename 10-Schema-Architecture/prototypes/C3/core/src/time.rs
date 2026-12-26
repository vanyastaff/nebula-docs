//! A day (`2026-12-26`) and an instant (`2026-12-26T10:00:00+01:00`) over text. The order of two
//! instants is that of the time line, whatever their offsets are.
use crate::{Absence, Ask, Broken, Fault, Fit, Kind, Sees, Stop, On, Rank, Say, Tree, Ty, stands};
use chrono::{DateTime, Datelike, FixedOffset, NaiveDate};
use serde_json::{Value, json};

macro_rules! moment {
    ($kind:ident, $t:ty, $id:literal, $format:literal, $like:literal, $want:literal, $parse:expr, $key:expr, [$($s:literal),*]) => {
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
                let ok = look.value()?.as_str().and_then($parse);
                ok.map(drop).ok_or_else(|| Fault::new($id, json!({"like": $like})).into())
            }
            fn compare(&self, _: &Value, _: &Value) -> Fit {
                Fit::Fits
            }
            fn json_schema(&self, _: &Value) -> Say {
                Say::Exact(json!({"format": $format}))
            }
            fn rank(&self, v: &Value) -> Option<Rank> {
                let key: fn($t) -> i128 = $key;
                v.as_str().and_then($parse).map(|d| Rank { of: $id, key: (key(d), 0) })
            }
            fn samples(&self) -> Vec<Value> {
                vec![$(json!($s)),*]
            }
        }
        impl Ask for $t {
            const TY: Ty = Ty::Named { id: $id, rev: 1, args: "{}", over: &Ty::Text };
            const ABSENT: Absence = Absence::Must;
            fn take(v: Option<Tree>) -> Result<Self, Broken> {
                String::take(v)?.parse().map_err(|_| Broken::new($want))
            }
            fn tree(&self) -> Tree {
            (json!(self.format(if $id == "date" { "%Y-%m-%d" } else { "%Y-%m-%dT%H:%M:%S%.f%:z" }).to_string())).into()
        }
        }
    };
}
moment!(
    DateKind,
    NaiveDate,
    "date",
    "date",
    "2026-12-26",
    "a day",
    |s: &str| s.parse::<NaiveDate>().ok().filter(|_| s.len() == 10),
    |d| d.num_days_from_ce() as i128,
    ["2026-12-26", "2024-02-29", "2026-02-29", "26.12.2026"]
);
moment!(
    InstantKind,
    DateTime<FixedOffset>,
    "instant",
    "date-time",
    "2026-12-26T10:00:00Z",
    "an instant",
    |s: &str| DateTime::parse_from_rfc3339(s).ok(),
    |d| d.timestamp() as i128 * 1_000_000_000 + d.timestamp_subsec_nanos() as i128,
    [
        "2026-12-26T10:00:00Z",
        "2026-12-26T10:00:00.5+01:00",
        "2026-12-26",
        "2026-12-26T25:00:00Z"
    ]
);
