//! A kind of the core in one file: `Duration` over text (`30s`, `250ms`).
use crate::{Absence, Ask, Broken, Fault, Fit, Kind, Sees, Stop, On, Rank, Say, Tree, Ty, stands};
use serde_json::{Value, json};
use std::time::Duration;

fn parse(v: &Value) -> Option<Duration> {
    let s = v.as_str()?;
    if let Some(n) = s.strip_suffix("ms") {
        return n.parse().ok().map(Duration::from_millis);
    }
    s.strip_suffix('s')?.parse().ok().map(Duration::from_secs)
}
pub struct DurationKind;
impl Kind for DurationKind {
    fn id(&self) -> &'static str {
        "duration"
    }
    fn rev(&self) -> u32 {
        1
    }
    fn accepts(&self, args: &Value, on: &On<'_>) -> Result<(), String> {
        stands(args, &[], on, &["text"])
    }
    fn check(&self, _: &Value, look: &Sees<'_>) -> Result<(), Stop> {
        parse(look.value()?)
            .map(drop)
            .ok_or_else(|| Fault::new("duration", json!({"like": "30s"})).into())
    }
    fn compare(&self, _: &Value, _: &Value) -> Fit {
        Fit::Fits
    }
    fn json_schema(&self, _: &Value) -> Say {
        Say::Exact(json!({"pattern": "^[0-9]+(ms|s)$"}))
    }
    fn rank(&self, v: &Value) -> Option<Rank> {
        parse(v).map(|d| Rank {
            of: "span",
            key: (d.as_nanos() as i128, 0),
        })
    }
    fn samples(&self) -> Vec<Value> {
        ["30s", "5ms", "x"].map(|s| json!(s)).to_vec()
    }
}
impl Ask for Duration {
    const TY: Ty = Ty::Named {
        id: "duration",
        rev: 1,
        args: "{}",
        over: &Ty::Text,
    };
    const ABSENT: Absence = Absence::Must;
    fn take(v: Option<Tree>) -> Result<Self, Broken> {
        parse(&Value::String(String::take(v)?)).ok_or_else(|| Broken::new("a duration"))
    }
    fn tree(&self) -> Tree {
        (match self.as_millis() {
            ms if ms % 1000 == 0 => json!(format!("{}s", ms / 1000)),
            ms => json!(format!("{ms}ms")),
        })
        .into()
    }
}
