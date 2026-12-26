//! An exact amount. It travels as a text, because a JSON number does not keep its digits.
use crate::{
    Absence, Args, Ask, Broken, Fault, Fit, Kind, Sees, Stop, Limit, On, Rank, Say, Tree, Ty, digits_key,
    stands,
};
use serde_json::{Value, json};
use std::cmp::Ordering;

#[derive(Clone, Debug)]
pub struct Decimal(String);
impl Decimal {
    pub fn new(s: &str) -> Option<Decimal> {
        digits_key(s).map(|_| Decimal(s.into()))
    }
    pub fn text(&self) -> &str {
        &self.0
    }
}
impl PartialEq for Decimal {
    fn eq(&self, o: &Decimal) -> bool {
        self.partial_cmp(o) == Some(Ordering::Equal)
    }
}
impl PartialOrd for Decimal {
    fn partial_cmp(&self, o: &Decimal) -> Option<Ordering> {
        digits_key(&self.0)?.partial_cmp(&digits_key(&o.0)?)
    }
}
impl Ask for Decimal {
    const TY: Ty = Ty::Named {
        id: "decimal",
        rev: 1,
        args: "{}",
        over: &Ty::Text,
    };
    const ABSENT: Absence = Absence::Must;
    fn take(v: Option<Tree>) -> Result<Self, Broken> {
        Decimal::new(&String::take(v)?).ok_or_else(|| Broken::new("a decimal"))
    }
    fn tree(&self) -> Tree {
        (json!(self.0)).into()
    }
}
fn key(v: &Value) -> Option<(i128, u128)> {
    digits_key(v.as_str()?)
}
pub struct DecimalKind;
impl Kind for DecimalKind {
    fn id(&self) -> &'static str {
        "decimal"
    }
    fn rev(&self) -> u32 {
        1
    }
    fn accepts(&self, args: &Value, on: &On<'_>) -> Result<(), String> {
        stands(args, &[], on, &["text"])
    }
    fn check(&self, _: &Value, look: &Sees<'_>) -> Result<(), Stop> {
        key(look.value()?)
            .map(drop)
            .ok_or_else(|| Fault::new("decimal", json!({"like": "12.50"})).into())
    }
    fn compare(&self, _: &Value, _: &Value) -> Fit {
        Fit::Fits
    }
    fn json_schema(&self, _: &Value) -> Say {
        Say::Exact(json!({"pattern": "^-?[0-9]{1,38}([.][0-9]{1,38})?$"}))
    }
    fn rank(&self, v: &Value) -> Option<Rank> {
        key(v).map(|key| Rank { of: "decimal", key })
    }
    fn samples(&self) -> Vec<Value> {
        [
            "12.50",
            "-0.1",
            "99999999999999999999.000000000000000001",
            "1e3",
            ".5",
            "",
        ]
        .map(|s| json!(s))
        .to_vec()
    }
}
/// `check(between("0.01", "1000000"))`: both ends are right answers.
pub const fn between(min: &'static str, max: &'static str) -> Limit {
    Limit {
        id: "between",
        args: Args::Between(min, max),
    }
}
pub struct Between;
impl Kind for Between {
    fn id(&self) -> &'static str {
        "between"
    }
    fn rev(&self) -> u32 {
        1
    }
    fn accepts(&self, a: &Value, on: &On<'_>) -> Result<(), String> {
        stands(a, &["min", "max"], on, &["text"])?;
        match (key(&a["min"]), key(&a["max"])) {
            (Some(min), Some(max)) if min <= max => Ok(()),
            _ => Err("`min` and `max` are decimals in order".into()),
        }
    }
    fn check(&self, a: &Value, look: &Sees<'_>) -> Result<(), Stop> {
        let v = look.value()?;
        match (key(&a["min"]), key(&a["max"]), key(v)) {
            (Some(min), Some(max), Some(n)) if min <= n && n <= max => Ok(()),
            // It stands on a decimal, whose own check has said so.
            (_, _, None) => Err(Fault::new("decimal", json!({"like": "12.50"})).into()),
            _ => Err(Fault::new("range", a.clone()).into()),
        }
    }
    fn compare(&self, old: &Value, new: &Value) -> Fit {
        match (
            key(&old["min"]) < key(&new["min"]),
            key(&old["max"]) > key(&new["max"]),
        ) {
            (true, _) => Fit::Narrower(Some(old["min"].clone())),
            (_, true) => Fit::Narrower(Some(old["max"].clone())),
            _ => Fit::Fits,
        }
    }
    fn json_schema(&self, _: &Value) -> Say {
        Say::Looser(
            json!({}),
            "JSON Schema has no limits for a decimal in a text",
        )
    }
    fn rank(&self, _: &Value) -> Option<Rank> {
        None
    }
    fn samples(&self) -> Vec<Value> {
        ["0", "0.01", "1", "1000000", "1000000.01", "x"]
            .map(|s| json!(s))
            .to_vec()
    }
}
