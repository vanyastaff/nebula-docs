//! Two small checks over a text: a known form of text, and its size in bytes.
use crate::kinds::*;
use serde_json::{Value, json};

/// `#[ask(format = url)]`: `url`, `email`, `uuid`, `time`, `int64`, `iso_duration`.
pub struct Format;
const KNOWN: &[(&str, &str, &str)] = &[
    ("url", "https://example.com", "uri"),
    ("email", "ann@example.com", "email"),
    ("uuid", "67e55044-10b1-426f-9247-bb680e5fe0c8", "uuid"),
    ("time", "09:30:00", "time"),
    ("int64", "9007199254740993", ""),
    ("iso_duration", "PT1H30M", "duration"),
];
/// The names that `format = ..` takes; the derive asks.
pub fn formats() -> Vec<&'static str> {
    KNOWN.iter().map(|k| k.0).collect()
}
pub(crate) fn fits(format: &str, s: &str) -> bool {
    let re = |re: &str| regex_of(re).is_ok_and(|re| re.is_match(s));
    match format {
        "url" => re(r"^https?://[^\s/?#@:]+(:[0-9]{1,5})?([/?#]\S*)?$"),
        "email" => re(r"^[^@\s]+@[^@\s.]+([.][^@\s.]+)+$"),
        "uuid" => re("^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$"),
        "time" => re("^([01][0-9]|2[0-3]):[0-5][0-9](:[0-5][0-9]([.][0-9]{1,9})?)?$"),
        "int64" => s.parse::<i64>().is_ok_and(|n| n.to_string() == s),
        "iso_duration" => {
            let parts = "^P([0-9]+W|([0-9]+Y)?([0-9]+M)?([0-9]+D)?(T([0-9]+H)?([0-9]+M)?([0-9]+([.][0-9]+)?S)?)?)$";
            s.len() > 2 && !s.ends_with('T') && re(parts)
        }
        _ => false,
    }
}
impl Kind for Format {
    fn id(&self) -> &'static str {
        "format"
    }
    fn rev(&self) -> u32 {
        1
    }
    fn accepts(&self, a: &Value, on: &On<'_>) -> Result<(), String> {
        stands(a, &["is"], on, &["text"])?;
        match KNOWN.iter().any(|k| a["is"] == k.0) {
            true => Ok(()),
            false => Err(format!("there is no format {}", a["is"])),
        }
    }
    fn check(&self, a: &Value, look: &Sees<'_>) -> Result<(), Stop> {
        let is = a["is"].as_str().unwrap_or_default();
        if look.value()?.as_str().is_some_and(|s| fits(is, s)) {
            return Ok(());
        }
        let like = KNOWN.iter().find(|k| k.0 == is).map(|k| k.1);
        Err(Fault::new("format", json!({"is": is, "like": like})).into())
    }
    fn compare(&self, old: &Value, new: &Value) -> Fit {
        if old == new { Fit::Fits } else { Fit::CannotSay }
    }
    fn json_schema(&self, a: &Value) -> Say {
        match KNOWN.iter().find(|k| a["is"] == k.0) {
            Some((_, _, "")) | None => Say::Looser(json!({}), "a whole number as a text"),
            Some((_, _, name)) => Say::Exact(json!({"format": name})),
        }
    }
    fn rank(&self, _: &Value) -> Option<Rank> {
        None
    }
    fn samples(&self) -> Vec<Value> {
        KNOWN.iter().map(|k| json!(k.1)).chain([json!("x")]).collect()
    }
}
/// `#[ask(max_bytes = 4096)]`: UTF-8 bytes of a text.
pub struct MaxBytes;
impl Kind for MaxBytes {
    fn id(&self) -> &'static str {
        "max_bytes"
    }
    fn rev(&self) -> u32 {
        1
    }
    fn accepts(&self, a: &Value, on: &On<'_>) -> Result<(), String> {
        stands(a, &["max"], on, &["text", "secret"])?;
        a["max"].is_u64().then_some(()).ok_or("`max` is a whole number".into())
    }
    fn check(&self, a: &Value, look: &Sees<'_>) -> Result<(), Stop> {
        let n = look.value()?.as_str().map_or(0, str::len) as u64;
        if a["max"].as_u64().is_some_and(|max| n > max) {
            return Err(Fault::new("max_bytes", a.clone()).into());
        }
        Ok(())
    }
    fn compare(&self, old: &Value, new: &Value) -> Fit {
        if old["max"].as_u64() <= new["max"].as_u64() { Fit::Fits } else { Fit::Narrower(None) }
    }
    fn json_schema(&self, _: &Value) -> Say {
        Say::Looser(json!({}), "JSON Schema counts characters, not bytes")
    }
    fn rank(&self, _: &Value) -> Option<Rank> {
        None
    }
    fn samples(&self) -> Vec<Value> {
        ["", "a", "\u{20ac}\u{20ac}"].map(|s| json!(s)).to_vec()
    }
}
