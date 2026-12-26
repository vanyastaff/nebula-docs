//! Numbers that are exact, and the kinds that have an order: decimals, days, instants. Files and loaded records.
use crate::{node::{Defect, Node}, table::*};
use serde_json::{Map, Value};
use std::{cmp::Ordering, fmt};

/// `m` / 10^`e`, always in its shortest form. One order for whole numbers, fractions, days and instants.
#[derive(Clone, Copy)]
pub struct Dec { m: i128, e: u8 }
impl Dec {
    pub const MIN: Dec = Dec::int(i128::MIN);
    pub const MAX: Dec = Dec::int(i128::MAX);
    pub const fn int(m: i128) -> Dec { Dec { m, e: 0 } }
    pub const fn new(mut m: i128, mut e: u8) -> Dec { while e > 0 && m % 10 == 0 { m /= 10; e -= 1 } Dec { m, e } }
    /// -1, 0, 1. What does not fit after scaling is farther from zero than anything that fits.
    pub const fn order(a: Dec, b: Dec) -> i8 {
        let (mut x, mut y, mut i) = (a.m, b.m, a.e);
        while i < b.e { x = match x.checked_mul(10) { Some(v) => v, None => return if x > 0 { 1 } else { -1 } }; i += 1 }
        i = b.e;
        while i < a.e { y = match y.checked_mul(10) { Some(v) => v, None => return if y > 0 { -1 } else { 1 } }; i += 1 }
        if x < y { -1 } else if x > y { 1 } else { 0 }
    }
    /// `12.50`, `-3`, `1e-3`. `None`: no number, or more than 38 digits.
    pub fn parse(s: &str) -> Option<Dec> {
        let (body, exp) = match s.split_once(['e', 'E']) { Some((b, e)) => (b, e.parse::<i32>().ok()?), None => (s, 0) };
        let (neg, body) = body.strip_prefix('-').map_or((false, body), |b| (true, b));
        let (int, frac) = match body.split_once('.') { Some((_, "")) => return None, Some(p) => p, None => (body, "") };
        if int.is_empty() || !int.bytes().chain(frac.bytes()).all(|b| b.is_ascii_digit()) { return None }
        let mut m = 0i128;
        for d in int.bytes().chain(frac.bytes()) { m = m.checked_mul(10)?.checked_add(i128::from(d - b'0'))? }
        let mut e = i32::try_from(frac.len()).ok()? - exp;
        while e < 0 { m = m.checked_mul(10)?; e += 1 }
        while e > 38 { if m % 10 != 0 { return None } m /= 10; e -= 1 }
        Some(Dec::new(if neg { -m } else { m }, u8::try_from(e).ok()?))
    }
    /// The shortest text of a float is what the person typed: 0.1 is 0.1.
    pub fn of_f64(f: f64) -> Dec { Dec::parse(&format!("{f:e}")).unwrap_or(if f.abs() < 1.0 { Dec { m: if f < 0.0 { -1 } else { 1 }, e: 38 } } else if f < 0.0 { Dec::MIN } else { Dec::MAX }) }
    pub fn whole(self) -> Option<i128> { (self.e == 0).then_some(self.m) }
}
impl PartialEq for Dec { fn eq(&self, o: &Dec) -> bool { Dec::order(*self, *o) == 0 } }
impl Eq for Dec {}
impl PartialOrd for Dec { fn partial_cmp(&self, o: &Dec) -> Option<Ordering> { Some(self.cmp(o)) } }
impl Ord for Dec { fn cmp(&self, o: &Dec) -> Ordering { Dec::order(*self, *o).cmp(&0) } }
impl fmt::Display for Dec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.e == 0 { return write!(f, "{}", self.m) }
        let d = format!("{:0>w$}", self.m.unsigned_abs(), w = usize::from(self.e) + 1);
        let (a, b) = d.split_at(d.len() - usize::from(self.e));
        write!(f, "{}{a}.{b}", if self.m < 0 { "-" } else { "" })
    }
}
impl fmt::Debug for Dec { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{self}") } }

/// Days since 1970-01-01 of `2026-02-28`; a day that the calendar has not is `None`.
fn days(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' { return None }
    let n = |r: std::ops::Range<usize>| s.get(r).filter(|t| t.bytes().all(|b| b.is_ascii_digit())).and_then(|t| t.parse::<i64>().ok());
    let (y, m, d) = (n(0..4)?, n(5..7)?, n(8..10)?);
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let last = match m { 2 => 28 + i64::from(leap), 4 | 6 | 9 | 11 => 30, 1..=12 => 31, _ => return None };
    if !(1..=last).contains(&d) { return None }
    let y = if m <= 2 { y - 1 } else { y };
    let (era, moved) = (y.div_euclid(400), (m + 9) % 12);
    let yoe = y - era * 400;
    Some(era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + (153 * moved + 2) / 5 + d - 1 - 719_468)
}
/// Nanoseconds since 1970 of `2026-02-28T10:00:00.5+03:00`. The offset is required: without it a text is no instant.
fn nanos(s: &str) -> Option<i128> {
    let (day, rest) = (days(s.get(..10)?)?, s.get(10..)?.strip_prefix('T')?);
    let two = |t: &str, i: usize, max: i64| t.get(i..i + 2).filter(|t| t.bytes().all(|b| b.is_ascii_digit())).and_then(|t| t.parse::<i64>().ok()).filter(|n| *n <= max);
    let colon = |t: &str, i: usize| t.as_bytes().get(i) == Some(&b':');
    let (h, mi, sec) = (two(rest, 0, 23)?, two(rest, 3, 59)?, two(rest, 6, 59)?);
    if !colon(rest, 2) || !colon(rest, 5) { return None }
    let (mut rest, mut frac) = (rest.get(8..)?, 0i128);
    if let Some(f) = rest.strip_prefix('.') { let n = f.bytes().take_while(u8::is_ascii_digit).count(); if n == 0 || n > 9 { return None } frac = f[..n].parse::<i128>().ok()? * 10i128.pow(9 - u32::try_from(n).ok()?); rest = &f[n..] }
    let off = match rest.as_bytes().first()? { b'Z' if rest.len() == 1 => 0, c @ (b'+' | b'-') if rest.len() == 6 && colon(rest, 3) => (if *c == b'-' { -1 } else { 1 }) * (two(rest, 1, 23)? * 60 + two(rest, 4, 59)?), _ => return None };
    Some(i128::from(day * 86_400 + h * 3600 + mi * 60 + sec - off * 60) * 1_000_000_000 + frac)
}
macro_rules! ordered_text { ($($(#[$m:meta])* $t:ident, $id:literal, $unit:literal, $like:literal, $rank:expr;)*) => { $(
    $(#[$m])* #[derive(Debug, Clone)]
    pub struct $t { text: String, rank: Dec }
    impl $t { pub fn text(&self) -> &str { &self.text } pub fn rank(&self) -> Dec { self.rank } pub fn parse(s: &str) -> Option<$t> { let f: fn(&str) -> Option<Dec> = $rank; Some($t { text: s.into(), rank: f(s)? }) } }
    impl PartialEq for $t { fn eq(&self, o: &$t) -> bool { self.rank == o.rank } }
    impl PartialOrd for $t { fn partial_cmp(&self, o: &$t) -> Option<Ordering> { self.rank.partial_cmp(&o.rank) } }
    impl Form for $t {
        const KIND: Kind = Kind::Text; const NAME: &'static str = $id;
        const SHAPE: &'static Shape = &Shape::Named { id: Str::S($id), over: Ref::Const(&Shape::Text), unit: Str::S($unit), admit: Some(|n| match n { Node::Text(s) => $t::parse(s).map(|v| Some(v.rank)).ok_or(Refusal { code: Str::S($id), args: Lit::Text(Str::S($like)) }), _ => Ok(None) }) };
        fn take(n: Node) -> Result<Self, Defect> { $t::parse(&n.text()?).ok_or_else(|| Defect($id.into())) }
    }
    impl crate::Give for $t { fn give(&self) -> Value { self.text.clone().into() } }
)*
    /// The kinds of the core over text.
    pub(crate) static KINDS: &[(&str, Admit, &str)] = &[$(($id, match <$t as Form>::SHAPE { Shape::Named { admit: Some(a), .. } => *a, _ => panic!() }, $unit)),*]; } }
ordered_text! {
    /// An exact decimal, stored as text: `"12.50"`.
    Decimal, "decimal", "number", "12.50", Dec::parse;
    Date, "date", "day", "2026-02-28", |s| days(s).map(|d| Dec::int(d.into()));
    Instant, "instant", "instant", "2026-02-28T10:00:00+03:00", |s| nanos(s).map(Dec::int);
}

/// The largest file inside a document, in bytes. (FACTS C1; `MAX_INLINE_FILE_BYTES` of main.)
pub const MAX_INLINE: usize = 512 * 1024;
/// A file: a link, or a small one inside the document. One kind, two spellings, both as `main` stores them:
/// `"https://.."` or `{"$type": "file", "url": ..}`, and `{"$type": "file", "name": .., "data": <base64>}`.
#[derive(Debug, Clone, PartialEq)]
pub struct File { name: String, /** what the sender says; the content says more */ said: Option<String>, of: Stands, /** limits of the place that nobody could judge while it was a link */ later: Vec<(Str, Lit)> }
#[derive(Debug, Clone, PartialEq)]
enum Stands { Link(String), Inline(Vec<u8>) }
/// First bytes, type, endings. A type that is not here has no mark, and then name and word of the sender count.
const MARKS: &[(&[u8], &str, &[&str])] = &[(b"%PDF-", "application/pdf", &["pdf"]), (b"\x89PNG\r\n\x1a\n", "image/png", &["png"]), (b"\xff\xd8\xff", "image/jpeg", &["jpg", "jpeg"]), (b"GIF8", "image/gif", &["gif"]), (b"PK\x03\x04", "application/zip", &["zip"]), (b"\x1f\x8b", "application/gzip", &["gz"]), (b"MZ", "application/x-dosexec", &["exe", "dll"])];
impl File {
    pub fn inline(name: &str, bytes: Vec<u8>) -> File { File { name: name.into(), said: None, of: Stands::Inline(bytes), later: vec![] } }
    pub fn name(&self) -> &str { &self.name }
    pub fn url(&self) -> Option<&str> { match &self.of { Stands::Link(u) => Some(u), Stands::Inline(_) => None } }
    /// `None` while it is a link: the check asks nobody.
    pub fn bytes(&self) -> Option<&[u8]> { match &self.of { Stands::Inline(b) => Some(b), Stands::Link(_) => None } }
    /// The content behind the link has arrived: now the limits of the place are judged, by the same words that judge a file inside the document.
    pub fn fetched(self, bytes: Vec<u8>) -> Result<File, Vec<Refusal>> {
        let f = Node::File(File { of: Stands::Inline(bytes), ..self.clone() });
        let bad: Vec<Refusal> = self.later.iter().filter(|(id, arg)| !crate::words::CORE.iter().any(|w| *w.id == **id && matches!(&w.class, Class::Limit(l) if (l.test)(arg, &f) == Some(true)))).map(|(id, arg)| Refusal { code: id.clone(), args: arg.clone() }).collect();
        match f { Node::File(f) if bad.is_empty() => Ok(File { later: vec![], ..f }), _ => Err(bad) }
    }
    pub(crate) fn owes(&mut self, facts: &[Fact]) { if self.url().is_some() { self.later.extend(facts.iter().filter(|f| f.is_limit()).map(|f| (f.id().into(), f.arg.clone()))) } }
    /// `None`: a link, nobody knows. An ending (`.pdf`), a type, or `image/*`; what the first bytes deny is refused whatever the name says.
    pub(crate) fn is(&self, want: &str) -> Option<bool> {
        let b = self.bytes()?;
        let mark = MARKS.iter().find(|m| b.starts_with(m.0)).or_else(|| (b.starts_with(b"RIFF") && b.get(8..12) == Some(b"WEBP")).then_some(&(b"" as &[u8], "image/webp", &["webp"] as &[&str])));
        let end = self.name.rsplit_once('.').map_or(String::new(), |e| e.1.to_lowercase());
        let of_name = MARKS.iter().find(|m| m.2.contains(&end.as_str()));
        if let Some(e) = want.strip_prefix('.') { return Some(end == e.to_lowercase() && of_name.is_none_or(|n| mark.is_some_and(|m| m.1 == n.1))) }
        let fits = |t: &str| t == want || want.strip_suffix('*').is_some_and(|p| t.starts_with(p));
        Some(match mark { Some(m) => fits(m.1), None => !MARKS.iter().any(|m| m.1 == want) && self.said.as_deref().is_some_and(|t| fits(t) && !MARKS.iter().any(|m| m.1 == t)) })
    }
    pub(crate) fn read(v: &Value) -> Result<File, &'static str> {
        let (link, m) = match v { Value::String(u) => (Some(u.as_str()), Map::new()), Value::Object(m) if m.get("$type").is_some_and(|t| t == "file") => (m.get("url").and_then(Value::as_str), m.clone()), _ => return Err("wrong_file") };
        if m.iter().any(|(k, v)| match k.as_str() { "$type" => false, "name" | "mime_type" | "url" | "data" => !v.is_string(), "size" => !v.is_u64(), _ => true }) || m.contains_key("url") && m.contains_key("data") { return Err("wrong_file") }
        let text = |k: &str| m.get(k).and_then(Value::as_str);
        let of = if let Some(u) = link { if !is_url(u) { return Err("wrong_link") } Stands::Link(u.into()) } else {
            let data = text("data").ok_or("wrong_file")?;
            if data.len() / 4 * 3 > MAX_INLINE + 2 { return Err("file_too_large") }
            let b = base64(data).ok_or("wrong_file")?;
            if b.len() > MAX_INLINE { return Err("file_too_large") }
            if m.get("size").is_some_and(|s| s.as_u64() != Some(b.len() as u64)) { return Err("wrong_size") } // the sender's word is compared, never used
            Stands::Inline(b)
        };
        let last = |u: &str| u.split(['?', '#']).next().and_then(|u| u.splitn(4, '/').nth(3)).and_then(|p| p.rsplit('/').next()).filter(|s| !s.is_empty()).unwrap_or("file").to_owned();
        let name = text("name").map_or_else(|| link.map_or("file".into(), last), Into::into);
        if text("name").is_some() && (name.is_empty() || name.chars().count() > 255 || name == "." || name == ".." || name.chars().any(|c| matches!(c, '/' | '\\') || c.is_control())) { return Err("wrong_file") }
        Ok(File { name, said: text("mime_type").map(Into::into), of, later: vec![] })
    }
}
/// An absolute http or https address without spaces and control characters.
pub(crate) fn is_url(u: &str) -> bool {
    let low = u.get(..8).unwrap_or(u).to_lowercase();
    let Some(rest) = low.strip_prefix("https://").map(|_| &u[8..]).or_else(|| low.strip_prefix("http://").map(|_| &u[7..])) else { return false };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("").rsplit('@').next().unwrap_or("");
    let (host, port) = if host.starts_with('[') { host.split_once(']').map_or((host, ""), |(h, p)| (h, p.strip_prefix(':').unwrap_or(p))) } else { host.split_once(':').unwrap_or((host, "")) };
    !host.is_empty() && !u.chars().any(|c| c.is_whitespace() || c.is_control()) && !host.contains(['<', '>', '\\', '^', '|']) && (port.is_empty() || port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok())
}
const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
fn base64(s: &str) -> Option<Vec<u8>> {
    if s.len() % 4 != 0 { return None }
    let t = s.trim_end_matches('='); let pad = s.len() - t.len();
    if pad > 2 { return None }
    let (mut out, mut acc, mut n) = (Vec::with_capacity(t.len() / 4 * 3 + 2), 0u32, 0);
    for b in t.bytes() { let v = match b { b'A'..=b'Z' => b - b'A', b'a'..=b'z' => b - b'a' + 26, b'0'..=b'9' => b - b'0' + 52, b'+' => 62, b'/' => 63, _ => return None }; acc = acc << 6 | u32::from(v); n += 6; if n >= 8 { n -= 8; out.push((acc >> n) as u8); acc &= (1 << n) - 1 } }
    (acc == 0 && n < 6).then_some(out)
}
fn to_base64(b: &[u8]) -> String {
    b.chunks(3).flat_map(|c| { let n = u32::from(c[0]) << 16 | u32::from(*c.get(1).unwrap_or(&0)) << 8 | u32::from(*c.get(2).unwrap_or(&0)); (0..4).map(move |i| if i <= c.len() { B64[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' }) }).collect()
}
impl Form for File {
    const KIND: Kind = Kind::File; const SHAPE: &'static Shape = &Shape::File;
    fn take(n: Node) -> Result<Self, Defect> { match n { Node::File(f) => Ok(f), _ => Err(Defect("a file was expected".into())) } }
}
impl crate::Give for File {
    fn give(&self) -> Value { let mut o = serde_json::json!({"$type": "file", "name": self.name}); if let Some(t) = &self.said { o["mime_type"] = t.as_str().into() } match &self.of { Stands::Link(u) => o["url"] = u.as_str().into(), Stands::Inline(b) => { o["size"] = b.len().into(); o["data"] = to_base64(b).into() } } o }
}
/// The answers to questions that a source named at run time, and the shape they were given for.
#[derive(Debug, Clone, PartialEq)]
pub struct Loaded { pub of: Map<String, Value>, pub seen: String }
impl Form for Loaded {
    const KIND: Kind = Kind::Loaded; const SHAPE: &'static Shape = &Shape::Loaded;
    fn take(n: Node) -> Result<Self, Defect> { match n { Node::Loaded { of, waits: false, seen } => Ok(Loaded { of, seen }), _ => Err(Defect("loaded fields were expected".into())) } }
}
#[test]
fn days_instants_and_decimals_are_exact() {
    assert_eq!((days("1970-01-01"), days("2000-03-01"), days("2026-02-29"), days("2024-02-29")), (Some(0), Some(11017), None, Some(19782)));
    assert_eq!(nanos("2026-01-01T03:00:00+03:00"), nanos("2026-01-01T00:00:00Z")); assert_eq!(nanos("2026-01-01T00:00:00"), None); assert_eq!(nanos("1970-01-01T00:00:00.5Z"), Some(500_000_000));
    let d = |s| Dec::parse(s).unwrap();
    assert!(d("0.10") == d("0.1") && d("-0.5") < d("0") && d("1e-3") == d("0.001") && d("99999999999999999999999999999999999999") > d("0.00000000000000000000000000000000000001") && Dec::parse("1e40").is_none() && Dec::of_f64(1e300) == Dec::MAX);
    assert_eq!((d("-0.050").to_string(), Dec::of_f64(0.1).to_string(), d("120").to_string()), ("-0.05".into(), "0.1".into(), "120".into()));
}
#[test]
fn files_are_read_as_main_writes_them() {
    for b in [&b""[..], b"a", b"ab", b"abc", b"%PDF-1.7", &[0, 255, 254, 7]] { assert_eq!(base64(&to_base64(b)).as_deref(), Some(b)) }
    for bad in ["A", "AB", "AB=", "A===", "AB*=", "AB==CD==", "QR=="] { assert_eq!(base64(bad), None, "{bad}") }
    for (u, ok) in [("https://example.com/two.pdf", true), ("HTTP://a:80/x?y#z", true), ("https://[::1]:8080/a", true), ("https://u:p@h/a", true), ("ftp://a", false), ("https:///x", false), ("https://a b", false), ("/tmp/a", false), ("https://h:99999/", false)] { assert_eq!(is_url(u), ok, "{u}") }
}
