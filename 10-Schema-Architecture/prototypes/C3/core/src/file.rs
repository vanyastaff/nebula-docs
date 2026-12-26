//! A file is one kind with two spellings, as in main: a link (`"https://.."`), or the bytes
//! themselves (`{"$type": "file", "name", "data"}` in base64, at most 512 KiB). What the check has in
//! its hands it measures itself; a link is judged by `fetched`, when the bytes are there.
use crate::{
    Absence, Args, Ask, Broken, Fault, Finding, Fit, Form, Kind, Limit, On, Patch, Rank, Say, Sees,
    Stop, Tree, Ty, only,
};
use serde_json::{Value, json};

pub const MAX_INLINE: u64 = 512 * 1024;
#[derive(Clone, Debug, PartialEq)]
pub struct File {
    /// Empty for a link that does not say one.
    pub name: String,
    /// What somebody states. The bytes say more.
    pub mime: Option<String>,
    pub body: Body,
}
#[derive(Clone, Debug, PartialEq)]
pub enum Body {
    Link(String),
    Inline(Vec<u8>),
}
impl File {
    pub fn link(url: &str) -> File {
        File {
            name: String::new(),
            mime: None,
            body: Body::Link(url.into()),
        }
    }
    pub fn inline(name: &str, bytes: &[u8]) -> File {
        File {
            name: name.into(),
            mime: None,
            body: Body::Inline(bytes.to_vec()),
        }
    }
    pub fn read(v: &Value) -> Result<File, Fault> {
        fn not<T>(why: &str) -> Result<T, Fault> {
            Err(Fault::new("not_a_file", json!({"why": why})))
        }
        let web = |s: &str| crate::words::fits("url", s);
        if let Some(url) = v.as_str() {
            return if web(url) { Ok(File::link(url)) } else { not("a link begins with http:// or https://") };
        }
        let Some(o) = v.as_object().filter(|o| o.get("$type") == Some(&json!("file"))) else {
            return not("a link, or an object with \"$type\": \"file\"");
        };
        if let Some(k) = o.keys().find(|k| !["$type", "name", "data", "url", "mime_type", "size"].contains(&k.as_str())) {
            return not(&format!("nobody reads `{k}`"));
        }
        let text = |k: &str| match o.get(k) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.clone())),
            Some(_) => not(&format!("`{k}` is a text")),
        };
        let (name, mime) = (text("name")?, text("mime_type")?);
        let bad = |n: &String| n.is_empty() || n.len() > 255 || n.contains(['/', '\\', '\0']) || n == "." || n == "..";
        if name.as_ref().is_some_and(bad) {
            return not("a name has 1 to 255 bytes and no `/`");
        }
        let (body, name) = match (text("data")?, text("url")?, name) {
            (None, Some(url), name) if web(&url) => (Body::Link(url), name.unwrap_or_default()),
            (Some(data), None, Some(name)) => {
                if data.len() as u64 > MAX_INLINE.div_ceil(3) * 4 {
                    return Err(Fault::new("file_too_large_here", json!({"max": MAX_INLINE})));
                }
                let Some(bytes) = unbase64(&data) else {
                    return not("`data` is base64");
                };
                if bytes.len() as u64 > MAX_INLINE {
                    return Err(Fault::new("file_too_large_here", json!({"max": MAX_INLINE})));
                }
                (Body::Inline(bytes), name)
            }
            _ => return not("either `name` and `data`, or `url`"),
        };
        if let (Some(said), Body::Inline(b)) = (o.get("size"), &body)
            && said.as_u64() != Some(b.len() as u64)
        {
            return Err(Fault::new("file_size_lies", json!({"said": said, "is": b.len()})));
        }
        Ok(File { name, mime, body })
    }
}
impl Ask for File {
    const TY: Ty = Ty::Named {
        id: "file",
        rev: 1,
        args: "{}",
        over: &Ty::Open,
    };
    const ABSENT: Absence = Absence::Must;
    fn take(v: Option<Tree>) -> Result<Self, Broken> {
        v.and_then(|t| File::read(&t.json()).ok())
            .ok_or(Broken::new("a file"))
    }
    fn tree(&self) -> Tree {
        let mut o = json!({"$type": "file"});
        if !self.name.is_empty() {
            o["name"] = json!(self.name)
        }
        if let Some(m) = &self.mime {
            o["mime_type"] = json!(m)
        }
        match &self.body {
            Body::Link(url) if o.as_object().is_some_and(|o| o.len() == 1) => return json!(url).into(),
            Body::Link(url) => o["url"] = json!(url),
            Body::Inline(b) => o["data"] = json!(base64(b)),
        }
        o.into()
    }
}
/// `#[ask(accept("image/*", ".pdf"), max_size = 5_000_000)]`.
pub const fn file(accept: &'static [&'static str], max: u64) -> Limit {
    Limit {
        id: "file",
        args: Args::File(accept, max),
    }
}

/// What begins how (the list is main's). Type, endings, first bytes.
type Begins = fn(&[u8]) -> bool;
const FORMATS: &[(&[&str], &[&str], Begins)] = &[
    (&["image/png"], &["png"], |b| b.starts_with(b"\x89PNG\r\n\x1a\n")),
    (&["image/jpeg", "image/jpg", "image/pjpeg"], &["jpg", "jpeg"], |b| b.starts_with(b"\xff\xd8\xff")),
    (&["image/gif"], &["gif"], |b| b.starts_with(b"GIF87a") || b.starts_with(b"GIF89a")),
    (&["image/webp"], &["webp"], |b| b.starts_with(b"RIFF") && b.get(8..12) == Some(b"WEBP")),
    (&["application/pdf"], &["pdf"], |b| b.windows(5).take(1024).any(|p| p == b"%PDF-")),
    (&["application/zip", "application/x-zip-compressed"], &["zip"], zip),
    (&["application/gzip", "application/x-gzip"], &["gz", "tgz"], |b| b.starts_with(b"\x1f\x8b")),
    (&["application/vnd.openxmlformats-officedocument.wordprocessingml.document"], &["docx"], office),
    (&["application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"], &["xlsx"], office),
    (&["application/vnd.openxmlformats-officedocument.presentationml.presentation"], &["pptx"], office),
];
fn zip(b: &[u8]) -> bool {
    b.starts_with(b"PK\x03\x04") || b.starts_with(b"PK\x05\x06")
}
fn office(b: &[u8]) -> bool {
    zip(b) || b.starts_with(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")
}
fn by_type(m: &str) -> Option<usize> {
    FORMATS.iter().position(|f| f.0.contains(&m))
}
fn by_name(name: &str) -> Option<usize> {
    let (stem, end) = name.rsplit_once('.')?;
    (!stem.is_empty()).then(|| FORMATS.iter().position(|f| f.1.contains(&end)))?
}
/// One word of `accept`: `*/*`, `.pdf`, `image/*`, `application/pdf`.
fn is_pattern(p: &str) -> bool {
    let name = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$&-^_.+".contains(&b));
    match (p.strip_prefix('.'), p.split_once('/')) {
        (Some(end), _) => name(end),
        (_, Some(("*", "*"))) => true,
        (_, Some((family, "*"))) => name(family),
        (_, Some((family, kind))) => name(family) && name(kind),
        _ => false,
    }
}
fn takes_type(p: &str, m: &str) -> bool {
    match (p.strip_prefix('.'), p.strip_suffix("/*")) {
        (Some(end), _) => by_type(m).is_some_and(|i| FORMATS[i].1.contains(&end)),
        (_, Some("*")) => true,
        (_, Some(family)) => m.split_once('/').is_some_and(|(f, _)| f == family),
        _ => p == m || by_type(p).is_some_and(|i| FORMATS[i].0.contains(&m)),
    }
}
/// The limits of a place against what is known. `bytes: None`: nobody has them yet.
pub fn judge(args: &Value, name: &str, mime: Option<&str>, bytes: Option<&[u8]>) -> Result<(), Fault> {
    if let (Some(max), Some(b)) = (args["max"].as_u64(), bytes)
        && b.len() as u64 > max
    {
        return Err(Fault::new("file_size", json!({"max": max, "is": b.len()})));
    }
    let Some(accept) = args["accept"].as_array() else {
        return Ok(());
    };
    let accept: Vec<String> = accept.iter().filter_map(|p| Some(p.as_str()?.to_lowercase())).collect();
    let refused = || Err(Fault::new("file_kind", json!({"accept": args["accept"]})));
    let name = name.to_lowercase();
    let said = mime
        .and_then(|m| m.split(';').next())
        .map(|m| m.trim().to_lowercase())
        .filter(|m| !m.is_empty() && m != "application/octet-stream");
    let Some(b) = bytes else {
        return match &said {
            Some(m) if !accept.iter().any(|p| p.starts_with('.') || takes_type(p, m)) => refused(),
            _ => Ok(()),
        };
    };
    let seen = || {
        let first = by_name(&name).into_iter().chain(0..FORMATS.len());
        first.into_iter().find(|i| FORMATS[*i].2(b)).map(|i| FORMATS[i].0[0].to_owned())
    };
    let is = said.or_else(seen).unwrap_or("application/octet-stream".into());
    let mut mislabelled = false;
    for p in &accept {
        // By its name or by its type; and then the bytes have to begin like that.
        let claims = if p == "*/*" {
            return Ok(());
        } else if p.starts_with('.') && name.len() > p.len() && name.ends_with(p.as_str()) {
            by_name(&name)
        } else if takes_type(p, &is) {
            by_type(&is)
        } else {
            continue;
        };
        if claims.is_none_or(|i| FORMATS[i].2(b)) {
            return Ok(());
        }
        mislabelled = true
    }
    if mislabelled {
        return Err(Fault::new("file_is_something_else", json!({"accept": args["accept"]})));
    }
    refused()
}
pub struct FileKind;
impl Kind for FileKind {
    fn id(&self) -> &'static str {
        "file"
    }
    fn rev(&self) -> u32 {
        1
    }
    fn accepts(&self, a: &Value, on: &On<'_>) -> Result<(), String> {
        only(a, &["accept", "max"])?;
        if !matches!(on.shape, crate::Shape::Open) {
            return Err("stands on open data".into());
        }
        let words = match &a["accept"] {
            Value::Null => true,
            Value::Array(l) => l.iter().all(|p| p.as_str().is_some_and(is_pattern)),
            _ => false,
        };
        if words && (a["max"].is_null() || a["max"].is_u64()) {
            Ok(())
        } else {
            Err("`accept` holds media types or endings, `max` is a number of bytes".into())
        }
    }
    fn check(&self, a: &Value, look: &Sees<'_>) -> Result<(), Stop> {
        let f = File::read(look.value()?)?;
        match &f.body {
            Body::Inline(b) => Ok(judge(a, &f.name, f.mime.as_deref(), Some(b))?),
            Body::Link(url) => {
                judge(a, &f.name, f.mime.as_deref(), None)?;
                if a["accept"].is_null() && a["max"].is_null() {
                    return Ok(());
                }
                Err(Stop::Perhaps(Fault::new("file_behind_a_link", json!({"url": url}))))
            }
        }
    }
    fn compare(&self, old: &Value, new: &Value) -> Fit {
        if new["max"]
            .as_u64()
            .is_some_and(|n| old["max"].as_u64().is_none_or(|o| o > n))
        {
            return Fit::Narrower(old.get("max").cloned());
        }
        let list = |v: &Value| -> Option<Vec<String>> {
            let all = v["accept"].as_array()?.iter();
            Some(all.filter_map(|t| Some(t.as_str()?.to_lowercase())).collect())
        };
        let family = |o: &str, n: &str| {
            o == n || n == "*/*" || n.strip_suffix('*').is_some_and(|f| o.starts_with(f))
        };
        match (list(old), list(new)) {
            (_, None) => Fit::Fits,
            (Some(o), Some(n)) => match o.iter().find(|o| !n.iter().any(|n| family(o, n))) {
                Some(o) => Fit::Narrower(Some(json!(o))),
                None => Fit::Fits,
            },
            _ => Fit::Narrower(None),
        }
    }
    fn json_schema(&self, _: &Value) -> Say {
        let inline = json!({"type": "object", "required": ["$type", "name", "data"], "properties": {
            "$type": {"const": "file"}, "name": {"type": "string", "maxLength": 255},
            "data": {"type": "string", "contentEncoding": "base64"}}});
        let link = json!({"type": "object", "required": ["$type", "url"], "properties": {
            "$type": {"const": "file"}, "url": {"type": "string", "format": "uri"}}});
        Say::Looser(
            json!({"anyOf": [{"type": "string", "format": "uri"}, inline, link]}),
            "what a file may be is said in words only",
        )
    }
    fn rank(&self, _: &Value) -> Option<Rank> {
        None
    }
    fn samples(&self) -> Vec<Value> {
        let f = |name: &str, bytes: &[u8]| File::inline(name, bytes).give();
        vec![
            json!("https://example.com/a.png"),
            f("a.png", b"\x89PNG\r\n\x1a\n"),
            f("a.pdf", b"%PDF-1.7"),
            f("a.png", b"no picture"),
            json!("/tmp/a.png"),
        ]
    }
}
/// What came from behind a link.
pub struct Fetched {
    pub mime: Option<String>,
    pub bytes: Vec<u8>,
}
/// Before the run: every link of a clean document against the limits of its place. `get` fetches.
pub fn fetched(form: &Form, doc: &Tree, get: &mut dyn FnMut(&str) -> Option<Fetched>) -> Vec<Finding> {
    let mut links = vec![];
    doc.walk("", &mut |path, t| {
        let at = crate::vault::place(form, doc, path).1;
        let check = at.and_then(|at| form.node(at).checks.iter().find(|c| c.id == "file"));
        if let Some(c) = check
            && let Ok(f) = File::read(&t.json())
            && let Body::Link(url) = f.body
        {
            links.push((path.to_owned(), c, url, f.name))
        }
    });
    let mut out = vec![];
    for (path, c, url, name) in links {
        let name = match name.is_empty() {
            true => url.split(['?', '#']).next().and_then(|u| u.rsplit('/').next()).unwrap_or_default().to_owned(),
            false => name,
        };
        let said = match get(&url) {
            Some(f) => judge(&c.args, &name, f.mime.as_deref(), Some(&f.bytes)).err(),
            None => Some(Fault::new("file_not_there", json!({"url": url}))),
        };
        out.extend(said.map(|f| Finding {
            path,
            code: f.code,
            params: f.params,
            only_if: None,
        }))
    }
    out
}
#[diagnostic::on_unimplemented(
    message = "`accept` and `max_size` stand on a `File`, not on a `{Self}`"
)]
pub trait IsFile {}
impl IsFile for File {}
impl IsFile for Option<File> {}
impl IsFile for Patch<File> {}
#[doc(hidden)]
pub fn is_file<T: IsFile>() {}

const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
pub fn base64(b: &[u8]) -> String {
    let mut out = String::new();
    for c in b.chunks(3) {
        let n = c.iter().fold(0u32, |n, b| n << 8 | u32::from(*b)) << (8 * (3 - c.len()));
        for i in 0..4 {
            out.push(if i <= c.len() { ABC[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' })
        }
    }
    out
}
/// Strict: padded, no spaces, no bits that say nothing.
fn unbase64(s: &str) -> Option<Vec<u8>> {
    let end = s.trim_end_matches('=');
    if s.len() % 4 != 0 || s.len() - end.len() > 2 {
        return None;
    }
    let mut out = Vec::with_capacity(end.len() * 3 / 4);
    for c in end.as_bytes().chunks(4) {
        let mut n = 0u32;
        for b in c {
            let v = match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => return None,
            };
            n = n << 6 | u32::from(v)
        }
        let bits = c.len() * 6;
        if bits % 8 == 6 || n & ((1 << (bits % 8)) - 1) != 0 {
            return None;
        }
        n <<= 24 - bits;
        out.extend(&n.to_be_bytes()[1..1 + bits / 8])
    }
    Some(out)
}
