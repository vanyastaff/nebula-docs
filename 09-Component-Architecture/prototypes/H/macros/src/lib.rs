//! The derives of B, on `proc_macro` alone. Each one writes the impls that a person could write by hand (`B.md` shows one in full).
//! A type is never looked at by its name: it is put back into the output with its own span, and the traits accept or refuse it there.
use proc_macro::{Delimiter, Group, Span, TokenStream, TokenTree as T};

struct Field { name: String, stored: String, ty: Vec<T>, docs: Vec<String>, options: Option<Vec<T>>, host: String, tuning: bool, on: bool, body: bool, id: bool, look: bool }
struct Input { name: String, is_enum: bool, docs: Vec<String>, http: Option<Vec<T>>, camel: bool, fields: Vec<Field>, variants: Vec<(String, String, Vec<Field>, bool)> }
type Attrs = Vec<(String, Vec<T>)>;

fn bad(t: &str) -> ! { panic!("{t}") }
fn text(t: &T) -> String { let s = t.to_string(); if let Some(r) = s.strip_prefix("r#\"").and_then(|s| s.strip_suffix("\"#")) { return r.into() } s.trim_matches('"').replace("\\\"", "\"").replace("\\'", "'") }
fn split(all: Vec<T>) -> Vec<Vec<T>> { // at commas that stand in no `<..>`
    let (mut out, mut now, mut deep, mut dash) = (vec![], vec![], 0, false);
    for t in all { if let T::Punct(p) = &t { match p.as_char() { '<' => deep += 1, '>' if !dash => deep -= 1, ',' if deep == 0 => { out.push(std::mem::take(&mut now)); continue } _ => {} } dash = p.as_char() == '-' } else { dash = false } now.push(t) }
    if !now.is_empty() { out.push(now) } out
}
fn attrs(it: &mut std::iter::Peekable<std::vec::IntoIter<T>>) -> Attrs {
    let mut out = vec![];
    while matches!(it.peek(), Some(T::Punct(p)) if p.as_char() == '#') { it.next(); let Some(T::Group(g)) = it.next() else { bad("an attribute expected") }; let mut a = g.stream().into_iter(); let name = a.next().map(|t| t.to_string()).unwrap_or_default();
        out.push((name.clone(), match a.next() { Some(T::Group(g)) => g.stream().into_iter().collect(), Some(_) if name == "doc" => a.collect(), _ => vec![] })) }
    while matches!(it.peek(), Some(T::Ident(i)) if i.to_string() == "pub") { it.next(); if matches!(it.peek(), Some(T::Group(g)) if g.delimiter() == Delimiter::Parenthesis) { it.next(); } } out
}
fn docs(a: &Attrs) -> Vec<String> { a.iter().filter(|a| a.0 == "doc").map(|a| a.1.iter().map(text).collect::<String>().trim().to_string()).collect() }
fn camel(s: &str) -> String { let mut out = String::new(); let mut up = false; for c in s.chars() { if c == '_' { up = true } else if up { out.extend(c.to_uppercase()); up = false } else { out.push(c) } } out }
fn fields(g: &Group, all_camel: bool) -> Vec<Field> {
    split(g.stream().into_iter().collect()).into_iter().map(|f| { let mut it = f.into_iter().peekable(); let a = attrs(&mut it); let name = it.next().map(|t| t.to_string()).unwrap_or_default(); it.next(); let raw = name.trim_start_matches("r#").to_string();
        let mut f = Field { stored: if all_camel { camel(&raw) } else { raw }, name, ty: it.collect(), docs: docs(&a), options: None, host: String::new(), tuning: false, on: false, body: false, id: false, look: false };
        for (k, v) in a { match k.as_str() { "on" => f.on = true, "body" => f.body = true, "id" => f.id = true, "look" => f.look = true, "form" => for part in split(v) { let what = part[0].to_string(); let val = part.get(2..).unwrap_or(&[]).to_vec(); match what.as_str() { "options" => f.options = Some(val), "host" => f.host = val.iter().map(text).collect(), "name" => f.stored = val.iter().map(text).collect(), "tuning" => f.tuning = true, w => bad(&format!("`{w}` is no setting of a field: options, host, name, tuning")) } }, _ => {} } } f }).collect()
}
fn read(input: TokenStream) -> Input {
    let mut it = input.into_iter().collect::<Vec<_>>().into_iter().peekable(); let a = attrs(&mut it); let is_enum = it.next().is_some_and(|t| t.to_string() == "enum"); let name = it.next().map(|t| t.to_string()).unwrap_or_default();
    let find = |k: &str| a.iter().find(|a| a.0 == k).map(|a| a.1.clone()); let camel = find("form").is_some_and(|f| f.iter().any(|t| t.to_string() == "camel"));
    let mut me = Input { name, is_enum, docs: docs(&a), http: find("http"), camel, fields: vec![], variants: vec![] };
    let Some(T::Group(g)) = it.next() else { bad("a struct with named fields or an enum expected; generics are not supported") };
    if is_enum { for v in split(g.stream().into_iter().collect()) { let mut it = v.into_iter().peekable(); attrs(&mut it); let n = it.next().map(|t| t.to_string()).unwrap_or_default(); let mut low = String::new(); for (i, c) in n.chars().enumerate() { if c.is_uppercase() && i > 0 { low.push('_') } low.extend(c.to_lowercase()) }
        let (f, tuple) = match it.next() { Some(T::Group(g)) if g.delimiter() == Delimiter::Brace => (fields(&g, false), false), Some(_) => (vec![], true), None => (vec![], false) }; me.variants.push((n, low, f, tuple)) } } else { me.fields = fields(&g, camel) }
    me
}
/// The template is text; `__T7` in it stands for the seventh type and gets the author's own tokens back, so that an error is shown at the field.
struct Out { code: String, types: Vec<Vec<T>> }
impl Out {
    fn ty(&mut self, t: &[T]) -> String { self.types.push(t.to_vec()); format!("__T{}", self.types.len() - 1) }
    fn done(self) -> TokenStream { let code: TokenStream = self.code.parse().unwrap_or_else(|e| bad(&format!("{e}: {}", self.code))); put(code, &self.types) }
    fn spots(&mut self, fields: &[Field]) -> String { fields.iter().map(|f| { let t = self.ty(&f.ty); let o = match &f.options { Some(o) => { let o = self.ty(o); format!("Some(::b::form::options::<{o}>())") } None => "None".into() };
        format!("::b::form::Spot {{ name: {:?}, about: {:?}, shape: <{t} as ::b::form::Field>::SHAPE, options: {o}, host: {:?}, tuning: {} }},", f.stored, f.docs.join(" "), f.host, f.tuning) }).collect() }
}
fn put(code: TokenStream, types: &[Vec<T>]) -> TokenStream { code.into_iter().flat_map(|t| match t {
    T::Ident(i) => { let s = i.to_string(); match s.strip_prefix("__T").and_then(|n| n.parse::<usize>().ok()) { Some(n) => types[n].clone(), None => vec![T::Ident(i)] } }
    T::Group(g) => { let mut n = Group::new(g.delimiter(), put(g.stream(), types)); n.set_span(Span::call_site()); vec![T::Group(n)] } t => vec![t] }).collect() }
fn takes(fields: &[Field], at: &str) -> String { fields.iter().map(|f| format!("{}: {at}.take({:?})?,", f.name, f.stored)).collect() }
/// `impl Field` and `impl Gated`: what a struct or a choice looks like, and how it is read.
fn field(me: &Input) -> Out {
    let n = &me.name; let mut o = Out { code: String::new(), types: vec![] };
    let (shape, body) = if me.is_enum {
        let arms = me.variants.iter().map(|(v, low, f, _)| format!("{{ let s = &[{}]; ::b::form::Spot {{ name: {low:?}, about: \"\", shape: ::b::form::Shape::Group(s), options: None, host: \"\", tuning: false }} }},", { let _ = v; o.spots(f) })).collect::<String>();
        let reads = me.variants.iter().map(|(v, low, f, _)| format!("{low:?} => {{ #[allow(unused_mut)] let mut at = value.group()?; let it = (|| Ok(Self::{v} {{ {} }}))().map_err(|e| ::b::Fault::At(format!(\"/{low}\"), Box::new(e)))?; at.done()?; Ok(it) }}", takes(f, "at"))).collect::<String>();
        (format!("::b::form::Shape::Choice(&[{arms}])"), format!("let (name, value) = at.variant()?; match name.as_str() {{ {reads} _ => Err(::b::Fault::bad(format!(\"no variant `{{name}}`\"))) }}"))
    } else { (format!("::b::form::Shape::Group(&[{}])", o.spots(&me.fields)), format!("#[allow(unused_mut)] let mut at = at.group()?; let it = Self {{ {} }}; at.done()?; Ok(it)", takes(&me.fields, "at"))) };
    o.code = format!("impl ::b::form::Field for {n} {{ const SHAPE: ::b::form::Shape = {shape}; fn read(at: ::b::form::Filled) -> ::std::result::Result<Self, ::b::Fault> {{ {body} }} }} impl ::b::gate::Gated for {n} {{ const CHECKED: bool = true; }}"); o
}
/// A form that a person fills in. The doc comment is its name (first line) and its text; the doc comment of a field is its label. A field `May<W>` is the right to send one `W`; with `#[on]` on the connection the form is its own request.
#[proc_macro_derive(Form, attributes(form, on))]
pub fn form(input: TokenStream) -> TokenStream {
    let me = read(input); let n = &me.name; let mut o = field(&me); let own = if me.fields.iter().any(|f| f.on) { format!("const OWN: Option<&'static ::b::gate::Sent> = Some(&::b::gate::Sent::of::<{n}>());") } else { String::new() }; let mut d = me.docs.iter().filter(|d| !d.is_empty());
    let (name, about) = (d.next().cloned().unwrap_or_default(), d.cloned().collect::<Vec<_>>().join(" "));
    o.code += &format!("impl ::b::form::Form for {n} {{ const METADATA: ::b::form::ComponentMetadata = ::b::form::ComponentMetadata {{ name: {name:?}, about: {about:?} }}; {own} }} const _: () = <{n} as ::b::form::Field>::SHAPE.check();"); o.done()
}
/// `#[id]` on one field or more makes it an `Event`: one run for each different id.
/// Plain data: an answer, an event, a mark, a ticket. No need and no secret can stand in it. `#[form(camel)]` for services that write `nextPageToken`.
#[proc_macro_derive(Data, attributes(form, id))]
pub fn data(input: TokenStream) -> TokenStream {
    let me = read(input); let n = &me.name; let mut o = field(&me); if me.is_enum { bad("`Data` is for a struct") } let _ = me.camel;
    let w = me.fields.iter().map(|f| format!("({:?}, ::b::form::Data::write(&self.{})),", f.stored, f.name)).collect::<String>(); let c = me.fields.iter().map(|f| format!("{0}: self.{0}.clone(),", f.name)).collect::<String>();
    o.code += &format!("impl ::b::form::Data for {n} {{ fn write(&self) -> ::b::json::Json {{ ::b::json::Json::obj([{w}]) }} }} impl ::core::clone::Clone for {n} {{ fn clone(&self) -> Self {{ Self {{ {c} }} }} }}");
    let id: Vec<&Field> = me.fields.iter().filter(|f| f.id).collect(); if !id.is_empty() { o.code += &format!("impl ::b::kind::Event for {n} {{ fn id(&self) -> String {{ format!({:?}, {}) }} }}", vec!["{}"; id.len()].join("@"), id.iter().map(|f| format!("self.{},", f.name)).collect::<String>()) } o.done()
}
/// What a connection gives to others: every field has to be `Gated` too, so a raw client does not compile.
#[proc_macro_derive(Gated)]
pub fn gated(input: TokenStream) -> TokenStream {
    let me = read(input); let mut o = Out { code: String::new(), types: vec![] }; let f = me.fields.iter().map(|f| format!("field::<{}>();", o.ty(&f.ty))).collect::<String>(); let all = me.fields.iter().map(|f| format!(" && <{} as ::b::gate::Gated>::CHECKED", o.ty(&f.ty))).collect::<String>();
    o.code = format!("impl ::b::gate::Gated for {} {{ const CHECKED: bool = true{all}; }} const _: () = {{ const fn field<T: ::b::gate::Gated>() {{}} {f} }};", me.name); o.done()
}
/// The exits of a `Pick`. An enum: one variant, one port. A struct: one field `Option<T>`, one port, and all that are `Some` fire.
#[proc_macro_derive(Ports)]
pub fn ports(input: TokenStream) -> TokenStream {
    let me = read(input); if !me.is_enum {
        let mut o = Out { code: String::new(), types: vec![] }; let names = me.fields.iter().map(|f| format!("{:?},", f.stored)).collect::<String>(); let fires = me.fields.iter().map(|f| { let t = o.ty(&f.ty); format!("{{ let v: {t} = self.{}; if let ::core::option::Option::Some(v) = v {{ all.push(({:?}, ::b::form::Data::write(&v))) }} }}", f.name, f.stored) }).collect::<String>();
        o.code = format!("impl ::b::kind::Ports for {} {{ const NAMES: &'static [&'static str] = &[{names}]; fn out(self) -> ::std::vec::Vec<(&'static str, ::b::json::Json)> {{ let mut all = ::std::vec::Vec::new(); {fires} all }} }}", me.name); return o.done() }
    let names = me.variants.iter().map(|v| format!("{:?},", v.1)).collect::<String>(); let arms = me.variants.iter().map(|v| if v.3 { format!("Self::{}(v) => vec![({:?}, ::b::form::Data::write(&v))],", v.0, v.1) } else { format!("Self::{} => vec![({:?}, ::b::json::Json::Null)],", v.0, v.1) }).collect::<String>();
    format!("impl ::b::kind::Ports for {} {{ const NAMES: &'static [&'static str] = &[{names}]; fn out(self) -> ::std::vec::Vec<(&'static str, ::b::json::Json)> {{ match self {{ {arms} }} }} }}", me.name).parse().unwrap()
}
/// `#[http(POST "/a/{b}", keyed = "id", gives = T)]`: one request as a type. Fields in the path go there, the rest is the body, `#[on]` is the connection and goes nowhere, `#[look]` is only for `found` and `shows`.
/// `found = "/a/{key}"`: where to ask after a lost answer; `shows = "/state={state}"`: what has to stand there.
#[proc_macro_derive(Write, attributes(http, on, body, look, form))]
pub fn write(input: TokenStream) -> TokenStream {
    let me = read(input); let Some(h) = me.http.clone() else { bad("say what it sends: `#[http(POST \"/path/{field}\", keyed)]`") }; let mut o = Out { code: String::new(), types: vec![] };
    let mut parts = split(h).into_iter(); let first = parts.next().unwrap_or_default(); let [verb, path] = &first[..] else { bad("a verb and a path expected: `POST \"/path\"`") }; let (verb, path) = (verb.to_string(), text(path)); if !["POST", "PUT", "PATCH", "DELETE"].contains(&verb.as_str()) { bad("only POST, PUT, PATCH and DELETE change something; ask with `Get::to(..)`") }
    let (mut does, mut key_in, mut found, mut shows, mut gives) = (String::new(), String::new(), None, None, "::b::json::Json".to_string());
    for p in parts { let val = p.get(2..).unwrap_or(&[]).to_vec(); match p[0].to_string().as_str() { "keyed" => { does = "Keyed".into(); key_in = val.iter().map(text).collect() } "same" => does = "Same".into(), "never" => does = "Never".into(), "claims" => does = "Claims".into(), "found" => found = Some(val.iter().map(text).collect::<String>()), "shows" => shows = Some(val.iter().map(text).collect::<String>()), "gives" => gives = o.ty(&val), w => bad(&format!("`{w}` is unknown: keyed, same, never, claims, found = \"/path/{{key}}\", shows = \"/place={{field}}\", gives = T")) } }
    if shows.is_some() && found.is_none() { bad("`shows` speaks of the answer of `found = \"/path\"`, and there is none") }
    if does.is_empty() { bad("what does this service do with a second attempt? `keyed` (knows a key), `same` (changes nothing more), `never` (is a second effect), or `claims` (it only looks)") }
    let mut used = vec![]; let fill = |path: &str, used: &mut Vec<String>| { let (mut fmt, mut args, mut rest) = (String::new(), String::new(), path);
        while let Some((a, b)) = rest.split_once('{') { let (n, b) = b.split_once('}').unwrap_or_else(|| bad("`}` is missing in the path")); fmt += a; rest = b; if n == "key" { fmt += "{key}"; continue }
            let raw = n.strip_prefix('+'); let n = raw.unwrap_or(n); let f = me.fields.iter().find(|f| f.name.trim_start_matches("r#") == n).unwrap_or_else(|| bad(&format!("the path speaks of `{n}`, and there is no such field"))); used.push(n.to_string()); fmt += if raw.is_some() { "{+}" } else { "{}" }; args += &format!(".at(&self.{})", f.name) } fmt += rest; format!("::b::http::Path::from({fmt:?}){args}") };
    let at = fill(&path, &mut used); let mut asked = vec![]; let found = found.map_or(String::new(), |p| format!(".found_at({})", fill(&p, &mut asked))); // what `found` names goes into the body all the same, unless it is `#[look]`
    let shows = shows.map_or(String::new(), |s| { let (at, is) = s.split_once('=').unwrap_or_else(|| bad("`shows = \"/place/in/the/answer={field}\"` expected")); let is = match is.strip_prefix('{').and_then(|s| s.strip_suffix('}')) { Some(n) => { if !me.fields.iter().any(|f| f.name.trim_start_matches("r#") == n) { bad(&format!("`shows` speaks of `{n}`, and there is no such field")) } let f = me.fields.iter().find(|f| f.name.trim_start_matches("r#") == n).map_or(n, |f| &f.name); format!("&self.{f}") } None => format!("{is:?}") }; format!(".shows({at:?}, {is})") });
    let left: Vec<&Field> = me.fields.iter().filter(|f| !f.on && !f.look && !used.iter().any(|u| f.name.trim_start_matches("r#") == u)).collect(); let body = match (left.iter().find(|f| f.body), left.is_empty()) { (Some(f), _) => format!("::b::http::Body::body(&self.{})", f.name), (_, true) => "::b::json::Json::Null".into(), _ => format!("::b::http::fields([{}])", left.iter().map(|f| format!("({:?}, ::b::http::Body::body(&self.{})),", f.stored, f.name)).collect::<String>()) };
    let asks: Vec<&Field> = me.fields.iter().filter(|f| !f.on).collect(); let asks = asks.iter().map(|f| { let t = o.ty(&f.ty); format!("::b::form::Spot {{ name: {:?}, about: \"\", shape: <{t} as ::b::form::Field>::SHAPE, options: None, host: \"\", tuning: false }},", f.stored) }).collect::<String>();
    let whole = me.fields.iter().find(|f| f.on).map_or(String::new(), |f| { let t = o.ty(&f.ty); format!("impl ::b::gate::Whole for {} {{ type On = {t}; fn on(&self) -> &Self::On {{ &self.{} }} }}", me.name, f.name) });
    o.code = format!("impl ::b::gate::Write for {n} {{ const NAME: &'static str = {n:?}; const LINE: &'static str = {:?}; const ASKS: ::b::form::Shape = ::b::form::Shape::Group(&[{asks}]); const BY_HAND: bool = false; type Op = ::b::http::Request<::b::gate::{does}>; type Out = {gives}; fn op(&self) -> Self::Op {{ ::b::http::Request::new({verb:?}, {at}, {body}).key_in({key_in:?}){found}{shows} }} }} {whole}", format!("{verb} {path}"), n = me.name); o.done()
}

/// What a component is, in one place. On a form that is its own request it needs no body. On an `impl` block it reads `run` and the later phases, and puts each into its trait:
/// `look` of a job, `one` of a batch, `accept` of a hook, `page`, `trade` and `renew` of a consent, `close` of a scope, `check`, `reset` and `revoke` of what lives. Other functions stay as they are.
/// The kind and every associated type come out of the signatures. Arguments after `cx` are rights to send: `create: May<CreateRelease>`.
#[proc_macro_attribute]
pub fn component(args: TokenStream, item: TokenStream) -> TokenStream {
    let mut o = Out { code: String::new(), types: vec![] }; let mut args = split(args.into_iter().collect()).into_iter();
    let key = args.next().filter(|k| matches!(&k[..], [T::Literal(_)])).unwrap_or_else(|| bad("say its key: `#[component(\"stripe.charge\")]`")).iter().map(text).collect::<String>();
    let (mut own, mut hook, mut consent) = (format!("const KEY: &'static str = {key:?};"), String::new(), None);
    for a in args { let name = a[0].to_string(); let list = match a.get(1) { Some(T::Group(g)) if a.len() == 2 => Some(g.stream().into_iter().collect::<Vec<_>>()), _ => None }; let val = list.unwrap_or_else(|| a.get(2..).unwrap_or(&[]).to_vec()); let v = o.ty(&val);
        match name.as_str() { "version" => own += &format!("const VERSION: u32 = {v};"), "was" => own += &format!("const WAS: &'static [&'static str] = &[{v}];"), "upgrades" => own += &format!("const UPGRADES: &'static [::b::upgrade::Upgrade] = {v};"),
            "offers" => own += &format!("const OFFERS: &'static [::b::ability::Offer<::b::kind::LiveOf<Self>>] = ::b::offers![{v}];"), "opens_login" => own += &format!("const OPENS_LOGIN: &'static str = {v};"),
            "pace" => own += &format!("const PACE: ::b::kind::Pace = {v};"), "oauth2" => consent = Some(v), "proof" => hook += &format!("const PROOF: ::b::kind::Proof = {v};"), "paste" => hook += &format!("const PASTE: &'static str = {v};"), w => bad(&format!("`{w}` is no setting of a component: version, was(..), upgrades, offers(..), pace, opens_login, oauth2, proof, paste")) } }
    let mut it = item.clone().into_iter().collect::<Vec<_>>().into_iter().peekable(); attrs(&mut it); let word = it.next().map(|t| t.to_string()).unwrap_or_default(); let n = it.next().map(|t| t.to_string()).unwrap_or_default();
    if word != "impl" { o.code = format!("impl ::b::kind::Component for {n} {{ {own} type Gives = <Self as ::b::gate::Write>::Out; async fn run(self, cx: ::b::kind::Cx<Self>) -> ::b::Result<Self::Gives> {{ cx.send_form(self).await }} }}"); let mut all = item; all.extend(o.done()); return all }
    let Some(T::Group(g)) = it.next() else { bad("`#[component(..)]` stands on `impl Name { .. }`, without a trait") };
    let mut it = g.stream().into_iter().peekable(); let (mut rest, mut sends): (Vec<T>, Vec<(String, Vec<T>)>) = (vec![], vec![]); let mut parts: Vec<(&str, String)> = vec![]; let mut same = String::new(); let mut has_run = false;
    while it.peek().is_some() {
        let mut head: Vec<T> = vec![]; let mut name = String::new(); // everything up to the arguments
        while let Some(t) = it.next() { let is_fn = t.to_string() == "fn"; let ends = matches!(&t, T::Punct(p) if p.as_char() == ';'); head.push(t); if is_fn { if let Some(t) = it.next() { name = t.to_string(); head.push(t) } break } if ends { break } }
        if name.is_empty() { rest.extend(head); continue }
        let mut sig: Vec<T> = vec![]; let mut body = None; for t in it.by_ref() { if let T::Group(g) = &t && g.delimiter() == Delimiter::Brace { body = Some(t); break } sig.push(t) } let Some(body) = body else { bad("a function without a body") };
        let (fixed, place) = match name.as_str() { "run" => (2, "Component"), "look" => (3, "Job"), "one" => (3, "PerItem"), "accept" => (4, "Hook"), "next" => (3, "Listens"), "stored" => (2, "Listens"), "secret" => (1, "Hook"), "page" => (2, "Consent"), "trade" => (4, "Consent"), "renew" => (3, "Consent"), "revoke" => (3, "Revokes"), "check" => (2, "Checks"), "reset" => (2, "Resets"), "close" => (3, "Ends"), _ => { rest.extend(head); rest.extend(sig); rest.push(body); continue } };
        let Some(T::Group(g)) = sig.first() else { bad("a component is not generic") }; let mut list = split(g.stream().into_iter().collect()); let with_cx = !matches!(name.as_str(), "secret" | "page" | "check" | "reset" | "close" | "stored");
        let cx_of = if name == "run" { "::b::kind::Cx<Self>" } else { "&::b::gate::Ops<Self>" }; if with_cx && list.len() + 1 == fixed { list.push(format!("_: {cx_of}").parse::<TokenStream>().unwrap().into_iter().collect()) } if list.len() < fixed { bad(&format!("`{name}` takes {fixed} arguments, and rights to send after them")) }
        let typed = |a: &[T]| { let c = a.iter().position(|t| matches!(t, T::Punct(p) if p.as_char() == ':')).unwrap_or(a.len()); (a[..c].to_vec(), a.get(c + 1..).unwrap_or(&[]).to_vec()) };
        let (mut first, mut last) = (String::new(), String::new()); if list.len() > fixed && !with_cx { bad(&format!("`{name}` only looks: it gets no right to send")) }
        for right in list.drain(fixed..) { let (r, t) = typed(&right); let word = r.last().map(|t| t.to_string()).unwrap_or_default(); let ty = o.ty(&t); let stored = word.trim_start_matches("r#").to_string(); let r = o.ty(&r); first += &format!("let {r}: {ty} = __cx.may({stored:?});");
            match sends.iter().find(|s| s.0 == stored) { Some(s) => { let before = o.ty(&s.1.clone()); same += &format!("const _: fn({before}) -> {ty} = |it| it;") } None => sends.push((stored, t)) } }
        if with_cx { let (p, t) = typed(&list[fixed - 1]); let (p, t) = (o.ty(&p), o.ty(&t)); first += &format!("let {p} = __cx;"); list.truncate(fixed - 1); last = format!("__cx: {t}") }
        let list = list.iter().map(|a| format!("{},", o.ty(a))).collect::<String>() + &last; let arrow = sig.get(3..).unwrap_or(&[]).to_vec(); let T::Group(inner) = &body else { bad("a function without a body") }; let inside = inner.stream().into_iter().collect::<Vec<_>>(); let (head, ret, body) = (o.ty(&head), o.ty(&arrow), o.ty(&inside));
        let of = |n: usize| -> Vec<T> { let (_, t) = typed(&split(g.stream().into_iter().collect())[n]); t }; let bare = |t: Vec<T>| if matches!(t.first(), Some(T::Punct(p)) if p.as_char() == '&') { t[1 + usize::from(t.get(1).is_some_and(|t| t.to_string() == "mut"))..].to_vec() } else { t };
        let gave = { let at = arrow.first().map_or_else(Span::call_site, T::span); let near = format!("<{ret} as ::b::kind::Promised>::Of").parse::<TokenStream>().unwrap_or_default().into_iter().map(|mut t| { if !t.to_string().starts_with("__T") { t.set_span(Span::call_site().located_at(at)) } t }).collect::<Vec<_>>(); let near = put(near.into_iter().collect(), &o.types).into_iter().collect::<Vec<_>>(); o.ty(&near) }; let (place, types) = match name.as_str() { "run" => { has_run = true; (place.to_string(), format!("type Gives = {gave};")) } "look" => { let t = o.ty(&bare(of(1))); (place.into(), format!("type Ticket = {t}; type Out = <{gave} as ::b::kind::Promised>::Of;")) }
            "one" => { let t = o.ty(&of(1)); (place.into(), format!("type Item = {t}; type Out = {gave};")) } "accept" => { let t = o.ty(&bare(of(1))); (place.into(), format!("{hook} type Sub = {t}; type Event = <{gave} as ::b::kind::Promised>::Of;")) } "next" => { let t = o.ty(&bare(of(1))); (place.into(), format!("type Line = {t}; type Event = <{gave} as ::b::kind::Brings>::Event; type Mark = <{gave} as ::b::kind::Brings>::Mark;")) } "trade" => (place.into(), format!("type Tokens = {gave};")),
            "reset" => { let t = o.ty(&bare(of(0))); (format!("Resets<{t}>"), String::new()) } "close" => { let t = o.ty(&of(0)); (format!("Ends<<{t} as ::core::ops::Deref>::Target>"), String::new()) } _ => (place.to_string(), String::new()) };
        let code = format!("{types} {head}({list}) -> {ret} {{ {first} {body} }}"); let place: &str = Box::leak(place.into_boxed_str());
        match parts.iter_mut().find(|p| p.0 == place) { Some(p) => p.1 += &code, None => parts.push((place, code)) }
    }
    if let Some(at) = consent { // the three functions that are the same at every OAuth provider
        let r = "::b::Result<::b::http::OAuthTokens>"; let right = "let __t: ::b::gate::May<::b::http::TokenRequest> = __cx.may(\"token\");"; sends.push(("token".into(), "::b::gate::May<::b::http::TokenRequest>".parse::<TokenStream>().unwrap().into_iter().collect()));
        parts.push(("Consent", format!("type Tokens = ::b::http::OAuthTokens; fn page(&self, back_to: &str) -> String {{ {at}.page(&self.client_id, back_to) }}
            async fn trade(self, code: ::b::form::Secret, back_to: &str, __cx: &::b::gate::Ops<Self>) -> {r} {{ {right} {at}.trade(__t, &self.client_id, &self.client_secret, code, back_to, __cx).await }}
            async fn renew(self, old: ::b::http::OAuthTokens, __cx: &::b::gate::Ops<Self>) -> {r} {{ {right} {at}.renew(__t, &self.client_id, &self.client_secret, old, __cx).await }}")));
    }
    if parts.iter().any(|p| p.0 == "Hook") && !hook.contains("PROOF") { bad("`accept` reads letters from outside, so say how a letter shows that it is genuine: `#[component(\"github.push\", proof = Proof::hmac(\"X-Hub-Signature-256\"))]`") }
    if !has_run { bad("a component needs `async fn run(self, cx: Cx<Self>) -> Result<..>`") }
    let sends = sends.iter().map(|(n, t)| { let t = o.ty(t); format!("{{ let s = <{t} as ::b::form::Field>::SHAPE; assert!(::core::matches!(s, ::b::form::Shape::May(_)), \"what stands after `cx` is a right to send: `create: May<CreateRelease>`\"); ::b::form::Spot {{ name: {n:?}, about: \"\", shape: s, options: None, host: \"\", tuning: false }} }},") }).collect::<String>();
    let all = parts.iter().map(|(p, code)| if *p == "Component" { format!("impl ::b::kind::Component for {n} {{ {own} const SENDS: &'static [::b::form::Spot] = &[{sends}]; {code} }}") } else { format!("impl ::b::kind::{p} for {n} {{ {code} }}") }).collect::<String>();
    let rest = if rest.is_empty() { String::new() } else { let r = o.ty(&rest); format!("impl {n} {{ {r} }}") }; o.code = format!("{all} {same} {rest}"); o.done()
}
