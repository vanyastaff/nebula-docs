//! The real macros, on `proc_macro` alone. They copy the author's tokens and never look inside a type: what an argument or a
//! result *is* gets decided by traits (`Arg`, `Reply`), so an alias works and an error points at the author's own words.
use proc_macro::{Delimiter, Group, Ident, Literal, TokenStream, TokenTree as T};

type Res<X> = Result<X, (String, T)>;
struct Param { name: Ident, whole: TokenStream, ty: TokenStream, options: Option<TokenStream>, doc: String, show: TokenStream, stored: String, rules: TokenStream }
struct Fun { key: Option<TokenStream>, doc: String, is_async: bool, vis: TokenStream, name: Ident, own: bool, params: Vec<Param>, ret: TokenStream, body: Group }

fn fail((why, at): (String, T)) -> TokenStream {
    let mut msg = T::Literal(Literal::string(&why)); msg.set_span(at.span());
    let mut g = Group::new(Delimiter::Parenthesis, msg.into()); g.set_span(at.span());
    let mut out: TokenStream = "::core::compile_error!".parse().unwrap(); out.extend([T::Group(g)]);
    out.extend(";".parse::<TokenStream>().unwrap()); out
}
/// Parses a template and puts the author's tokens in place of `__NAMES`.
fn fill(template: &str, subs: &[(&str, TokenStream)]) -> TokenStream {
    fn go(ts: TokenStream, subs: &[(&str, TokenStream)]) -> TokenStream {
        ts.into_iter().flat_map(|t| match t {
            T::Group(g) => { let mut n = Group::new(g.delimiter(), go(g.stream(), subs)); n.set_span(g.span()); TokenStream::from(T::Group(n)) }
            T::Ident(i) => { let s = i.to_string(); subs.iter().find(|(n, _)| *n == s).map_or_else(|| T::Ident(i).into(), |(_, t)| t.clone()) }
            t => t.into() }).collect()
    }
    go(template.parse().unwrap(), subs)
}
/// The same, but the generated words get the place of the author's words, so that an error about them points there.
fn fill_at(template: &str, subs: &[(&str, TokenStream)], at: &TokenStream) -> TokenStream {
    fn paint(ts: TokenStream, s: proc_macro::Span) -> TokenStream { ts.into_iter().map(|t| match t { T::Group(g) => { let mut n = Group::new(g.delimiter(), paint(g.stream(), s)); n.set_span(s); T::Group(n) } mut t => { t.set_span(s); t } }).collect() }
    let place = at.clone().into_iter().next().map_or_else(proc_macro::Span::call_site, |t| t.span());
    fn go(ts: TokenStream, subs: &[(&str, TokenStream)]) -> TokenStream { ts.into_iter().flat_map(|t| match t { T::Group(g) => { let mut n = Group::new(g.delimiter(), go(g.stream(), subs)); n.set_span(g.span()); TokenStream::from(T::Group(n)) }
        T::Ident(i) => { let s = i.to_string(); subs.iter().find(|(n, _)| *n == s).map_or_else(|| T::Ident(i).into(), |(_, t)| t.clone()) } t => t.into() }).collect() }
    go(paint(template.parse().unwrap(), place), subs)
}
fn is(t: Option<&T>, c: char) -> bool { matches!(t, Some(T::Punct(p)) if p.as_char() == c) }
fn word(t: Option<&T>, w: &str) -> bool { matches!(t, Some(T::Ident(i)) if i.to_string() == w) }
fn text(s: &str) -> TokenStream { T::Literal(Literal::string(s)).into() }
/// Splits at commas that are not inside `<..>`.
fn commas(ts: TokenStream) -> Vec<Vec<T>> {
    let (mut out, mut now, mut deep, mut dash) = (vec![], vec![], 0i32, false);
    for t in ts {
        if let T::Punct(p) = &t { match p.as_char() { '<' => deep += 1, '>' if !dash => deep -= 1, ',' if deep == 0 => { out.push(std::mem::take(&mut now)); dash = false; continue } _ => {} } dash = p.as_char() == '-' } else { dash = false }
        now.push(t);
    }
    if !now.is_empty() { out.push(now) }
    out
}
/// Takes the attributes in front: our own by name, doc comments as text, `show` as pairs.
/// `#[name = "calendar"]`: the name that is stored, if the code wants another one. `#[when(via)]`, `#[must(kind = "spark")]`: a rule between two places of one document.
fn also(ts: &[T], name: &Ident) -> Res<(String, TokenStream)> {
    let (mut stored, mut rules) = (name.to_string().trim_start_matches("r#").to_owned(), TokenStream::new()); let mut i = 0; let mut said = false;
    while is(ts.get(i), '#') { if let Some(T::Group(g)) = ts.get(i + 1) { let inner: Vec<T> = g.stream().into_iter().collect();
        if word(inner.first(), "name") { if let Some(T::Literal(l)) = inner.get(2) { stored = l.to_string().trim_matches('"').to_owned(); said = true } }
        else if let (true, Some(T::Group(a))) = (word(inner.first(), "when") || word(inner.first(), "must"), inner.get(1)) { let a: Vec<T> = a.stream().into_iter().collect();
            if let Some(T::Ident(o)) = a.first() { rules.extend(fill("::nb_sdk::Rule { must: __M, other: __O, is: __I },", &[("__M", T::Ident(Ident::new(if word(inner.first(), "must") { "true" } else { "false" }, o.span())).into()), ("__O", text(&o.to_string())),
                ("__I", a.get(2).map_or_else(|| "None".parse().unwrap(), |v| fill("Some(__V)", &[("__V", v.clone().into())])))])) } } } i += 2 }
    if stored.starts_with('_') && !said { return Err((format!("the name of an argument is the name of a stored field, and `{stored}` would be a new one. Say `#[name = \"{}\"]` if the body does not use it", stored.trim_start_matches('_')), T::Ident(name.clone()))) }
    Ok((stored, rules))
}
fn attrs(ts: &[T], i: &mut usize, ours: &str) -> (Option<TokenStream>, String, TokenStream) {
    let (mut own, mut doc, mut rest) = (None, String::new(), TokenStream::new());
    while is(ts.get(*i), '#') {
        if let Some(T::Group(g)) = ts.get(*i + 1) {
            let inner: Vec<T> = g.stream().into_iter().collect();
            if word(inner.first(), ours) { own = Some(if let Some(T::Group(a)) = inner.get(1) { a.stream() } else { TokenStream::new() }) }
            else if word(inner.first(), "doc") { if let Some(T::Literal(l)) = inner.get(2) { let s = l.to_string(); if !doc.is_empty() { doc.push(' ') } doc.push_str(s.trim_matches('"').trim()) } }
            // `#[show(label = "Base URL", widget = "textarea")]` becomes pairs of texts
            else if word(inner.first(), "show") && let Some(T::Group(a)) = inner.get(1) { for p in commas(a.stream()) { if let (Some(T::Ident(k)), Some(T::Literal(l))) = (p.first(), p.get(2)) { rest.extend(fill("(__K, __L),", &[("__K", text(&k.to_string())), ("__L", T::Literal(l.clone()).into())])) } } }
        }
        *i += 2;
    }
    (own, doc, rest)
}
fn vis(ts: &[T], i: &mut usize) -> TokenStream {
    let from = *i;
    if word(ts.get(*i), "pub") { *i += 1; if matches!(ts.get(*i), Some(T::Group(g)) if g.delimiter() == Delimiter::Parenthesis) { *i += 1 } }
    ts[from..*i].iter().cloned().collect()
}
fn fun(ts: &[T], i: &mut usize) -> Res<Fun> {
    let (key, doc, _) = attrs(ts, i, "verb");
    let vis = vis(ts, i);
    let is_async = word(ts.get(*i), "async"); if is_async { *i += 1 }
    let at = ts.get(*i).cloned().unwrap_or(T::Literal(Literal::string("")));
    if !word(ts.get(*i), "fn") { return Err(("only functions can stand here".into(), at)) }
    let Some(T::Ident(name)) = ts.get(*i + 1).cloned() else { return Err(("a name is missing".into(), at)) };
    let Some(T::Group(list)) = ts.get(*i + 2).cloned() else { return Err(("a component is one concrete function: no generics".into(), T::Ident(name))) };
    *i += 3;
    let (mut own, mut params) = (false, vec![]);
    for p in commas(list.stream()) {
        let mut k = 0;
        let (options, doc, show) = attrs(&p, &mut k, "options");
        if is(p.get(k), '&') && word(p.get(k + 1), "self") { own = true; continue }
        if p[k..].iter().any(|t| word(Some(t), "self")) { return Err(("a verb takes `&self`: the line is lent, never owned or changed".into(), p[k].clone())) }
        let whole: TokenStream = p[k..].iter().cloned().collect();
        if word(p.get(k), "mut") { k += 1 }
        let (Some(T::Ident(name)), true) = (p.get(k).cloned(), is(p.get(k + 1), ':')) else { return Err(("an argument is `name: Type`; its name is the name of the field, need or step".into(), p[k].clone())) };
        let (stored, rules) = also(&p, &name)?;
        params.push(Param { name, whole, ty: p[k + 2..].iter().cloned().collect(), options, doc, show, stored, rules });
    }
    if !(is(ts.get(*i), '-') && is(ts.get(*i + 1), '>')) { return Err(("a component hands back a `Result<_>`".into(), T::Ident(name))) }
    *i += 2;
    let from = *i;
    while *i < ts.len() && !matches!(&ts[*i], T::Group(g) if g.delimiter() == Delimiter::Brace) { *i += 1 }
    let ret = ts[from..*i].iter().cloned().collect();
    let Some(T::Group(body)) = ts.get(*i).cloned() else { return Err(("a body is missing".into(), T::Ident(name))) };
    *i += 1;
    Ok(Fun { key, doc, is_async, vis, name, own, params, ret, body })
}
/// `"key", "Name", version = 2, upgrades = path`
fn meta(args: TokenStream, doc: &str, at: &Ident) -> Res<(TokenStream, TokenStream)> {
    let code = |s: &str| -> TokenStream { s.parse().unwrap() };
    let (mut texts, mut version, mut upgrades, mut hosts, mut was) = (vec![], code("1"), code("::nb_sdk::Upgrades::none"), code("[]"), code("[]"));
    for a in commas(args) { if a.len() == 1 { texts.push(a[0].clone()) } else if word(a.first(), "version") { version = a[2..].iter().cloned().collect() } else if word(a.first(), "upgrades") { upgrades = a[2..].iter().cloned().collect() } else if word(a.first(), "was") { was = a[2..].iter().cloned().collect() } else if word(a.first(), "hosts") { hosts = a[2..].iter().cloned().collect() } else { return Err(("known here: \"key\", \"Name\", version = .., upgrades = .., hosts = [..], was = [..]".into(), a[0].clone())) } }
    let [key, name] = &texts[..] else { return Err(("write the key and the name: (\"key\", \"Name\")".into(), T::Ident(at.clone()))) };
    Ok((key.clone().into(), fill("::nb_sdk::Metadata { name: __N, doc: __D, version: __V, upgrades: __U, hosts: &__H, was: &__W }", &[("__H", hosts), ("__W", was), ("__N", name.clone().into()), ("__D", text(doc)), ("__V", version), ("__U", upgrades)])))
}
/// A verb of a set is the type `Set_verb`, so two sets in one module may use one name. `#[options(tables)]` means the own set, `Queries::tables` another one.
fn verb_name(ts: TokenStream, tr: Option<&Ident>) -> TokenStream {
    let mut l: Vec<T> = ts.into_iter().collect();
    if let ([T::Ident(v)], Some(tr)) = (&l[..], tr) { return T::Ident(Ident::new(&format!("{tr}_{v}"), v.span())).into() }
    if let [.., T::Ident(set), T::Punct(_), T::Punct(_), T::Ident(v)] = &l[..] && set.to_string().starts_with(char::is_uppercase) { let joined = Ident::new(&format!("{set}_{v}"), v.span()); l.truncate(l.len() - 4); l.push(T::Ident(joined)) }
    l.into_iter().collect()
}
fn named(params: &[Param], tr: Option<&Ident>) -> TokenStream {
    params.iter().flat_map(|p| fill("::nb_sdk::Named { name: __N, spec: <__TY as ::nb_sdk::Arg<_>>::SPEC, brings: <__TY as ::nb_sdk::Arg<_>>::BRINGS, options: __O, doc: __D, show: &[__SH], rules: &[__RU] },", &[("__RU", p.rules.clone()),("__D", text(&p.doc)), ("__SH", p.show.clone()), ("__N", text(&p.stored)), ("__TY", p.ty.clone()),
        ("__O", p.options.as_ref().map_or_else(|| "None".parse().unwrap(), |o| fill("Some(::nb_sdk::id_of::<__V>())", &[("__V", verb_name(o.clone(), tr))])))])).collect()
}
fn takes(params: &[Param], from: &str) -> TokenStream {
    params.iter().flat_map(|p| fill(&format!("let __N = <__TY as ::nb_sdk::Arg<_>>::take({from}, __S)?;"), &[("__N", T::Ident(p.name.clone()).into()), ("__TY", p.ty.clone()), ("__S", text(&p.stored))])).collect()
}
fn names(params: &[Param]) -> TokenStream { params.iter().flat_map(|p| fill("__N,", &[("__N", T::Ident(p.name.clone()).into())])).collect() }
fn wholes(params: &[Param]) -> TokenStream { params.iter().flat_map(|p| fill("__W,", &[("__W", p.whole.clone())])).collect() }
fn plain_fields(params: &[Param]) -> TokenStream { params.iter().flat_map(|p| fill("#[doc = __D] pub __N: __TY,", &[("__D", text(&p.doc)), ("__N", T::Ident(p.name.clone()).into()), ("__TY", p.ty.clone())])).collect() }
/// Everything that all three kinds share: the inputs as a struct, and the identity. It is the code a person writes by hand (`exam/src/by_hand.rs`).
fn component(vis: TokenStream, name: &Ident, doc: &str, inputs: TokenStream, params: &[Param], args: TokenStream) -> Res<TokenStream> {
    let (key, metadata) = meta(args, doc, name)?;
    Ok(fill("#[allow(non_camel_case_types)] #[doc = __DOC] __V struct __F { __FIELDS }
        impl ::nb_sdk::Inputs for __F { const INPUTS: &'static [::nb_sdk::Named] = &[__NAMED];
            fn take(__args: &mut ::nb_sdk::Args) -> ::nb_sdk::Result<Self> { let _ = &__args; __TAKES Ok(Self { __A }) } }
        impl ::nb_sdk::Component for __F { const KEY: &'static str = __KEY; const METADATA: ::nb_sdk::Metadata = __META; }",
        &[("__DOC", text(doc)), ("__V", vis), ("__F", T::Ident(name.clone()).into()), ("__FIELDS", plain_fields(params)), ("__NAMED", inputs), ("__TAKES", takes(params, "__args")), ("__A", names(params)), ("__KEY", key), ("__META", metadata)]))
}

/// A verb as a type: `Set_verb { on, .. }` for a method, the name of the function otherwise. `run` calls the function.
fn verb_type(f: &Fun, args: TokenStream, recv: Option<(&TokenStream, &Ident)>) -> Res<TokenStream> {
    let me = recv.map_or_else(|| f.name.clone(), |(_, tr)| Ident::new(&format!("{tr}_{}", f.name), f.name.span()));
    let on = recv.map(|(ty, _)| Param { name: Ident::new("on", f.name.span()), whole: TokenStream::new(), ty: ty.clone(), options: None, doc: String::new(), show: TokenStream::new(), stored: "on".into(), rules: TokenStream::new() });
    let all: Vec<&Param> = on.iter().chain(f.params.iter()).collect(); let all: Vec<Param> = all.into_iter().map(Param::copy).collect();
    let go = match recv { Some((ty, tr)) => fill("<__TY as __TR>::__F(&on, __A)", &[("on", T::Ident(all[0].name.clone()).into()), ("__TY", ty.clone()), ("__TR", T::Ident(tr.clone()).into()), ("__F", T::Ident(f.name.clone()).into()), ("__A", names(&f.params))]),
        None => fill("__F(__A)", &[("__F", T::Ident(f.name.clone()).into()), ("__A", names(&f.params))]) };
    let wait: TokenStream = if f.is_async { ".await".parse().unwrap() } else { TokenStream::new() };
    let vis: TokenStream = if recv.is_some() { "pub".parse().unwrap() } else { f.vis.clone() };
    let mut out = component(vis, &me, &f.doc, named(&all, recv.map(|r| r.1)), &all, args)?;
    out.extend(fill("impl ::nb_sdk::Action for __F { type Gives = __GIVES; async fn run(self) -> ::nb_sdk::Result<Self::Gives> { let Self { __A } = self; __GO __WAIT } }",
        &[("__F", T::Ident(me).into()), ("__A", names(&all)), ("__GIVES", fill_at("<__RET as ::nb_sdk::Outcome>::Ok", &[("__RET", f.ret.clone())], &f.ret)), ("__GO", go), ("__WAIT", wait)]));
    Ok(out)
}
impl Param { fn copy(&self) -> Param { Param { name: self.name.clone(), whole: self.whole.clone(), ty: self.ty.clone(), options: self.options.clone(), doc: self.doc.clone(), show: self.show.clone(), stored: self.stored.clone(), rules: self.rules.clone() } } }

/// `#[verbs] impl Name for On<Connection> { #[verb("key", "Name")] async fn ..(&self, ..) -> Result<..> { } }`, in any crate.
#[proc_macro_attribute]
pub fn verbs(_: TokenStream, item: TokenStream) -> TokenStream { verbs_(item).unwrap_or_else(fail) }
fn verbs_(item: TokenStream) -> Res<TokenStream> {
    let ts: Vec<T> = item.into_iter().collect();
    let mut k = 0; let (_, about, _) = attrs(&ts, &mut k, "verbs"); let ts = &ts[k..];
    let (Some(T::Ident(_)), Some(T::Ident(tr)), true, Some(T::Group(body))) = (ts.first(), ts.get(1), word(ts.get(2), "for"), ts.last()) else {
        return Err(("write `impl Name for On<Connection> { .. }`: a set of verbs has a name of its own, so that any crate can add one".into(), ts[0].clone())) };
    let recv: TokenStream = ts[3..ts.len() - 1].iter().cloned().collect();
    let inner: Vec<T> = body.stream().into_iter().collect();
    let (mut i, mut decl, mut defs, mut types, mut list) = (0, TokenStream::new(), TokenStream::new(), TokenStream::new(), TokenStream::new());
    while i < inner.len() {
        let f = fun(&inner, &mut i)?;
        if !f.own { return Err(("a verb of a connection starts with `&self`; a function without a connection is `#[verb] fn`".into(), T::Ident(f.name.clone()))) }
        let plain: TokenStream = f.params.iter().flat_map(|p| fill("__N: __TY,", &[("__N", T::Ident(p.name.clone()).into()), ("__TY", p.ty.clone())])).collect();
        let subs = [("__F", T::Ident(f.name.clone()).into()), ("__P", plain), ("__W", wholes(&f.params)), ("__RET", f.ret.clone()), ("__BODY", T::Group(f.body.clone()).into())];
        decl.extend(fill(if f.is_async { "fn __F(&self, __P) -> impl ::core::future::Future<Output = __RET> + Send;" } else { "fn __F(&self, __P) -> __RET;" }, &subs));
        defs.extend(fill(if f.is_async { "async fn __F(&self, __W) -> __RET __BODY" } else { "fn __F(&self, __W) -> __RET __BODY" }, &subs));
        if let Some(args) = f.key.clone() {
            types.extend(verb_type(&f, args, Some((&recv, tr)))?);
            list.extend(fill("::nb_sdk::verb::<__F>(),", &[("__F", verb_name(T::Ident(f.name.clone()).into(), Some(tr)))]));
        }
    }
    Ok(fill("#[doc = __DOC] #[allow(clippy::too_many_arguments)] pub trait __TR { const VERBS: &'static [::nb_sdk::Entry]; __DECL }
        impl __TR for __TY { const VERBS: &'static [::nb_sdk::Entry] = &[__LIST]; __DEFS } __TYPES",
        &[("__DOC", text(&about)), ("__TR", T::Ident(tr.clone()).into()), ("__TY", recv.clone()), ("__DECL", decl), ("__LIST", list), ("__DEFS", defs), ("__TYPES", types)]))
}

/// The same for a function without a receiver: transforms, flow control, agents.
#[proc_macro_attribute]
pub fn verb(args: TokenStream, item: TokenStream) -> TokenStream { one(args, item, 'v').unwrap_or_else(fail) }
/// `#[connection("key", "Name")] fn Github(base_url: String, login: On<..>) -> Result<HttpTarget> { .. }`
#[proc_macro_attribute]
pub fn connection(args: TokenStream, item: TokenStream) -> TokenStream { one(args, item, 'c').unwrap_or_else(fail) }
#[proc_macro_attribute]
pub fn credential(args: TokenStream, item: TokenStream) -> TokenStream { one(args, item, 'k').unwrap_or_else(fail) }

fn one(args: TokenStream, item: TokenStream, what: char) -> Res<TokenStream> {
    let ts: Vec<T> = item.into_iter().collect();
    let f = fun(&ts, &mut 0)?;
    if f.own { return Err(("`&self` belongs into `#[verbs] impl .. for On<_>`".into(), T::Ident(f.name))) }
    let kw: TokenStream = if f.is_async { "async".parse().unwrap() } else { TokenStream::new() };
    let wait: TokenStream = if f.is_async { ".await".parse().unwrap() } else { TokenStream::new() };
    let subs = [("__V", f.vis.clone()), ("__K", kw), ("__F", T::Ident(f.name.clone()).into()), ("__W", wholes(&f.params)), ("__RET", f.ret.clone()), ("__BODY", T::Group(f.body.clone()).into()), ("__WAIT", wait), ("__A", names(&f.params))];
    if what == 'v' { let mut out = fill("__V __K fn __F(__W) -> __RET __BODY", &subs); out.extend(verb_type(&f, args, None)?); return Ok(out) }
    let mut out = component(f.vis.clone(), &f.name, &f.doc, named(&f.params, None), &f.params, args)?;
    out.extend(if what == 'c' { fill("const _: () = { fn reach(__W) -> __RET __BODY
            impl ::nb_sdk::Connection for __F { type Wire = <<__RET as ::nb_sdk::Outcome>::Ok as ::nb_sdk::Target>::Wire;
                fn reach(self) -> ::nb_sdk::Result<<Self::Wire as ::nb_sdk::Wire>::Target> { let Self { __A } = self; reach(__A) } } };", &subs) }
        else { fill("const _: () = { __K fn issue(__W) -> __RET __BODY
            impl ::nb_sdk::Credential for __F { type Gives = <__RET as ::nb_sdk::Outcome>::Ok;
                async fn issue(self) -> ::nb_sdk::Result<Self::Gives> { let Self { __A } = self; issue(__A) __WAIT } } };", &subs) });
    Ok(out)
}

fn fields(g: TokenStream) -> Vec<Param> { fields_with(g, "field") }
fn fields_with(g: TokenStream, ours: &str) -> Vec<Param> {
    commas(g).into_iter().filter_map(|p| { let mut k = 0; let (options, doc, show) = attrs(&p, &mut k, ours); let _ = vis(&p, &mut k);
        let T::Ident(name) = p.get(k)?.clone() else { return None };
        let (stored, rules) = also(&p, &name).unwrap_or_else(|_| (name.to_string(), TokenStream::new()));
        is(p.get(k + 1), ':').then(|| Param { name, whole: TokenStream::new(), ty: p[k + 2..].iter().cloned().collect(), options, doc, show, stored, rules }) }).collect()
}
/// The inputs of a component that is written by hand: each field says by its type what it is, as an argument does.
#[proc_macro_derive(Inputs, attributes(show, name, when, must, options))]
pub fn inputs(ts: TokenStream) -> TokenStream {
    let (_, _, name, body) = match item(ts, "inputs") { Ok(x) => x, Err(e) => return fail(e) };
    let ps = body.map_or_else(Vec::new, |b| fields_with(b.stream(), "options"));
    fill("impl ::nb_sdk::Inputs for __T { const INPUTS: &'static [::nb_sdk::Named] = &[__NAMED]; fn take(__args: &mut ::nb_sdk::Args) -> ::nb_sdk::Result<Self> { let _ = &__args; __TAKES Ok(Self { __A }) } }",
        &[("__T", T::Ident(name).into()), ("__NAMED", named(&ps, None)), ("__TAKES", takes(&ps, "__args")), ("__A", names(&ps))])
}
/// `pieces!("/a/{x}/{+y}")`: the fixed parts and the values, apart, so that whoever joins them can escape the values. A wire makes a macro of its own of it (`path!` of http).
#[proc_macro]
pub fn pieces(ts: TokenStream) -> TokenStream {
    let Some(T::Literal(l)) = flat(ts) else { return "::core::compile_error!(\"one text in quotes\")".parse().unwrap() };
    let s = l.to_string(); let s = s.trim_matches('"'); let (mut parts, mut values, mut rest) = (TokenStream::new(), TokenStream::new(), s);
    let at = |ts: TokenStream| -> TokenStream { fn go(ts: TokenStream, sp: proc_macro::Span) -> TokenStream { ts.into_iter().map(|t| match t { T::Group(g) => { let mut n = Group::new(g.delimiter(), go(g.stream(), sp)); n.set_span(sp); T::Group(n) } mut t => { t.set_span(sp); t } }).collect() } go(ts, l.span()) };
    while let Some((a, b)) = rest.split_once('{') { let Some((v, c)) = b.split_once('}') else { return fail(("a `{` without its `}`".into(), T::Literal(l.clone()))) };
        let Some(v) = Some(v.trim()).filter(|v| !v.is_empty()) else { return fail(("name the value: `{issue}`".into(), T::Literal(l.clone()))) };
        let (v, wide) = v.strip_prefix('+').map_or((v, "false"), |v| (v, "true")); let Ok(v) = v.parse::<TokenStream>() else { return fail(("this is no value".into(), T::Literal(l.clone()))) };
        parts.extend(fill("__P,", &[("__P", text(a))])); values.extend(fill("(&(__V) as &(dyn ::core::fmt::Display + ::core::marker::Sync), __W),", &[("__V", at(v)), ("__W", wide.parse().unwrap())])); rest = c }
    parts.extend(fill("__P,", &[("__P", text(rest))]));
    fill("(&[__P] as &[&str], &[__V] as &[(&(dyn ::core::fmt::Display + ::core::marker::Sync), bool)])", &[("__P", parts), ("__V", values)])
}
/// A literal that comes out of another macro stands in a group that nobody sees.
fn flat(ts: TokenStream) -> Option<T> { match ts.into_iter().next()? { T::Group(g) => flat(g.stream()), t => Some(t) } }
fn item(ts: TokenStream, helper: &str) -> Res<(Option<TokenStream>, bool, Ident, Option<Group>)> {
    let ts: Vec<T> = ts.into_iter().collect();
    let mut i = 0;
    let (own, _, _) = attrs(&ts, &mut i, helper);
    let _ = vis(&ts, &mut i);
    let is_enum = word(ts.get(i), "enum");
    let Some(T::Ident(name)) = ts.get(i + 1).cloned() else { return Err(("a name is missing".into(), ts[0].clone())) };
    if is(ts.get(i + 2), '<') { return Err(("no generics here".into(), T::Ident(name))) }
    Ok((own, is_enum, name, ts[i + 2..].iter().find_map(|t| if let T::Group(g) = t { Some(g.clone()) } else { None })))
}
/// A struct is an object; an enum is `{"is": "commit", ..}` with the fields of the variant beside it.
#[proc_macro_derive(Form, attributes(field, show, name))]
pub fn form(ts: TokenStream) -> TokenStream {
    let (_, is_enum, name, body) = match item(ts, "field") { Ok(x) => x, Err(e) => return fail(e) };
    let Some(body) = body.filter(|b| b.delimiter() == Delimiter::Brace) else { return fail(("`Form` is derived for named fields and for choices".into(), T::Ident(name))) };
    if is_enum {
        let (mut shapes, mut reads, mut writes) = (TokenStream::new(), TokenStream::new(), TokenStream::new());
        for v in commas(body.stream()) { let mut k = 0; let _ = attrs(&v, &mut k, "field"); let T::Ident(case) = v[k].clone() else { continue };
            let fs = match v.get(k + 1) { Some(T::Group(g)) if g.delimiter() == Delimiter::Brace => fields(g.stream()), None => vec![], _ => return fail(("a choice has named fields or none".into(), v[k].clone())) };
            let each = |t: &str| -> TokenStream { fs.iter().flat_map(|p| fill(t, &[("__N", T::Ident(p.name.clone()).into()), ("__S", text(&p.stored)), ("__TY", p.ty.clone())])).collect() };
            let subs = [("__C", T::Ident(case.clone()).into()), ("__I", text(&snake(&case.to_string()))), ("__SH", each("::nb_sdk::Field { name: __S, shape: &<__TY as ::nb_sdk::Form>::SHAPE },")),
                ("__RD", each("__N: <__TY as ::nb_sdk::Form>::read(__j.get(__S))?,")), ("__NS", each("__N,")), ("__WR", each("(__S, <__TY as ::nb_sdk::Form>::write(__N)),"))];
            shapes.extend(fill("(__I, &[__SH] as &[::nb_sdk::Field]),", &subs)); reads.extend(fill("Some(__I) => Ok(Self::__C { __RD }),", &subs));
            writes.extend(fill("Self::__C { __NS } => ::nb_sdk::Json::map([(\"is\", ::nb_sdk::Json::text(__I)), __WR]),", &subs)) }
        return fill("impl ::nb_sdk::Form for __T { const SHAPE: ::nb_sdk::Shape = ::nb_sdk::Shape::OneOf(&[__SHAPES]);
            fn read(__j: &::nb_sdk::Json) -> ::nb_sdk::Result<Self> { match __j.get(\"is\").as_str() { __READS _ => Err(::nb_sdk::Fault::wrong(::std::format!(\"{} is no known choice\", __j.get(\"is\")))) } } fn write(&self) -> ::nb_sdk::Json { match self { __WRITES } } }",
            &[("__T", T::Ident(name).into()), ("__SHAPES", shapes), ("__READS", reads), ("__WRITES", writes)]);
    }
    let fs = fields(body.stream());
    let each = |t: &str| -> TokenStream { fs.iter().flat_map(|p| fill(t, &[("__N", T::Ident(p.name.clone()).into()), ("__S", text(&p.stored)), ("__TY", p.ty.clone())])).collect() };
    fill("impl ::nb_sdk::Form for __T { const SHAPE: ::nb_sdk::Shape = ::nb_sdk::Shape::Fields(&[__SHAPES]);
        fn read(__j: &::nb_sdk::Json) -> ::nb_sdk::Result<Self> { Ok(Self { __READS }) } fn write(&self) -> ::nb_sdk::Json { ::nb_sdk::Json::map([__WRITES] as [(&str, ::nb_sdk::Json); _]) } }",
        &[("__T", T::Ident(name).into()), ("__SHAPES", each("::nb_sdk::Field { name: __S, shape: &<__TY as ::nb_sdk::Form>::SHAPE },")), ("__READS", each("__N: <__TY as ::nb_sdk::Form>::read(__j.get(__S))?,")), ("__WRITES", each("(__S, <__TY as ::nb_sdk::Form>::write(&self.__N)),"))])
}
fn snake(s: &str) -> String { let mut o = String::new(); for c in s.chars() { if c.is_uppercase() && !o.is_empty() { o.push('_') } o.extend(c.to_lowercase()) } o }
/// A choice between needs, or a named group of them. A variant is stored like a call: its own `with` and its own `args`.
#[proc_macro_derive(Uses, attributes(show, name, when, must))]
pub fn uses(ts: TokenStream) -> TokenStream {
    let (_, is_enum, name, body) = match item(ts, "uses") { Ok(x) => x, Err(e) => return fail(e) };
    let me: TokenStream = T::Ident(name.clone()).into();
    let Some(body) = body else { return fail(("nothing to choose from".into(), T::Ident(name))) };
    let (spec, arms) = if is_enum {
        let (mut spec, mut arms) = (TokenStream::new(), TokenStream::new());
        for v in commas(body.stream()) {
            let mut k = 0; let _ = attrs(&v, &mut k, "uses");
            let T::Ident(case) = v[k].clone() else { continue };
            let (ps, tuple) = match v.get(k + 1) { Some(T::Group(g)) if g.delimiter() == Delimiter::Brace => (fields(g.stream()), false),
                Some(T::Group(g)) => (vec![Param { name: Ident::new("by", case.span()), whole: TokenStream::new(), ty: g.stream(), options: None, doc: String::new(), show: TokenStream::new(), stored: "by".into(), rules: TokenStream::new() }], true), _ => (vec![], false) };
            let subs = [("__S", text(&snake(&case.to_string()))), ("__NAMED", named(&ps, None)), ("__ME", me.clone()), ("__C", T::Ident(case).into()), ("__TAKES", takes(&ps, "&mut __a")), ("__A", names(&ps))];
            spec.extend(fill("(__S, &[__NAMED] as &[::nb_sdk::Named]),", &subs));
            arms.extend(fill(if tuple { "__S => { __TAKES Ok(__ME::__C(__A)) }" } else { "__S => { __TAKES Ok(__ME::__C { __A }) }" }, &subs));
        }
        (fill("::nb_sdk::Spec::OneOf(&[__X])", &[("__X", spec)]), arms)
    } else {
        let ps = fields(body.stream());
        (fill("::nb_sdk::Spec::All(&[__X])", &[("__X", named(&ps, None))]), fill("\"\" => { __TAKES Ok(__ME { __A }) }", &[("__TAKES", takes(&ps, "&mut __a")), ("__ME", me.clone()), ("__A", names(&ps))]))
    };
    fill("impl ::nb_sdk::Arg<::nb_sdk::AsNeed> for __ME { const SPEC: ::nb_sdk::Spec = __SPEC;
            fn take(__from: &mut ::nb_sdk::Args, __name: &'static str) -> ::nb_sdk::Result<Self> { let (__is, mut __a) = __from.__CHOICE(__name); let _ = &mut __a;
                match __is.as_str() { __ARMS __other => Err(::nb_sdk::Fault::wrong(::std::format!(\"`{}` has no choice `{}`\", __name, __other))) } } }
        const _: () = match <__ME as ::nb_sdk::Arg<_>>::SPEC { ::nb_sdk::Spec::OneOf(__v) => ::nb_sdk::plain(__v), ::nb_sdk::Spec::All(__v) => ::nb_sdk::plain(&[(\"\", __v)]), _ => {} };",
        &[("__ME", me), ("__SPEC", spec), ("__ARMS", arms), ("__CHOICE", if is_enum { "choice" } else { "group" }.parse().unwrap())])
}
/// `#[derive(Secret)] #[secret("linear.key", dyn SignHttp)]`: the key, then what it can do for others.
#[proc_macro_derive(Secret, attributes(secret))]
pub fn secret(ts: TokenStream) -> TokenStream {
    let (own, _, name, _) = match item(ts, "secret") { Ok(x) => x, Err(e) => return fail(e) };
    let mut list = commas(own.unwrap_or_default()).into_iter();
    let Some(key) = list.next() else { return fail(("write `#[secret(\"key\", dyn Ability, ..)]`".into(), T::Ident(name))) };
    let list: Vec<TokenStream> = list.map(|a| a.into_iter().collect()).collect();
    let me: TokenStream = T::Ident(name).into();
    let each = |t: &str| -> TokenStream { list.iter().flat_map(|a| fill(t, &[("__A", a.clone()), ("__T", me.clone())])).collect() };
    fill("impl ::nb_sdk::Reach for __T { const KEY: &'static str = __K; type Live = Self; } __UPS impl ::nb_sdk::Secret for __T { const OFFERS: &'static [::nb_sdk::Ability<Self>] = &[__LIST]; }",
        &[("__T", me.clone()), ("__K", key.into_iter().collect()), ("__UPS", each("impl ::nb_sdk::Gives<__A> for __T { fn up(__s: ::std::sync::Arc<Self>) -> ::std::sync::Arc<__A> { __s } }")), ("__LIST", each("::nb_sdk::ability::<__T, __A>(),"))])
}
