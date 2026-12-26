mod cond;
mod lock;
use proc_macro2::{Span, TokenStream};
use quote::{ToTokens, format_ident, quote, quote_spanned};
use syn::{ext::IdentExt, parse::ParseStream, parse::Parser, spanned::Spanned, *};

#[proc_macro_attribute]
pub fn form(args: proc_macro::TokenStream, item: proc_macro::TokenStream) -> proc_macro::TokenStream {
    let args = args.into();
    let out = match syn::parse::<Item>(item) {
        Ok(Item::Struct(s)) => record(args, s),
        Ok(Item::Enum(e)) => choice(args, e),
        Ok(o) => Err(Error::new(o.span(), "`#[form]` stands on a struct or an enum")),
        Err(e) => Err(e),
    };
    out.unwrap_or_else(|e| e.to_compile_error()).into()
}

/// `forms!(RequestInput, Pool)`: the forms of this plugin, in the place where it registers them.
#[proc_macro]
pub fn forms(t: proc_macro::TokenStream) -> proc_macro::TokenStream {
    let types = match (|i: ParseStream| punctuated::Punctuated::<Path, Token![,]>::parse_terminated(i)).parse(t) { Ok(t) => t, Err(e) => return e.to_compile_error().into() };
    let (ids, types) = (lock::ids(), types.iter());
    quote!(const _: () = ::form::all_here(&[#(#ids),*], &[#(<#types as ::form::Root>::ID),*]);).into()
}

// ---------- small things ----------
pub(crate) fn snake(s: &str) -> String { let mut o = String::new(); for (i, c) in s.chars().enumerate() { if c.is_uppercase() { if i > 0 { o.push('_') } o.extend(c.to_lowercase()) } else { o.push(c) } } o }
fn title(s: &str) -> String { let s = snake(s).replace('_', " "); let mut c = s.chars(); c.next().map_or(String::new(), |f| f.to_uppercase().collect::<String>() + c.as_str()) }
fn doc(attrs: &[Attribute]) -> String {
    attrs.iter().filter(|a| a.path().is_ident("doc")).filter_map(|a| match &a.meta { Meta::NameValue(MetaNameValue { value: Expr::Lit(ExprLit { lit: Lit::Str(s), .. }), .. }) => Some(s.value().trim().to_owned()), _ => None }).collect::<Vec<_>>().join(" ")
}
fn str_(s: impl ToTokens) -> TokenStream { quote!(::form::Str::S(#s)) }
fn seq(l: &[TokenStream]) -> TokenStream { quote!(::form::Seq::S(&[#(#l),*])) }
fn strs(l: &[LitStr]) -> TokenStream { seq(&l.iter().map(str_).collect::<Vec<_>>()) }
fn comma(i: ParseStream) -> Result<()> { if !i.is_empty() { i.parse::<Token![,]>()?; } Ok(()) }
pub(crate) fn inner_of(ty: &Type, outer: &str) -> Option<Type> {
    let Type::Path(p) = ty else { return None };
    let s = p.path.segments.last()?;
    if s.ident != outer { return None }
    let PathArguments::AngleBracketed(a) = &s.arguments else { return None };
    match a.args.first()? { GenericArgument::Type(t) => Some(t.clone()), _ => None }
}
/// `0.5` as an exact decimal.
fn dec(l: &LitFloat, neg: bool) -> Result<TokenStream> {
    let bad = || Error::new(l.span(), "a decimal such as 0.5, with at most 38 digits");
    let t = l.base10_digits(); let (b, e) = t.split_once('e').map_or((t, "0"), |p| p); let (i, f) = b.split_once('.').unwrap_or((b, ""));
    let mut m: i128 = format!("{i}{f}").parse().map_err(|_| bad())?; let mut e = f.len() as i32 - e.parse::<i32>().map_err(|_| bad())?;
    while e < 0 { m = m.checked_mul(10).ok_or_else(bad)?; e += 1 }
    let (m, e) = (proc_macro2::Literal::i128_suffixed(m), u8::try_from(e).ok().filter(|e| *e <= 38).ok_or_else(bad)?);
    Ok(if neg { quote!(::form::Lit::Dec(::form::Dec::new(-#m, #e))) } else { quote!(::form::Lit::Dec(::form::Dec::new(#m, #e))) })
}
fn bare(e: &Expr) -> (&Expr, bool) { match e { Expr::Unary(u) => (&u.expr, true), e => (e, false) } }
/// A literal without a type to compare it with.
pub(crate) fn raw(e: &Expr) -> TokenStream {
    match bare(e) { (Expr::Lit(ExprLit { lit: Lit::Int(_), .. }), _) => quote!(::form::Lit::Int(#e)), (Expr::Lit(ExprLit { lit: Lit::Bool(_), .. }), _) => quote!(::form::Lit::Bool(#e)), (Expr::Lit(ExprLit { lit: Lit::Float(f), .. }), neg) => dec(f, neg).unwrap_or_else(|e| e.to_compile_error()), _ => quote!(::form::Lit::Text(::form::Str::S(#e))) }
}
/// A literal of the field's own type: rustc compares the two, with the span of the literal.
pub(crate) fn lit(e: &Expr, ty: &Type) -> TokenStream {
    let s = e.span();
    match bare(e) {
        (Expr::Lit(ExprLit { lit: Lit::Int(_), .. }), _) => quote_spanned!(s=> ::form::Lit::Int({ const D: #ty = #e; D as i128 })),
        (Expr::Lit(ExprLit { lit: Lit::Float(f), .. }), neg) => { let d = dec(f, neg).unwrap_or_else(|e| e.to_compile_error()); quote_spanned!(s=> { const _D: #ty = #e; #d }) }
        (Expr::Lit(ExprLit { lit: Lit::Bool(_), .. }), _) => quote_spanned!(s=> ::form::Lit::Bool({ const D: #ty = #e; D })),
        (Expr::Lit(_), _) => quote_spanned!(s=> ::form::Lit::Text(::form::Str::S(#e))),
        (Expr::Path(p), _) => cond::arm(&p.path, ty),
        _ => quote_spanned!(s=> ::core::compile_error!("name only the arm, such as `Tls::Verify`: its fields have defaults of their own")),
    }
}
fn range(i: ParseStream) -> Result<TokenStream> {
    let e: Expr = i.parse()?;
    let Expr::Range(r) = &e else { return Err(Error::new(e.span(), "a range such as 1..=10")) };
    if matches!(r.limits, RangeLimits::HalfOpen(_)) && r.end.is_some() { return Err(Error::new(e.span(), "write the last allowed number: `1..=10`")) }
    let end = |e: &Option<Box<Expr>>| match e { None => Ok(quote!(::form::Lit::Null)), Some(e) => match bare(e) { (Expr::Lit(ExprLit { lit: Lit::Float(f), .. }), neg) => dec(f, neg), _ => Ok(quote!(::form::Lit::Int(#e as i128))) } };
    let (a, b) = (end(&r.start)?, end(&r.end)?);
    Ok(quote!(::form::Lit::List(::form::Seq::S(&[#a, #b]))))
}
/// `a, b = c.d`: the name there, and where it is found here.
fn pairs(c: ParseStream) -> Result<Vec<TokenStream>> {
    let mut l = vec![];
    while !c.is_empty() {
        let a: Ident = c.parse()?;
        let mut b = a.to_string();
        if c.peek(Token![=]) { c.parse::<Token![=]>()?; b = c.parse::<Ident>()?.unraw().to_string(); while c.peek(Token![.]) { c.parse::<Token![.]>()?; b = format!("{b}/{}", c.parse::<Ident>()?.unraw()) } }
        let (a, b) = (str_(a.unraw().to_string()), str_(b)); l.push(quote!((#a, #b))); comma(c)?
    }
    Ok(l)
}
fn idents(c: ParseStream) -> Result<Vec<Ident>> { let mut l: Vec<Ident> = vec![]; while !c.is_empty() { l.push(c.parse()?); comma(c)? } Ok(l) }
fn names(word: &str, l: &[TokenStream]) -> TokenStream { fact(word, quote!(::form::Lit::List(::form::Seq::S(&[#(::form::Lit::Text(::form::Str::S(#l))),*])))) }
/// A rule between fields. The author names Rust fields; the table and the document name what is stored.
fn rules(l: &[(String, Vec<Ident>)], keys: &[(Ident, String)]) -> Vec<TokenStream> { l.iter().map(|(w, l)| names(w, &l.iter().map(|f| { let k = keys.iter().find(|k| k.0 == *f).map_or_else(|| f.unraw().to_string(), |k| k.1.clone()); quote_spanned!(f.span()=> #k) }).collect::<Vec<_>>())).collect() }
/// `unique_by(name)`: rustc looks for the field in the row type.
fn unique(l: &[Ident], ty: &Type) -> Option<TokenStream> { if l.is_empty() { return None } let row = ["Option", "Patch"].iter().find_map(|o| inner_of(ty, o)).as_ref().map_or_else(|| inner_of(ty, "Vec"), |t| inner_of(t, "Vec")); Some(names("unique_by", &l.iter().map(|f| { let k = f.unraw().to_string(); match &row { Some(t) => quote_spanned!(f.span()=> ::form::field_key(<#t as ::form::Form>::SHAPE, #k)), None => quote!(#k) } }).collect::<Vec<_>>())) }
/// Whatever was written and is not read here is an error, and never dropped.
fn only(said: &[(String, Span)], here: &[&str], what: &str) -> Result<()> { match said.iter().find(|s| !here.contains(&s.0.as_str())) { Some((n, s)) => Err(Error::new(*s, format!("`{n}` means nothing on {what}; there: {}", if here.is_empty() { "nothing".to_owned() } else { here.join(", ") }))), None => Ok(()) } }

// ---------- one field ----------
#[derive(Default)]
struct Asked { label: Option<LitStr>, key: Option<LitStr>, also: Vec<LitStr>, default: Option<Expr>, outside: Option<&'static str>, empty: bool, unique: Vec<Ident>, each_unique: Vec<Ident>, rules: Vec<(String, Vec<Ident>)>, by: Vec<TokenStream>, facts: Vec<TokenStream>, each: Vec<TokenStream>, from: Option<TokenStream>, said: Vec<(String, Span)> }
const SETTINGS: &str = "key, also, default, start, literal, fixed, empty, by, from, range, length, max_bytes, items, pattern, format, accept, size, unique_by, ordered, at_least_one, at_most_one, given_for, each, with, widget, example, group, code";
const EACH: &[&str] = &["range", "length", "max_bytes", "items", "pattern", "format", "accept", "size", "unique_by", "with"];
impl Asked {
    fn read(&mut self, i: ParseStream) -> Result<()> {
        while !i.is_empty() {
            if i.peek(LitStr) { let l: LitStr = i.parse()?; self.said.push(("label".into(), l.span())); self.label = Some(l); comma(i)?; continue }
            let k = Ident::parse_any(i)?;
            let name = k.to_string();
            if name != "no_default" { self.said.push((name.clone(), k.span())) }
            let arg = match name.as_str() {
                "literal" => { self.outside = Some("Data"); None }
                "fixed" => { self.outside = Some("Nothing"); None }
                "empty" => { self.empty = true; None }
                "no_default" => { self.default = None; None }
                "key" | "default" | "start" | "range" | "length" | "items" | "size" | "accept" | "max_bytes" | "format" | "pattern" | "widget" | "example" | "group" | "code" => {
                    i.parse::<Token![=]>()?;
                    match name.as_str() {
                        "key" => { self.key = Some(i.parse()?); None }
                        "default" => { self.default = Some(i.parse()?); None }
                        "range" | "length" | "items" | "size" => Some(range(i)?),
                        "accept" => { let c; bracketed!(c in i); let l = punctuated::Punctuated::<LitStr, Token![,]>::parse_terminated(&c)?; let l = l.iter(); Some(quote!(::form::Lit::List(::form::Seq::S(&[#(::form::Lit::Text(::form::Str::S(#l))),*])))) }
                        "pattern" => { let s: LitStr = i.parse()?; regex_syntax::parse(&s.value()).map_err(|e| Error::new(s.span(), format!("this is no pattern: {e}")))?; Some(quote!(::form::Lit::Text(::form::Str::S(#s)))) }
                        "max_bytes" => { let n: LitInt = i.parse()?; Some(quote!(::form::Lit::Int(#n))) }
                        "start" => { let e: Expr = i.parse()?; Some(raw(&e)) }
                        _ => { let s: LitStr = i.parse()?; Some(quote!(::form::Lit::Text(::form::Str::S(#s)))) }
                    }
                }
                "also" | "by" | "from" | "unique_by" | "ordered" | "at_least_one" | "at_most_one" | "given_for" | "each" | "with" => {
                    let c; parenthesized!(c in i);
                    match name.as_str() {
                        "also" => while !c.is_empty() { self.also.push(c.parse()?); comma(&c)? },
                        "by" => self.by = pairs(&c)?,
                        "from" => { let p: Path = c.parse()?; comma(&c)?; let by = seq(&pairs(&c)?); self.from = Some(quote!(::form::From_ { id: ::form::Str::S(<#p as ::form::Loads>::ID), query: ::form::Ref::Const(<<#p as ::form::Loads>::Query as ::form::Form>::SHAPE), by: #by })) }
                        "each" => { let mut e = Asked::default(); e.read(&c)?; only(&e.said, EACH, "`each`")?; self.each = e.facts; self.each_unique = e.unique }
                        "with" => while !c.is_empty() { let e: Expr = c.parse()?; self.facts.push(quote!(#e)); comma(&c)? },
                        "unique_by" => self.unique = idents(&c)?,
                        w => { let l = idents(&c)?; self.rules.push((w.into(), l)) }
                    }
                    None
                }
                o => return Err(Error::new(k.span(), format!("no setting `{o}`; there are: {SETTINGS}"))),
            };
            if let Some(a) = arg { self.facts.push(fact(&name, a)) }
            comma(i)?
        }
        Ok(())
    }
}
fn fact(word: &str, arg: TokenStream) -> TokenStream { let w = format_ident!("{}", word.to_uppercase()); quote!(::form::Fact { word: ::form::Heard::Known(&::form::words::#w), arg: #arg }) }
fn fact_text(word: &str, t: &str) -> TokenStream { fact(word, quote!(::form::Lit::Text(::form::Str::S(#t)))) }
fn was(i: ParseStream, ty: &Type) -> Result<TokenStream> {
    if i.peek(LitStr) {
        let at: LitStr = i.parse()?;
        comma(i)?;
        if i.is_empty() { return Ok(quote!(::form::Was::At(::form::Str::S(#at)))) }
        let mut map = vec![];
        while !i.is_empty() { let a: Expr = Expr::parse_without_eager_brace(i)?; i.parse::<Token![=>]>()?; let b: Expr = i.parse()?; let a = match &a { Expr::Lit(ExprLit { lit: Lit::Bool(_), .. }) => quote!(::form::Lit::Bool(#a)), Expr::Lit(ExprLit { lit: Lit::Int(_), .. }) => quote!(::form::Lit::Int(#a)), _ => quote!(::form::Lit::Text(::form::Str::S(#a))) }; let b = lit(&b, ty); map.push(quote!((#a, #b))); comma(i)? }
        return Ok(quote!(::form::Was::Map(::form::Str::S(#at), ::form::Seq::S(&[#(#map),*]))));
    }
    let k: Ident = i.parse()?;
    i.parse::<Token![=]>()?;
    let e: Expr = i.parse()?;
    let word = e.to_token_stream().to_string();
    match (k.to_string().as_str(), word.as_str()) {
        ("absent", "ask") => Ok(quote!(::form::Was::AbsentAsk)), ("absent", _) => { let l = lit(&e, ty); Ok(quote!(::form::Was::Absent(#l))) }
        ("beyond", "nearest") => Ok(quote!(::form::Was::Nearest)), ("beyond", "ask") => Ok(quote!(::form::Was::BeyondAsk)),
        _ => Err(Error::new(k.span(), "there are: \"old name\", \"old name\" with `old => new` pairs, absent = value, absent = ask, beyond = nearest, beyond = ask")),
    }
}
struct Place { item: TokenStream, take: TokenStream, name: Ident, key: String }
/// `types`: what a condition here may read.
fn field(f: &mut Field, types: &[(Ident, Type)]) -> Result<Place> {
    let (name, ty) = (f.ident.clone().ok_or_else(|| Error::new(f.span(), "name the field: it is a question"))?, f.ty.clone());
    let span = ty.span();
    let rust = name.unraw().to_string();
    let help = doc(&f.attrs);
    let (mut asked, mut wases, mut mode, mut when, mut was_when) = (Asked::default(), vec![], "", None, vec![]);
    let turn = |mode: &mut &str, new: &'static str, a: &Attribute| if mode.is_empty() { *mode = new; Ok(()) } else { Err(Error::new(a.span(), format!("this field has `#[{mode}]` already; one of `#[cases]`, `#[flat]`, `#[when(..)]`"))) };
    for a in std::mem::take(&mut f.attrs) {
        let word = a.path().get_ident().map(Ident::to_string).unwrap_or_default();
        match word.as_str() {
            "ask" => asked_read(&mut asked, &a)?,
            "was" => { let t = a.meta.require_list()?.tokens.clone(); match old_rule(&t) { Some(c) => was_when.push(cond::old(c)?), None => wases.push((|i: ParseStream| was(i, inner_of(&ty, "Option").as_ref().unwrap_or(&ty))).parse2(t)?) } }
            "cases" => { turn(&mut mode, "cases", &a)?; if let Meta::List(_) = &a.meta { asked_read(&mut asked, &a)? } }
            "flat" => { turn(&mut mode, "flat", &a)?; if let Meta::List(_) = &a.meta { asked_read(&mut asked, &a)? } }
            "when" => { turn(&mut mode, "when", &a)?; when = Some(cond::parse(a.meta.require_list()?.tokens.clone(), Some(types))?) }
            _ => f.attrs.push(a),
        }
    }
    if mode == "cases" || mode == "flat" { only(&asked.said, &["by"], &format!("a field with `#[{mode}]`: its own fields are asked, and it is not"))?; if !wases.is_empty() || !was_when.is_empty() { return Err(Error::new(name.span(), format!("`#[was(..)]` means nothing on a field with `#[{mode}]`; put it on the fields or the arms of its type"))) } }
    if mode != "when" && !was_when.is_empty() { return Err(Error::new(name.span(), "`#[was(when(..))]` is for a field with `#[when(..)]` or an arm")) }
    only(&asked.said, &["label", "key", "also", "default", "start", "literal", "fixed", "empty", "by", "from", "range", "length", "max_bytes", "items", "pattern", "format", "accept", "size", "unique_by", "each", "with", "widget", "example", "group", "code"], "a field (a rule between fields stands on the type or the arm)")?;
    let by = seq(&asked.by);
    let rs = str_(&rust);
    if mode == "cases" { return Ok(Place { item: quote_spanned!(span=> ::form::Item::Cases { rust: #rs, by: #by, shape: <#ty as ::form::Form>::REF }), take: quote!(f.take::<#ty>(#rust)?), key: rust, name }) }
    if mode == "flat" { return Ok(Place { item: quote_spanned!(span=> ::form::Item::Cases { rust: #rs, by: #by, shape: ::form::Ref::Const(&::form::Shape::Cases { name: #rs, reads: ::form::Seq::S(<#ty as ::form::Form>::READS),
        arms: ::form::Seq::S(&[::form::Arm { rust: ::form::Str::S(""), key: ::form::Str::S(""), label: ::form::Str::S(""), when: None, was: ::form::Seq::S(&[]), was_when: ::form::Seq::S(&[]), facts: ::form::Seq::S(<#ty as ::form::FormRecord>::FACTS), items: ::form::Seq::S(<#ty as ::form::FormRecord>::ITEMS) }]), gone: ::form::Seq::S(&[]) }) }), take: quote!(f.flat::<#ty>(#rust)?), key: rust, name }) }
    let inner = if mode == "when" { inner_of(&ty, "Option").ok_or_else(|| Error::new(span, "a field with `#[when(..)]` is an `Option`: it is `Some` exactly when the condition holds"))? } else { ty.clone() };
    let key = asked.key.as_ref().map_or(rust.clone(), |k| k.value());
    let (ks, also) = (str_(&key), strs(&asked.also));
    let absent = asked.default.as_ref().map_or(quote!(<#inner as ::form::Form>::ABSENT), |e| { let l = lit(e, &inner); quote!(::form::Absent::Fill(#l)) });
    let mut facts = vec![fact_text("label", &asked.label.as_ref().map_or_else(|| title(&rust), |l| l.value()))];
    if !help.is_empty() { facts.push(fact_text("help", &help)) }
    facts.append(&mut asked.facts); facts.extend(unique(&asked.unique, &inner));
    if let Some(row) = inner_of(&inner, "Vec") { asked.each.extend(unique(&asked.each_unique, &row)) }
    let (facts, each, wases, outside, empty) = (seq(&facts), seq(&asked.each), seq(&wases), format_ident!("{}", asked.outside.unwrap_or("Any")), asked.empty);
    let (from, was_when) = (match &asked.from { Some(f) => quote!(Some(#f)), None => quote!(None) }, seq(&was_when));
    let ask = quote_spanned!(span=> ::form::Item::Ask(::form::Ask { rust: #rs, key: #ks, kind: <#inner as ::form::Form>::KIND, shape: <#inner as ::form::Form>::REF, absent: #absent,
        reads: ::form::Seq::S(<#inner as ::form::Form>::READS), by: #by, also: #also, was: #wases, outside: ::form::Outside::#outside, empty: #empty, facts: #facts, each: #each, from: #from }));
    let Some((cond, read)) = when else { return Ok(Place { item: ask, take: quote!(f.take::<#ty>(#key)?), key, name }) };
    let reads: Vec<_> = read.iter().map(|(n, t)| { let n = str_(n.to_string()); quote!((#n, <#t as ::form::Form>::KIND)) }).collect();
    let marked = format!("{rust}?");
    Ok(Place { item: quote_spanned!(span=> ::form::Item::Cases { rust: ::form::Str::S(#marked), by: ::form::Seq::S(&[]), shape: ::form::Ref::Const(&::form::Shape::Cases { name: #rs, reads: ::form::Seq::S(&[#(#reads),*]), arms: ::form::Seq::S(&[
        ::form::Arm { rust: ::form::Str::S("yes"), key: ::form::Str::S("yes"), label: ::form::Str::S(""), when: Some(#cond), was: ::form::Seq::S(&[]), was_when: #was_when, facts: ::form::Seq::S(&[]), items: ::form::Seq::S(&[#ask]) },
        ::form::Arm { rust: ::form::Str::S("no"), key: ::form::Str::S("no"), label: ::form::Str::S(""), when: None, was: ::form::Seq::S(&[]), was_when: ::form::Seq::S(&[]), facts: ::form::Seq::S(&[]), items: ::form::Seq::S(&[]) }]), gone: ::form::Seq::S(&[]) }) }),
        take: quote!(f.only::<#inner>(#marked, #key)?), key, name })
}
/// The inside of `was(when(..))`.
fn old_rule(t: &TokenStream) -> Option<TokenStream> { let l: MetaList = syn::parse2(t.clone()).ok()?; l.path.is_ident("when").then_some(l.tokens) }
fn asked_read(asked: &mut Asked, a: &Attribute) -> Result<()> { (|i: ParseStream| asked.read(i)).parse2(a.meta.require_list()?.tokens.clone()) }

// ---------- the arguments of `#[form(..)]` ----------
#[derive(Default)]
struct Args { id: Option<LitStr>, name: Option<LitStr>, by: Vec<(Ident, Type)>, upper: bool, open: bool, output: bool, outer: bool, patch: Option<Ident>, gone: Vec<LitStr>, facts: Vec<TokenStream>, rules: Vec<(String, Vec<Ident>)>, beyond: bool, said: Vec<(String, Span)> }
impl Args {
    fn read(t: TokenStream) -> Result<Args> {
        let mut o = Args::default();
        (|i: ParseStream| -> Result<()> {
            while !i.is_empty() {
                if i.peek(LitStr) { o.id = Some(i.parse()?); comma(i)?; continue }
                let k: Ident = i.parse()?;
                o.said.push((k.to_string(), k.span()));
                match k.to_string().as_str() {
                    "uppercase" => o.upper = true, "open" => o.open = true, "output" => o.output = true, "outer" => o.outer = true,
                    "name" => { i.parse::<Token![=]>()?; o.name = Some(i.parse()?) }
                    "patch" => { i.parse::<Token![=]>()?; o.patch = Some(i.parse()?) }
                    "by" => { let c; parenthesized!(c in i); while !c.is_empty() { let n = c.parse()?; c.parse::<Token![:]>()?; o.by.push((n, c.parse()?)); comma(&c)? } }
                    "gone" => { let c; parenthesized!(c in i); while !c.is_empty() { o.gone.push(c.parse()?); comma(&c)? } }
                    "with" => { let c; parenthesized!(c in i); while !c.is_empty() { let e: Expr = c.parse()?; o.facts.push(quote!(#e)); comma(&c)? } }
                    "beyond" => { let c; parenthesized!(c in i); let a: Ident = c.parse()?; if a != "ask" { return Err(Error::new(a.span(), "`beyond(ask)`")) } o.beyond = true }
                    "at_least_one" | "at_most_one" | "given_for" | "ordered" => { let c; parenthesized!(c in i); let l = idents(&c)?; o.rules.push((k.to_string(), l)) }
                    _ => return Err(Error::new(k.span(), "there are: \"id\", by(name: Type), name, gone, uppercase, outer, open, output, patch, beyond(ask), at_least_one, at_most_one, given_for, ordered, with")),
                }
                comma(i)?
            }
            Ok(())
        }).parse2(t)?;
        Ok(o)
    }
    fn reads(&self) -> TokenStream { let l: Vec<_> = self.by.iter().map(|(n, t)| { let n = str_(n.to_string()); quote!((#n, <#t as ::form::Form>::KIND)) }).collect(); quote!(&[#(#l),*]) }
}

fn record(args: TokenStream, mut s: ItemStruct) -> Result<TokenStream> {
    let mut a = Args::read(args)?;
    only(&a.said, &["by", "name", "gone", "open", "output", "patch", "beyond", "at_least_one", "at_most_one", "given_for", "ordered", "with"], "a struct")?;
    let name = s.ident.clone();
    let patch = a.patch.as_ref().map(|p| patched(p, &s)).transpose()?;
    let mut types = a.by.clone();
    types.extend(s.fields.iter().filter_map(|f| Some((f.ident.clone()?, f.ty.clone()))));
    let mut rest = None;
    let mut places = vec![];
    for f in s.fields.iter_mut() {
        if a.open && f.attrs.iter().any(|a| a.path().is_ident("rest")) { f.attrs.retain(|a| !a.path().is_ident("rest")); rest = f.ident.clone(); continue }
        places.push(field(f, &types)?)
    }
    if a.open && rest.is_none() { return Err(Error::new(name.span(), "`open` lets unknown fields in; say where they go: `#[rest] rest: form::JsonMap<String, Json>`")) }
    let keys: Vec<_> = places.iter().map(|p| (p.name.clone(), p.key.clone())).collect();
    a.facts.extend(rules(&a.rules, &keys));
    for f in a.rules.iter().flat_map(|r| &r.1) { if !places.iter().any(|p| p.name == *f) && !flats(&s) { return Err(Error::new(f.span(), format!("`{name}` has no field `{f}`"))) } }
    let (items, takes, names): (Vec<_>, Vec<_>, Vec<_>) = places.into_iter().map(|p| (p.item, p.take, p.name)).fold((vec![], vec![], vec![]), |mut o, p| { o.0.push(p.0); o.1.push(p.1); o.2.push(p.2); o });
    let (n, reads, facts, gone, open) = (a.name.as_ref().map_or(name.to_string(), LitStr::value), a.reads(), &a.facts, strs(&a.gone), a.open);
    let (beyond, more) = (a.beyond, rest.as_ref().map(|r| quote!(m.extend(self.#r.clone());)));
    let checks = names.iter().enumerate().map(|(i, f)| quote_spanned!(f.span()=> const _: () = ::form::check_item(<#name as ::form::FormRecord>::ITEMS, #i, <#name as ::form::Form>::READS);));
    let rest = rest.map(|r| quote!(, #r: f.rest()));
    let lock = lock::root_and_rows(&name, &n, a.id.as_ref())?;
    let give = a.output.then(|| { let k: Vec<_> = names.iter().map(|n| n.unraw().to_string()).collect(); quote!(impl ::form::Give for #name { fn give(&self) -> ::form::Json { let mut m = ::form::JsonMap::new(); #(m.insert(#k.into(), ::form::Give::give(&self.#names));)* #more m.into() } }) });
    Ok(quote! {
        #s
        impl ::form::FormRecord for #name {
            const ITEMS: &'static [::form::Item] = &[#(#items),*]; const FACTS: &'static [::form::Fact] = &[#(#facts),*];
            fn take_fields(f: &mut ::form::Fields) -> ::core::result::Result<Self, ::form::Defect> { Ok(#name { #(#names: #takes),* #rest }) }
        }
        impl ::form::Form for #name {
            const KIND: ::form::Kind = ::form::Kind::Record; const NAME: &'static str = #n; const READS: &'static [(::form::Str, ::form::Kind)] = #reads;
            const SHAPE: &'static ::form::Shape = { static TABLE: ::form::Shape = ::form::Shape::Record(::form::Record { name: ::form::Str::S(#n), reads: ::form::Seq::S(<#name as ::form::Form>::READS), items: ::form::Seq::S(<#name as ::form::FormRecord>::ITEMS), facts: ::form::Seq::S(<#name as ::form::FormRecord>::FACTS), gone: #gone, open: #open, beyond: #beyond }); &TABLE };
            fn take(n: ::form::Node) -> ::core::result::Result<Self, ::form::Defect> { <Self as ::form::FormRecord>::take_fields(&mut n.record()?) }
        }
        const _: () = ::form::check_type(<#name as ::form::Form>::SHAPE); #(#checks)* #give #lock #patch
    })
}
fn flats(s: &ItemStruct) -> bool { s.fields.iter().any(|f| f.attrs.iter().any(|a| a.path().is_ident("flat") || a.path().is_ident("cases"))) }
/// The update form of a record: the same questions, each kept, cleared or set.
fn patched(p: &Ident, s: &ItemStruct) -> Result<TokenStream> {
    let mut e = s.clone();
    e.ident = p.clone();
    for f in e.fields.iter_mut() { if f.attrs.iter().any(|a| ["cases", "when", "flat"].iter().any(|n| a.path().is_ident(n))) { return Err(Error::new(f.span(), "a patch form keeps or sets whole answers; put the computed case into a record of its own")) } let t = inner_of(&f.ty, "Option").unwrap_or(f.ty.clone()); f.ty = parse_quote!(::form::Patch<#t>); f.attrs.retain(|a| !a.path().is_ident("was"));
        for a in f.attrs.iter_mut() {
            if a.path().is_ident("ask") { let t = a.meta.require_list()?.tokens.clone(); a.meta = parse_quote!(ask(#t, no_default)) } // absent means "keep" here, whatever it meant there
        } }
    record(quote!(), e)
}
fn choice(args: TokenStream, mut e: ItemEnum) -> Result<TokenStream> {
    let a = Args::read(args)?;
    only(&a.said, if a.by.is_empty() { &["name", "gone", "uppercase", "outer", "output"] } else { &["by", "name", "gone"] }, "an enum (a rule between fields stands on its arm: `#[ask(ordered(a, b))]`)")?;
    if let (Some(id), false) = (&a.id, a.by.is_empty()) { return Err(Error::new(id.span(), "a computed choice is no form of its own: it is stored inside the record that holds it")) }
    let name = e.ident.clone();
    let (n, reads, count) = (a.name.as_ref().map_or(name.to_string(), LitStr::value), a.reads(), e.variants.len());
    let computed = !a.by.is_empty();
    let plain = e.variants.iter().all(|v| matches!(v.fields, Fields::Unit)) && !computed;
    let (mut arms, mut takes, mut keys, mut idents, mut checks, mut gives) = (vec![], vec![], vec![], vec![], vec![], vec![]);
    for (i, v) in e.variants.iter_mut().enumerate() {
        let rust = v.ident.to_string();
        let mut between = vec![];
        let (mut key, mut label, mut when, mut old, mut was_when, mut facts) = (if a.upper { rust.to_uppercase() } else { snake(&rust) }, title(&rust), None, vec![], vec![], vec![]);
        for at in std::mem::take(&mut v.attrs) {
            match at.path().get_ident().map(Ident::to_string).unwrap_or_default().as_str() {
                "when" => when = Some(cond::parse(at.meta.require_list()?.tokens.clone(), Some(&a.by))?.0),
                "was" => { let t = at.meta.require_list()?.tokens.clone(); if let Some(c) = old_rule(&t) { was_when.push(cond::old(c)?) } else if t.to_string() == "beyond = ask" { was_when.push(quote!(::form::Cond::Is(true))) } else { old.push(at.parse_args::<LitStr>().map_err(|e| Error::new(e.span(), "on an arm: \"old name\", when(old rule), when(never), when(otherwise), beyond = ask"))?) } }
                "ask" => { let mut q = Asked::default(); asked_read(&mut q, &at)?; only(&q.said, &["label", "key", "ordered", "at_least_one", "at_most_one", "given_for", "with"], "an arm")?; facts.append(&mut q.facts); between.append(&mut q.rules); if let Some(l) = q.label { label = l.value() } if let Some(k) = q.key { key = k.value() } }
                _ => v.attrs.push(at),
            }
        }
        let when = match (computed, when, i + 1 == count) {
            (false, Some(_), _) => return Err(Error::new(v.ident.span(), "an arm with `#[when(..)]` belongs to an enum with `#[form(by(..))]`; this one is chosen by the person")),
            (true, Some(_), true) => return Err(Error::new(v.ident.span(), "the last arm takes the rest and has no `when`, so that one arm always holds")),
            (true, None, false) => return Err(Error::new(v.ident.span(), "say `#[when(..)]`; only the last arm goes without")),
            (_, None, _) => quote!(None), (_, Some(w), _) => quote!(Some(#w)),
        };
        let fields = match &mut v.fields { Fields::Unit => vec![], Fields::Named(f) => {
            let mut types = a.by.clone(); types.extend(f.named.iter().filter_map(|f| Some((f.ident.clone()?, f.ty.clone()))));
            f.named.iter_mut().map(|f| field(f, &types)).collect::<Result<Vec<_>>>()? } f => return Err(Error::new(f.span(), "name the fields of the arm: each is a question")) };
        facts.extend(rules(&between, &fields.iter().map(|p| (p.name.clone(), p.key.clone())).collect::<Vec<_>>()));
        let (items, take, names): (Vec<_>, Vec<_>, Vec<_>) = fields.into_iter().fold((vec![], vec![], vec![]), |mut o, p| { o.0.push(p.item); o.1.push(p.take); o.2.push(p.name); o });
        for (j, f) in names.iter().enumerate() { checks.push(quote_spanned!(f.span()=> const _: () = ::form::check_item(<#name>::ARMS[#i].items.s(), #j, <#name as ::form::Form>::READS);)) }
        let (was_when, facts) = (seq(&was_when), seq(&facts));
        let (id, r, k, l, old, items) = (&v.ident, str_(&rust), str_(&key), str_(&label), strs(&old), seq(&items));
        arms.push(quote!(::form::Arm { rust: #r, key: #k, label: #l, when: #when, was: #old, was_when: #was_when, facts: #facts, items: #items }));
        gives.push(quote!(#name::#id { #(#names),* } => { #[allow(unused_mut)] let mut m = ::form::JsonMap::new(); #({ let k = ::core::stringify!(#names); m.insert(k.trim_start_matches("r#").into(), ::form::Give::give(#names)); })* (#key, m) }));
        takes.push(quote!(#key => Ok(#name::#id { #(#names: #take),* })));
        idents.push(id.clone()); keys.push(key);
    }
    let gone = strs(&a.gone);
    let wire = if plain { quote!(Name) } else if a.outer { quote!(Outer) } else { quote!(Tagged) };
    let (kind, shape) = if computed { (quote!(Cases), quote!(::form::Shape::Cases { name: ::form::Str::S(#n), reads: ::form::Seq::S(#reads), arms: ::form::Seq::S(#name::ARMS), gone: #gone })) }
        else { (quote!(Choice), quote!(::form::Shape::Choice { name: ::form::Str::S(#n), wire: ::form::Wire::#wire, arms: ::form::Seq::S(#name::ARMS), gone: #gone })) };
    let lock = if computed { quote!() } else { lock::root_and_rows(&name, &n, a.id.as_ref())? };
    let how = if plain { quote!({ let _ = m; k.into() }) } else if a.outer { quote!({ let mut o = ::form::JsonMap::new(); o.insert(k.into(), m.into()); o.into() }) } else { quote!({ let mut o = ::form::JsonMap::new(); o.insert("mode".into(), k.into()); if !m.is_empty() { o.insert("value".into(), m.into()); } o.into() }) };
    let give = a.output.then(|| quote!(impl ::form::Give for #name { fn give(&self) -> ::form::Json { let (k, m): (&str, ::form::JsonMap<::std::string::String, ::form::Json>) = match self { #(#gives)* }; #how } }));
    let span = name.span();
    let check = quote_spanned!(span=> const _: () = ::form::check_type(<#name as ::form::Form>::SHAPE););
    Ok(quote! {
        #e
        impl #name { #[doc(hidden)] pub const ARMS: &'static [::form::Arm] = &[#(#arms),*]; pub const fn key(&self) -> &'static str { match self { #(Self::#idents { .. } => #keys),* } } }
        impl ::form::Form for #name {
            const KIND: ::form::Kind = ::form::Kind::#kind; const NAME: &'static str = #n; const READS: &'static [(::form::Str, ::form::Kind)] = #reads; const SHAPE: &'static ::form::Shape = { static TABLE: ::form::Shape = #shape; &TABLE };
            fn take(n: ::form::Node) -> ::core::result::Result<Self, ::form::Defect> { let (arm, mut fields) = n.choice()?; #[allow(unused_variables)] let f = &mut fields; match &*arm { #(#takes,)* o => Err(::form::Defect(::std::format!("no arm `{o}`"))) } }
        }
        #check #(#checks)* #give #lock
    })
}
#[allow(dead_code)] fn _span(_: Span) {}
