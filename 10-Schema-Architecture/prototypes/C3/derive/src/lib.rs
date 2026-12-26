//! `#[derive(Form)]`. It emits one const table, `take`, `give`, typed handles for every name the
//! author wrote, and, for a root with `sealed`, the audit against the last edition.
use proc_macro2::{Span, TokenStream};
use quote::{format_ident, quote, quote_spanned};
use std::cell::Cell;
use syn::parse::{Parse, ParseStream};
use syn::punctuated::Punctuated;
use syn::spanned::Spanned;
use syn::{Attribute, Data, DeriveInput, Error, Expr, Fields, Ident, Lit, Result, Token, Type};

#[proc_macro_derive(Form, attributes(form, ask))]
pub fn form(input: proc_macro::TokenStream) -> proc_macro::TokenStream {
    let input = syn::parse_macro_input!(input as DeriveInput);
    expand(input)
        .unwrap_or_else(|e| e.to_compile_error())
        .into()
}

// ---------- `name`, `name = expr`, `name(..)` ----------
struct Item {
    /// A word that nobody has read is an error at the end.
    read: Cell<bool>,
    name: Ident,
    set: Option<Expr>,
    call: Option<TokenStream>,
}
impl Parse for Item {
    fn parse(s: ParseStream) -> Result<Self> {
        let name = s.parse()?;
        let (mut set, mut call) = (None, None);
        if s.peek(Token![=]) {
            s.parse::<Token![=]>()?;
            set = Some(s.parse()?)
        } else if s.peek(syn::token::Paren) {
            let inner;
            syn::parenthesized!(inner in s);
            call = Some(inner.parse()?)
        }
        Ok(Item {
            read: Cell::new(false),
            name,
            set,
            call,
        })
    }
}
type Items = Punctuated<Item, Token![,]>;
struct Words(Vec<Item>);
impl Words {
    fn read(attrs: &[Attribute], which: &str, known: &[&str]) -> Result<Words> {
        let other = if which == "ask" { "form" } else { "ask" };
        if let Some(a) = attrs.iter().find(|a| a.path().is_ident(other)) {
            return Err(Error::new(
                a.span(),
                format!("nobody reads `#[{other}(..)]` here; this place has `#[{which}(..)]`"),
            ));
        }
        let mut all = vec![];
        for a in attrs.iter().filter(|a| a.path().is_ident(which)) {
            all.extend(a.parse_args_with(Items::parse_terminated)?)
        }
        for i in &all {
            if !known.contains(&i.name.to_string().as_str()) {
                let list = known.join("`, `");
                return Err(Error::new(
                    i.name.span(),
                    format!("unknown word; known are `{list}`"),
                ));
            }
        }
        Ok(Words(all))
    }
    /// Whoever asks for a word has read it. A second one of the same name stays unread.
    fn get(&self, n: &str) -> Option<&Item> {
        let i = self.0.iter().find(|i| i.name == n)?;
        i.read.set(true);
        Some(i)
    }
    fn done(&self, place: &str) -> Result<()> {
        match self.0.iter().find(|i| !i.read.get()) {
            Some(i) => Err(Error::new(
                i.name.span(),
                format!("nobody reads `{}` on {place}", i.name),
            )),
            None => Ok(()),
        }
    }
    fn all<'a>(&'a self, n: &'a str) -> impl Iterator<Item = &'a Item> {
        self.0
            .iter()
            .filter(move |i| i.name == n)
            .inspect(|i| i.read.set(true))
    }
    fn text(&self, n: &str) -> Result<String> {
        match self.get(n) {
            None => Ok(String::new()),
            Some(i) => match &i.set {
                Some(Expr::Lit(l)) if let Lit::Str(s) = &l.lit => Ok(s.value()),
                Some(Expr::Path(p)) if p.path.get_ident().is_some() => Ok(quote!(#p).to_string()),
                _ => Err(Error::new(i.name.span(), "expected a text")),
            },
        }
    }
}
fn doc(attrs: &[Attribute]) -> String {
    let line = |a: &Attribute| match &a.meta {
        syn::Meta::NameValue(m) if m.path.is_ident("doc") => match &m.value {
            Expr::Lit(l) if let Lit::Str(s) = &l.lit => Some(s.value().trim().to_owned()),
            _ => None,
        },
        _ => None,
    };
    attrs
        .iter()
        .filter_map(line)
        .collect::<Vec<_>>()
        .join(" ")
        .trim()
        .to_owned()
}
fn title(id: &str) -> String {
    let s = id.replace('_', " ");
    let mut c = s.chars();
    c.next()
        .map(|f| f.to_uppercase().chain(c).collect())
        .unwrap_or_default()
}
fn snake(id: &str) -> String {
    let mut out = String::new();
    for (i, c) in id.chars().enumerate() {
        if c.is_uppercase() && i > 0 {
            out.push('_')
        }
        out.extend(c.to_lowercase())
    }
    out
}

// ---------- values ----------
fn give(ty: &Type, e: &Expr) -> TokenStream {
    let span = e.span();
    let e = owned(e);
    quote_spanned!(span=> || <#ty as f::Ask>::give(&(#e)))
}
fn owned(e: &Expr) -> TokenStream {
    match e {
        Expr::Lit(l) if matches!(l.lit, Lit::Str(_)) => quote!(::std::string::String::from(#e)),
        _ => quote!(#e),
    }
}
/// What rustc may compare of a default.
fn lit(e: &Expr) -> TokenStream {
    match e {
        Expr::Lit(l) => match &l.lit {
            Lit::Int(_) => quote!(f::Lit::Int(#e as i128)),
            Lit::Bool(_) => quote!(f::Lit::Bool(#e)),
            Lit::Str(_) => quote!(f::Lit::Text(#e)),
            _ => quote!(f::Lit::Other),
        },
        Expr::Path(p) if p.path.segments.len() > 1 => match key_const(&p.path) {
            Some(k) => quote!(f::Lit::Key(#k)),
            None => quote!(f::Lit::Other),
        },
        _ => quote!(f::Lit::Other),
    }
}
/// `Method::Get` -> `Method::KEY_Get`, a const that the derive of `Method` makes.
fn key_const(p: &syn::Path) -> Option<syn::Path> {
    let mut p = p.clone();
    let last = p.segments.last_mut()?;
    let name = last.ident.to_string();
    if !name.chars().any(char::is_lowercase) {
        return None;
    }
    last.ident = Ident::new(&format!("KEY_{name}"), last.ident.span());
    Some(p)
}
fn num(e: Option<&Expr>) -> TokenStream {
    let float = |e: &Expr| {
        let e = if let Expr::Unary(u) = e { &u.expr } else { e };
        matches!(e, Expr::Lit(l) if matches!(l.lit, Lit::Float(_)))
    };
    match e {
        None => quote!(f::Num::Open),
        Some(e) if float(e) => quote!(f::Num::Real(#e)),
        Some(e) => quote!(f::Num::Int(#e as i128)),
    }
}
/// The words that limit one value; they stand on a field, and in `each(..)` on the rows of a list.
const LIMITS: &[&str] = &["limit", "length", "matches", "format", "max_bytes", "accept", "max_size", "check"];
/// `(limits, does it speak about a file)`.
fn limits(w: &Words) -> Result<(Vec<TokenStream>, bool)> {
    let mut out = vec![];
    for (word, kind) in [("limit", "range"), ("length", "length")] {
        for i in w.all(word) {
            out.push(minmax(kind, i)?)
        }
    }
    let set = |i: &Item, want: &str| -> Result<Expr> {
        i.set.clone().ok_or_else(|| Error::new(i.name.span(), format!("expected {want}")))
    };
    for i in w.all("matches") {
        let e = set(i, "a text")?;
        let re = regex_of(&e)?;
        out.push(quote!(f::Limit { id: "pattern", args: f::Args::Re(#re) }))
    }
    if w.0.iter().any(|i| i.name == "format") {
        let (is, known) = (w.text("format")?, nebula_form::formats());
        if !known.contains(&is.as_str()) {
            let span = w.get("format").map_or(Span::call_site(), |i| i.name.span());
            return Err(Error::new(span, format!("known formats are `{}`", known.join("`, `"))));
        }
        let args = format!("{{\"is\": \"{is}\"}}");
        out.push(quote!(f::Limit { id: "format", args: f::Args::Json(#args) }))
    }
    for i in w.all("max_bytes") {
        let e = set(i, "a number of bytes")?;
        let Expr::Lit(syn::ExprLit { lit: Lit::Int(n), .. }) = &e else {
            return Err(Error::new(e.span(), "expected a number of bytes"));
        };
        let args = format!("{{\"max\": {}}}", n.base10_parse::<u64>()?);
        out.push(quote!(f::Limit { id: "max_bytes", args: f::Args::Json(#args) }))
    }
    let (accept, max) = (w.get("accept"), w.get("max_size"));
    let file = accept.is_some() || max.is_some();
    if file {
        let accept = match accept.and_then(|i| i.call.clone()) {
            Some(a) => quote!(&[#a]),
            None => quote!(&["*/*"]),
        };
        let max = max
            .and_then(|i| i.set.as_ref())
            .map_or(quote!(u64::MAX), |e| quote!(#e));
        out.push(quote!(f::file(#accept, #max)));
    }
    for i in w.all("check") {
        let c = &i.call;
        out.push(quote!({ #[allow(unused_imports)] use f::between; #c }))
    }
    Ok((out, file))
}
fn minmax(id: &str, i: &Item) -> Result<TokenStream> {
    match &i.set {
        Some(Expr::Range(r))
            if matches!(r.limits, syn::RangeLimits::Closed(_)) || r.end.is_none() =>
        {
            let (a, b) = (num(r.start.as_deref()), num(r.end.as_deref()));
            Ok(quote!(f::Limit { id: #id, args: f::Args::MinMax(#a, #b) }))
        }
        _ => Err(Error::new(i.name.span(), "expected a range like `1..=10`")),
    }
}
fn regex_of(e: &Expr) -> Result<&Expr> {
    if let Expr::Lit(l) = e
        && let Lit::Str(s) = &l.lit
    {
        return match regex::Regex::new(&s.value()) {
            Ok(_) => Ok(e),
            Err(why) => Err(Error::new(e.span(), why.to_string())),
        };
    }
    Err(Error::new(e.span(), "expected a pattern as a text"))
}

// ---------- names of fields ----------
/// `a.b.0`-free path of fields: its text and the typed handle `&s.a.b`.
fn dotted(e: &Expr) -> Result<(String, TokenStream)> {
    match e {
        Expr::Path(p) if let Some(i) = p.path.get_ident() => {
            Ok((i.to_string(), quote_spanned!(i.span()=> s.#i)))
        }
        Expr::Field(m) => {
            let (text, way) = dotted(&m.base)?;
            let syn::Member::Named(n) = &m.member else {
                return Err(Error::new(m.member.span(), "expected a field"));
            };
            Ok((format!("{text}.{n}"), quote_spanned!(n.span()=> #way.#n)))
        }
        Expr::Paren(p) => dotted(&p.expr),
        _ => Err(Error::new(
            e.span(),
            "expected a field, or fields with dots",
        )),
    }
}
/// A condition as data, with every field and value checked by rustc through `me`.
fn cond(e: &Expr, me: &Ident) -> Result<TokenStream> {
    use syn::BinOp::*;
    Ok(match e {
        Expr::Paren(p) => cond(&p.expr, me)?,
        Expr::Unary(u) if matches!(u.op, syn::UnOp::Not(_)) => {
            let c = cond(&u.expr, me)?;
            quote!(f::C::Not(&#c))
        }
        Expr::Binary(b) if matches!(b.op, And(_) | Or(_)) => {
            let (l, r) = (cond(&b.left, me)?, cond(&b.right, me)?);
            let word = if matches!(b.op, And(_)) {
                quote!(All)
            } else {
                quote!(Any)
            };
            quote!(f::C::#word(&[#l, #r]))
        }
        Expr::Binary(b) if matches!(b.op, Eq(_) | Ne(_)) => {
            let ((text, way), v) = (dotted(&b.left)?, owned(&b.right));
            let c = quote_spanned!(b.left.span()=> f::C::Is(#text, || f::give_like(|s: &#me| &#way, #v)));
            if matches!(b.op, Ne(_)) {
                quote!(f::C::Not(&#c))
            } else {
                c
            }
        }
        Expr::Binary(b) if matches!(b.op, Gt(_) | Ge(_) | Lt(_) | Le(_)) => {
            let ((text, way), v) = (dotted(&b.left)?, owned(&b.right));
            let than = match b.op {
                Gt(_) => quote!(Gt),
                Ge(_) => quote!(Gte),
                Lt(_) => quote!(Lt),
                _ => quote!(Lte),
            };
            quote_spanned!(b.left.span()=> f::C::Order(#text, f::Than::#than, || f::give_like(|s: &#me| &#way, #v)))
        }
        Expr::MethodCall(m) if m.method == "matches" && m.args.len() == 1 => {
            let (text, _) = dotted(&m.receiver)?;
            let re = regex_of(&m.args[0])?;
            quote!(f::C::Matches(#text, #re))
        }
        Expr::MethodCall(m) if m.method == "given" => {
            let (text, _) = dotted(&m.receiver)?;
            quote!(f::C::Given(#text))
        }
        Expr::Macro(m) if m.mac.path.is_ident("matches") => {
            let (field, pat) = m.mac.parse_body_with(|s: ParseStream| {
                let field: Expr = s.parse()?;
                s.parse::<Token![,]>()?;
                Ok((field, syn::Pat::parse_single(s)?))
            })?;
            let path = match &pat {
                syn::Pat::Struct(p) => &p.path,
                syn::Pat::TupleStruct(p) => &p.path,
                syn::Pat::Path(p) => &p.path,
                _ => return Err(Error::new(pat.span(), "expected one alternative")),
            };
            let key = key_const(path)
                .ok_or_else(|| Error::new(path.span(), "expected an alternative"))?;
            let (text, _) = dotted(&field)?;
            quote!(f::C::Tag(#text, #key))
        }
        Expr::Path(_) | Expr::Field(_) => {
            let (text, way) = dotted(e)?;
            quote!(f::C::Is(#text, || f::give_like(|s: &#me| &#way, true)))
        }
        _ => {
            let help = "a condition is made of `a == v`, `a != v`, `a > v` (`>=`, `<`, `<=`), `a.matches(\"..\")`, `a.given()`, `matches!(a, E::V { .. })`, `!`, `&&`, `||`";
            return Err(Error::new(e.span(), help));
        }
    })
}
/// Handles for the words that carry no value.
fn proofs(e: &Expr, me: &Ident, out: &mut Vec<TokenStream>) {
    match e {
        Expr::Paren(p) => proofs(&p.expr, me, out),
        Expr::Unary(u) => proofs(&u.expr, me, out),
        Expr::Binary(b) => {
            use syn::BinOp::*;
            if let (Gt(_) | Ge(_) | Lt(_) | Le(_), Ok((_, way))) = (&b.op, dotted(&b.left)) {
                out.push(quote_spanned!(b.left.span()=> f::in_order(|s: &#me| &#way);))
            }
            proofs(&b.left, me, out);
            proofs(&b.right, me, out)
        }
        Expr::MethodCall(m) => {
            if let Ok((_, way)) = dotted(&m.receiver) {
                let word = if m.method == "matches" {
                    quote!(decides)
                } else {
                    quote!(field)
                };
                out.push(quote!(f::#word(|s: &#me| &#way);))
            }
        }
        Expr::Macro(m) => {
            let field = m.mac.parse_body_with(|s: ParseStream| {
                let e: Expr = s.parse()?;
                s.parse::<Token![,]>()?;
                Ok((e, syn::Pat::parse_single(s)?))
            });
            if let Ok((e, pat)) = field
                && let Ok((_, way)) = dotted(&e)
            {
                out.push(quote!(let _ = |s: &#me| matches!(#way, #pat);))
            }
        }
        _ => {}
    }
}

// ---------- a record: a struct or the fields of a variant ----------
const FIELD: &[&str] = &[
    "key",
    "absent",
    "start",
    "limit",
    "length",
    "matches",
    "unique_by",
    "check",
    "when",
    "must",
    "within",
    "was",
    "follow",
    "breaks",
    "fixed",
    "by_hand",
    "empty",
    "each",
    "format",
    "max_bytes",
    "later",
    "label",
    "help",
    "example",
    "group",
    "look",
    "flat",
    "rest",
    "case",
    "loads",
    "accept",
    "max_size",
];
struct Record {
    /// Before the fields are taken: which alternatives of computed enums are picked.
    first: TokenStream,
    table: TokenStream,
    take: TokenStream,
    give: TokenStream,
    names: Vec<Ident>,
    proofs: Vec<TokenStream>,
}
fn mentions(t: TokenStream, own: &Ident) -> bool {
    t.into_iter().any(|t| match t {
        proc_macro2::TokenTree::Ident(i) => i == *own,
        proc_macro2::TokenTree::Group(g) => mentions(g.stream(), own),
        _ => false,
    })
}
fn face(
    w: &Words,
    attrs: &[Attribute],
    id: &str,
    start: TokenStream,
    loads: TokenStream,
) -> Result<TokenStream> {
    let or = |a: String, b: String| if a.is_empty() { b } else { a };
    let (label, help) = (
        or(w.text("label")?, title(id)),
        or(w.text("help")?, doc(attrs)),
    );
    let (example, group, look) = (w.text("example")?, w.text("group")?, w.text("look")?);
    Ok(
        quote!(f::Face { label: #label, help: #help, example: #example, group: #group, look: #look, start: #start, loads: #loads }),
    )
}
fn record(
    me: &Ident,
    own: &Ident,
    name: &str,
    fields: &syn::FieldsNamed,
    w: &Words,
    alternative: &str,
) -> Result<Record> {
    let mut first = vec![];
    let (mut rows, mut takes, mut gives) = (vec![], vec![], vec![]);
    let (mut names, mut proofs_, mut within) = (vec![], vec![], vec![]);
    let (mut keys, mut far, mut after) = (vec![], vec![], vec![]);
    for fd in &fields.named {
        let Some(id) = fd.ident.clone() else { continue };
        let (ty, span) = (&fd.ty, fd.ty.span());
        let w = Words::read(&fd.attrs, "ask", FIELD)?;
        let rust = id.to_string();
        let (flat, rest) = (w.get("flat").is_some(), w.get("rest").is_some());
        if flat || rest {
            // It has no place of its own, so nothing can be said about its place.
            w.done(if flat {
                "a `flat` field: say it on the fields of the struct"
            } else {
                "a `rest` field"
            })?;
            let face = face(
                &w,
                &[],
                &rust,
                quote!(::core::option::Option::None),
                quote!(::core::option::Option::None),
            )?;
            rows.push(quote!(f::Row {
                rust: #rust, key: "", ty: <#ty as f::Ask>::TY, absent: f::Absence::Must, limits: &[], each: &[], when: ::core::option::Option::None,
                must_when: ::core::option::Option::None, outside: f::Outside::Anything, empty: false, was: "", table: &[], follow: false, breaks: "", flat: #flat, rest: #rest, cases: &[], face: #face,
            }));
            if flat {
                takes.push(quote!(#id: f::pick_flat(&mut o)?));
            } else {
                after.push(
                    quote!(#id: f::Ask::take(::core::option::Option::Some(f::Tree::Object(o)))?),
                );
            }
            gives.push(quote!(f::spread(&mut o, <#ty as f::Ask>::tree(#id));));
            names.push(id);
            continue;
        }
        let key = match w.text("key")? {
            k if k.is_empty() => rust.trim_start_matches("r#").to_owned(),
            k => k,
        };
        if keys.contains(&key) {
            return Err(Error::new(
                id.span(),
                format!("two fields have the key `{key}`"),
            ));
        }
        let (mut limits, file) = limits(&w)?;
        if file {
            proofs_.push(quote_spanned!(span=> f::is_file::<#ty>();));
        }
        let mut each = vec![];
        if let Some(i) = w.get("each") {
            let items = syn::parse::Parser::parse2(Items::parse_terminated, i.call.clone().unwrap_or_default())?;
            let ew = Words(items.into_iter().collect());
            if let Some(i) = ew.0.iter().find(|i| !LIMITS.contains(&i.name.to_string().as_str())) {
                let list = LIMITS.join("`, `");
                return Err(Error::new(i.name.span(), format!("`each(..)` knows `{list}`")));
            }
            let (more, file) = self::limits(&ew)?;
            ew.done("the rows of this field")?;
            each = more;
            if file {
                proofs_.push(quote_spanned!(span=> f::is_file::<<#ty as f::Rows>::Of>();));
            }
            proofs_.push(quote_spanned!(span=> const _: () = f::sound(#rust, &<<#ty as f::Rows>::Of as f::Ask>::TY, &[#(#each),*], f::Absence::Must);))
        }
        for i in w.all("unique_by") {
            let (text, _) = dotted(
                i.set
                    .as_ref()
                    .ok_or_else(|| Error::new(i.name.span(), "expected a field"))?,
            )?;
            let parts = text.split('.').map(|p| Ident::new(p, i.name.span()));
            proofs_.push(quote!(f::field(|s: &#me| &s.#id[0] #(.#parts)*);));
            limits.push(quote!(f::Limit { id: "unique_by", args: f::Args::Fields(&[#text]) }))
        }
        let optional = inside(ty, "Option").is_some();
        let must_when = match w.get("must").and_then(|i| i.call.clone()) {
            Some(call) => {
                let e: Expr = syn::parse2(call)?;
                proofs(&e, me, &mut proofs_);
                proofs_.push(quote_spanned!(span=> f::optional(|s: &#me| &s.#id);));
                let c = cond(&e, me)?;
                quote!(::core::option::Option::Some(#c))
            }
            None => quote!(::core::option::Option::None),
        };
        let owed_always = w.get("must").is_some_and(|i| i.call.is_none());
        let when = match w.get("when") {
            Some(i) => {
                let e: Expr = syn::parse2(i.call.clone().unwrap_or_default())?;
                proofs(&e, me, &mut proofs_);
                proofs_.push(quote_spanned!(span=> f::optional(|s: &#me| &s.#id);));
                let c = cond(&e, me)?;
                quote!(::core::option::Option::Some(#c))
            }
            None => quote!(::core::option::Option::None),
        };
        let absent = match (w.get("absent"), w.get("must")) {
            (Some(a), _) if optional && w.get("when").is_none() => {
                return Err(Error::new(
                    a.name.span(),
                    "with `absent` the code always gets a value: write the type without `Option`",
                ));
            }
            (Some(a), _) => {
                let e = a
                    .set
                    .as_ref()
                    .ok_or_else(|| Error::new(a.name.span(), "expected a value"))?;
                // While it is asked, silence means this; while it is not, the code gets `None`.
                let (l, g) = (lit(e), give(inside(ty, "Option").unwrap_or(ty), e));
                quote!(f::Absence::Means(#l, #g))
            }
            (None, Some(_)) if owed_always => quote!(f::Absence::Must),
            _ => quote_spanned!(span=> <#ty as f::Ask>::ABSENT),
        };
        let start = match w.get("start").and_then(|i| i.set.as_ref()) {
            Some(e) => {
                let g = give(ty, e);
                quote!(::core::option::Option::Some(#g))
            }
            None => quote!(::core::option::Option::None),
        };
        let (mut was, mut table) = (w.text_or_first("was")?, vec![]);
        if let Some(i) = w.get("was").filter(|i| i.call.is_some()) {
            let args = syn::parse::Parser::parse2(
                Punctuated::<Expr, Token![,]>::parse_terminated,
                i.call.clone().unwrap_or_default(),
            )?;
            for pair in args.iter().skip(1) {
                let Expr::Assign(a) = pair else {
                    return Err(Error::new(pair.span(), "expected `old = new`"));
                };
                let (l, r) = (&a.left, give(ty, &a.right));
                table.push(quote!((|| f::serde_json::Value::from(#l), #r)))
            }
        }
        if !was.is_empty() && !was.starts_with('/') {
            was = format!("/{was}")
        }
        for i in w.all("within") {
            for one in syn::parse::Parser::parse2(
                Punctuated::<Within, Token![,]>::parse_terminated,
                i.call.clone().unwrap_or_default(),
            )? {
                let (inner, _) = dotted(&one.target)?;
                let (mut way, mut of) = (quote!(s.#id), ty);
                if let Some(t) = inside(ty, "Option") {
                    way = quote!(#way.as_ref().unwrap());
                    of = t
                }
                if is_list(of) {
                    way = quote!(#way[0])
                }
                for p in inner.split('.') {
                    let p = Ident::new(p, one.target.span());
                    way = quote_spanned!(one.target.span()=> #way.#p)
                }
                proofs(&one.when, me, &mut proofs_);
                proofs_.push(quote_spanned!(one.target.span()=> f::optional(|s: &#me| &#way);));
                let (target, c) = (format!("{rust}.{inner}"), cond(&one.when, me)?);
                within.push(quote!((#target, #c)))
            }
        }
        let mut loads = quote!(::core::option::Option::None);
        if let Some(i) = w.get("loads") {
            for one in syn::parse::Parser::parse2(
                Punctuated::<LoadsOf, Token![,]>::parse_terminated,
                i.call.clone().unwrap_or_default(),
            )? {
                let (loader, mut names_, mut ways) = (&one.loader, vec![], vec![]);
                for a in &one.needs {
                    let (text, way) = dotted(a)?;
                    names_.push(text);
                    ways.push(quote_spanned!(a.span()=> f::the(&#way)))
                }
                proofs_.push(
                    quote_spanned!(loader.span()=> f::needs::<#loader, #me>(|s| (#(#ways,)*));),
                );
                let l = quote!(f::Loads { id: <#loader as f::Load>::ID, needs: &[#(#names_),*] });
                match one.target {
                    Some(t) => {
                        let (inner, _) = dotted(&t)?;
                        let parts = inner.split('.').map(|p| Ident::new(p, t.span()));
                        let first = if is_list(ty) {
                            quote!(s.#id[0])
                        } else {
                            quote!(s.#id)
                        };
                        proofs_.push(
                            quote_spanned!(t.span()=> f::field(|s: &#me| &#first #(.#parts)*);),
                        );
                        let target = format!("{rust}.{inner}");
                        far.push(quote!((#target, #l)))
                    }
                    None => loads = quote!(::core::option::Option::Some(#l)),
                }
            }
        }
        let mut cases = vec![];
        if let Some(i) = w.get("case") {
            for one in syn::parse::Parser::parse2(
                Punctuated::<Case, Token![,]>::parse_terminated,
                i.call.clone().unwrap_or_default(),
            )? {
                let (tag, key) = (&one.tag, format_ident!("KEY_{}", one.tag));
                let Type::Path(p) = ty else {
                    return Err(Error::new_spanned(ty, "expected a computed enum"));
                };
                let mut arm = p.path.clone();
                arm.segments.push(tag.clone().into());
                proofs_.push(
                    quote_spanned!(tag.span()=> let _ = |s: &#me| matches!(s.#id, #arm { .. });),
                );
                let c = match &one.when {
                    Some(e) => {
                        proofs(e, me, &mut proofs_);
                        let c = cond(e, me)?;
                        quote!(::core::option::Option::Some(#c))
                    }
                    None => quote!(::core::option::Option::None),
                };
                cases.push(quote!((<#ty>::#key, #c)))
            }
        }
        let outside = match (w.get("by_hand"), w.get("fixed")) {
            (Some(i), Some(_)) => {
                return Err(Error::new(
                    i.name.span(),
                    "`by_hand` (nothing from outside) says more than `fixed` (no program): write one",
                ));
            }
            (Some(_), _) => quote!(Nothing),
            (_, Some(_)) => quote!(Data),
            _ => quote!(Anything),
        };
        let (empty, follow) = (w.get("empty").is_some(), w.get("follow").is_some());
        if empty {
            // Only for the sentence of rustc: `empty` is for texts.
            proofs_.push(quote_spanned!(span=> const _: () = f::sound(#rust, &<#ty as f::Ask>::TY, &[f::Limit { id: "empty", args: f::Args::Json("") }], f::Absence::Must);))
        }
        let breaks = w.text("breaks")?;
        let face = face(&w, &fd.attrs, &rust, start, loads)?;
        let later = w.get("later").is_some() || mentions(quote!(#ty), own);
        let plain = quote_spanned!(span=> <#ty as f::Ask>::TY);
        let the_ty = if later {
            quote!(f::Ty::Later(|| #plain))
        } else {
            plain.clone()
        };
        if !limits.is_empty() {
            proofs_.push(quote_spanned!(span=> const _: () = f::sound(#rust, &#plain, &[#(#limits),*], #absent);))
        }
        w.done("this field")?;
        rows.push(quote!(f::Row {
            flat: false, rest: false, cases: &[#(#cases),*],
            rust: #rust, key: #key, ty: #the_ty, absent: #absent, limits: &[#(#limits),*], each: &[#(#each),*], when: #when,
            must_when: #must_when, outside: f::Outside::#outside, empty: #empty, was: #was, table: &[#(#table),*], follow: #follow, breaks: #breaks, face: #face,
        }));
        if cases.is_empty() {
            takes.push(quote!(#id: f::pick(&mut o, #key)?));
        } else {
            let tag = format_ident!("which_{}", id);
            first.push(quote!(let #tag = f::which(f::table_of(<Self as f::Ask>::TY, #alternative), #rust, &o)?;));
            takes.push(quote!(#id: {
                let inner = o.remove(#key);
                f::Ask::take(::core::option::Option::Some(f::tagged(#tag, inner))).map_err(|e: f::Broken| e.under(#key))?
            }));
        }
        gives
            .push(quote!(o.insert(::std::string::String::from(#key), <#ty as f::Ask>::tree(#id));));
        keys.push(key);
        names.push(id)
    }
    let mut rules = vec![];
    for i in w.all("rule") {
        let e: syn::ExprCall = syn::parse2(i.call.clone().unwrap_or_default())?;
        let func = &e.func;
        let id = quote!(#func).to_string();
        let mut fields = vec![];
        for a in &e.args {
            let (text, way) = dotted(a)?;
            if let (true, Some(b)) = (id == "ordered", e.args.iter().nth(fields.len() + 1)) {
                let b = dotted(b)?.1;
                proofs_.push(quote!(f::one_order(|s: &#me| &#way, |s: &#me| &#b);))
            }
            proofs_.push(quote!(f::field(|s: &#me| &#way);));
            fields.push(text)
        }
        rules.push(quote!(f::Limit { id: #id, args: f::Args::Fields(&[#(#fields),*]) }))
    }
    takes.extend(after);
    let dropped = dropped(w)?;
    if let Some(d) = w.get("dropped").filter(|_| w.get("id").is_none()) {
        return Err(Error::new(
            d.name.span(),
            "write `dropped` on the root, with the whole address",
        ));
    }
    Ok(Record {
        first: quote!(#(#first)*),
        table: quote!(f::Table {
            name: ::core::concat!(::core::module_path!(), "::", #name),
            rows: &[#(#rows),*], rules: &[#(#rules),*], within: &[#(#within),*], dropped: &[#(#dropped),*], loads: &[#(#far),*],
        }),
        take: quote!(#(#takes),*),
        give: quote!({ let mut o = ::std::collections::BTreeMap::new(); #(#gives)* f::Tree::Object(o) }),
        names,
        proofs: proofs_,
    })
}
struct Within {
    target: Expr,
    when: Expr,
}
impl Parse for Within {
    fn parse(s: ParseStream) -> Result<Self> {
        let first: Ident = s.parse()?;
        let mut target: Expr = syn::parse_quote!(#first);
        while s.peek(Token![.]) {
            s.parse::<Token![.]>()?;
            let n: Ident = s.parse()?;
            target = syn::parse_quote!(#target.#n)
        }
        s.parse::<Token![:]>()?;
        let word: Ident = s.parse()?;
        if word != "when" {
            return Err(Error::new(word.span(), "expected `when(..)`"));
        }
        let inner;
        syn::parenthesized!(inner in s);
        Ok(Within {
            target,
            when: inner.parse()?,
        })
    }
}
/// `Loader(a, b)` for this field, `inner.field: Loader(a, b)` for one below it.
struct LoadsOf {
    target: Option<Expr>,
    loader: syn::Path,
    needs: Vec<Expr>,
}
impl Parse for LoadsOf {
    fn parse(s: ParseStream) -> Result<Self> {
        let first: syn::Path = {
            let ahead = s.fork();
            ahead.parse()?
        };
        let mut target = None;
        let ahead = s.fork();
        if first.get_ident().is_some()
            && (dots(&ahead).is_ok() && ahead.peek(Token![:]) && !ahead.peek(Token![::]))
        {
            target = Some(dots(s)?);
            s.parse::<Token![:]>()?;
        }
        let loader = s.parse()?;
        let inner;
        syn::parenthesized!(inner in s);
        let needs = Punctuated::<Expr, Token![,]>::parse_terminated(&inner)?
            .into_iter()
            .collect();
        Ok(LoadsOf {
            target,
            loader,
            needs,
        })
    }
}
fn dots(s: ParseStream) -> Result<Expr> {
    let first: Ident = s.parse()?;
    let mut e: Expr = syn::parse_quote!(#first);
    while s.peek(Token![.]) {
        s.parse::<Token![.]>()?;
        let n: Ident = s.parse()?;
        e = syn::parse_quote!(#e.#n)
    }
    Ok(e)
}
/// `Variant: when(..)` or `Variant: otherwise`.
struct Case {
    tag: Ident,
    when: Option<Expr>,
}
impl Parse for Case {
    fn parse(s: ParseStream) -> Result<Self> {
        let tag = s.parse()?;
        s.parse::<Token![:]>()?;
        let word: Ident = s.parse()?;
        if word == "otherwise" {
            return Ok(Case { tag, when: None });
        }
        if word != "when" {
            return Err(Error::new(
                word.span(),
                "expected `when(..)` or `otherwise`",
            ));
        }
        let inner;
        syn::parenthesized!(inner in s);
        Ok(Case {
            tag,
            when: Some(inner.parse()?),
        })
    }
}
/// `Option<T>` -> `T`.
fn inside<'t>(ty: &'t Type, name: &str) -> Option<&'t Type> {
    let Type::Path(p) = ty else { return None };
    let last = p.path.segments.last().filter(|s| s.ident == name)?;
    let syn::PathArguments::AngleBracketed(a) = &last.arguments else {
        return None;
    };
    a.args.iter().find_map(|a| match a {
        syn::GenericArgument::Type(t) => Some(t),
        _ => None,
    })
}
fn is_list(ty: &Type) -> bool {
    matches!(ty, Type::Path(p) if p.path.segments.last().is_some_and(|s| s.ident == "Vec"))
}
fn dropped(w: &Words) -> Result<Vec<syn::LitStr>> {
    let mut all = vec![];
    for i in w.all("dropped") {
        all.extend(syn::parse::Parser::parse2(
            Punctuated::<syn::LitStr, Token![,]>::parse_terminated,
            i.call.clone().unwrap_or_default(),
        )?)
    }
    Ok(all)
}
impl Words {
    fn text_or_first(&self, n: &str) -> Result<String> {
        match self.get(n).and_then(|i| i.call.clone()) {
            None => self.text(n),
            Some(c) => match c
                .into_iter()
                .next()
                .map(|t| syn::parse2::<syn::LitStr>(t.into()))
            {
                Some(Ok(s)) => Ok(s.value()),
                _ => Err(Error::new(
                    Span::call_site(),
                    "expected `was(\"/old\", old = new, ..)`",
                )),
            },
        }
    }
}

// ---------- the type ----------
const TYPE: &[&str] = &[
    "id",
    "sealed",
    "unreleased",
    "rule",
    "dropped",
    "keys",
    "era",
    "computed",
];
fn expand(input: DeriveInput) -> Result<TokenStream> {
    let me = &input.ident;
    let w = Words::read(&input.attrs, "form", TYPE)?;
    let name = me.to_string();
    let (body, consts) = match &input.data {
        Data::Struct(s) => match &s.fields {
            Fields::Named(fields) => {
                let r = record(me, me, &name, fields, &w, "")?;
                let (first, table, take, give, names, proofs) =
                    (r.first, r.table, r.take, r.give, r.names, r.proofs);
                let body = quote! {
                    impl f::Ask for #me {
                        const TY: f::Ty = f::Ty::Record(&#table);
                        const ABSENT: f::Absence = f::Absence::Must;
                        fn take(v: ::core::option::Option<f::Tree>) -> ::core::result::Result<Self, f::Broken> {
                            #[allow(unused_mut)] let mut o = f::record(v)?;
                            #first
                            Ok(Self { #take })
                        }
                        fn tree(&self) -> f::Tree {
                            let Self { #(#names),* } = self;
                            #give
                        }
                    }
                    #[allow(clippy::all, unused)]
                    const _: fn() = || { #(#proofs)* };
                    const _: () = match <#me as f::Ask>::TY { f::Ty::Record(t) => f::whole(t), _ => {} };
                };
                (body, quote!())
            }
            // A name over one value; so a list or a dictionary can be a whole input.
            Fields::Unnamed(u) if u.unnamed.len() == 1 => {
                let ty = &u.unnamed[0].ty;
                let body = quote! {
                    impl f::Ask for #me {
                        const TY: f::Ty = <#ty as f::Ask>::TY;
                        const ABSENT: f::Absence = <#ty as f::Ask>::ABSENT;
                        fn take(v: ::core::option::Option<f::Tree>) -> ::core::result::Result<Self, f::Broken> {
                            <#ty as f::Ask>::take(v).map(Self)
                        }
                        fn tree(&self) -> f::Tree { <#ty as f::Ask>::tree(&self.0) }
                    }
                };
                (body, quote!())
            }
            _ => {
                return Err(Error::new(
                    me.span(),
                    "a form has named fields, or is a name over one type",
                ));
            }
        },
        Data::Enum(e) => choice(me, e, &w)?,
        Data::Union(_) => return Err(Error::new(me.span(), "a union cannot be asked")),
    };
    let root = root(me, &w)?;
    w.done("this type")?;
    Ok(quote! {
        #consts
        const _: () = {
            use ::nebula_form as f;
            #body
            #root
        };
    })
}
fn choice(me: &Ident, e: &syn::DataEnum, w: &Words) -> Result<(TokenStream, TokenStream)> {
    let upper = match w.text("keys")?.as_str() {
        "" => false,
        "UPPERCASE" => true,
        _ => return Err(Error::new(me.span(), "`keys` is \"UPPERCASE\" or nothing")),
    };
    let computed = w.get("computed").is_some();
    let plain = !computed && e.variants.iter().all(|v| matches!(v.fields, Fields::Unit));
    let (mut rows, mut takes, mut gives, mut keys, mut extra) =
        (vec![], vec![], vec![], vec![], vec![]);
    for v in &e.variants {
        // On an alternative stand words about it (`ask`) and about its fields together (`form`).
        let (asks, forms): (Vec<_>, Vec<_>) = v
            .attrs
            .iter()
            .cloned()
            .partition(|a| !a.path().is_ident("form"));
        let vw = Words::read(
            &asks,
            "ask",
            &["key", "was", "label", "help", "example", "group", "look"],
        )?;
        let fw = Words::read(&forms, "form", &["rule"])?;
        let id = &v.ident;
        let key = match vw.text("key")? {
            k if !k.is_empty() => k,
            _ if upper => snake(&id.to_string()).to_uppercase(),
            _ => snake(&id.to_string()),
        };
        let was = vw.text("was")?;
        let konst = format_ident!("KEY_{}", id);
        keys.push(quote!(#[doc(hidden)] pub const #konst: &'static str = #key;));
        let face = face(
            &vw,
            &v.attrs,
            &title(&snake(&id.to_string())),
            quote!(::core::option::Option::None),
            quote!(::core::option::Option::None),
        )?;
        let arm =
            |of: TokenStream| quote!(f::ArmRow { key: #key, was: #was, of: #of, face: #face });
        match &v.fields {
            Fields::Unit if plain => {
                let label = match vw.text("label")? {
                    l if l.is_empty() => title(&snake(&id.to_string())),
                    l => l,
                };
                for word in ["help", "example", "group", "look"] {
                    if let Some(i) = vw.get(word) {
                        return Err(Error::new(
                            i.name.span(),
                            format!("an option has only a label; nobody reads `{word}`"),
                        ));
                    }
                }
                rows.push(quote!(f::Opt { key: #key, was: #was, label: #label }));
                takes.push(quote!(#key => Ok(Self::#id)));
                gives.push(quote!(Self::#id => f::Tree::from(f::serde_json::Value::from(#key))))
            }
            Fields::Unit => {
                rows.push(arm(quote!(::core::option::Option::None)));
                takes.push(quote!(#key => Ok(Self::#id)));
                gives.push(if computed {
                    quote!(Self::#id => f::Tree::object())
                } else {
                    quote!(Self::#id => f::tagged(#key, ::core::option::Option::None))
                })
            }
            Fields::Unnamed(u) if u.unnamed.len() == 1 && !computed => {
                let ty = &u.unnamed[0].ty;
                let t = quote!(<#ty as f::Ask>::TY);
                let t = if mentions(quote!(#ty), me) {
                    quote!(f::Ty::Later(|| #t))
                } else {
                    t
                };
                rows.push(arm(quote!(::core::option::Option::Some(#t))));
                takes.push(quote!(#key => <#ty as f::Ask>::take(value).map(Self::#id).map_err(|e| e.under("value"))));
                gives.push(quote!(Self::#id(v) => f::tagged(#key, ::core::option::Option::Some(<#ty as f::Ask>::tree(v)))))
            }
            Fields::Named(fields) => {
                // The variant as a struct, so that names in its attributes have a type to be checked by.
                let handle = format_ident!("{}{}", me, id);
                let r = record(&handle, me, &format!("{me}::{id}"), fields, &fw, &key)?;
                let (first, table, take, give, names, proofs) =
                    (r.first, r.table, r.take, r.give, r.names, r.proofs);
                let members = fields
                    .named
                    .iter()
                    .map(|f| (&f.ident, &f.ty))
                    .map(|(i, t)| quote!(#i: #t));
                rows.push(arm(
                    quote!(::core::option::Option::Some(f::Ty::Record(&#table))),
                ));
                takes.push(quote!(#key => {
                    #[allow(unused_mut)] let mut o = f::record(value)?;
                    #first
                    Ok(Self::#id { #take })
                }));
                gives.push(if computed { quote!(Self::#id { #(#names),* } => #give) } else { quote!(Self::#id { #(#names),* } => f::tagged(#key, ::core::option::Option::Some(#give))) });
                extra.push(quote! {
                    #[allow(dead_code)] struct #handle { #(#members),* }
                    #[allow(clippy::all, unused)] const _: fn() = || { #(#proofs)* };
                })
            }
            _ => {
                return Err(Error::new(
                    id.span(),
                    if computed {
                        "a computed alternative has named fields or nothing"
                    } else {
                        "an alternative has named fields, one value, or nothing"
                    },
                ));
            }
        }
        vw.done("an alternative")?;
        fw.done("an alternative without fields of its own")?;
    }
    let name = me.to_string();
    let (ty, open, decides) = if plain {
        (
            quote!(f::Ty::Choice(&[#(#rows),*])),
            quote!(let tag = f::option_key(v);),
            quote!(impl f::Decides for #me { type Plain = Self; }),
        )
    } else {
        let table = quote!(f::Arms { name: ::core::concat!(::core::module_path!(), "::", #name), arms: &[#(#rows),*] });
        (
            if computed {
                quote!(f::Ty::Cases(&#table))
            } else {
                quote!(f::Ty::Union(&#table))
            },
            quote!(#[allow(unused)] let (tag, value) = f::variant(v)?;),
            quote!(),
        )
    };
    let body = quote! {
        #(#extra)*
        impl f::Ask for #me {
            const TY: f::Ty = #ty;
            const ABSENT: f::Absence = f::Absence::Must;
            fn take(v: ::core::option::Option<f::Tree>) -> ::core::result::Result<Self, f::Broken> {
                #open
                match tag.as_str() { #(#takes,)* _ => Err(f::Broken::new("one of the options")) }
            }
            fn tree(&self) -> f::Tree { match self { #(#gives),* } }
        }
        #decides
    };
    Ok((
        body,
        quote!(#[allow(non_upper_case_globals)] impl #me { #(#keys)* }),
    ))
}

/// A component's input: its name, its past and the audit.
fn root(me: &Ident, w: &Words) -> Result<TokenStream> {
    let id = w.text("id")?;
    if id.is_empty() {
        return Ok(quote!());
    }
    let span = w.get("id").map_or(me.span(), |i| i.name.span());
    let era = w
        .get("era")
        .and_then(|i| i.set.clone())
        .unwrap_or(syn::parse_quote!(0));
    let sealed = w.text("sealed")?;
    if sealed.is_empty() && w.get("unreleased").is_none() {
        return Err(Error::new(
            span,
            "say `sealed = \"forms/<id>.json\"`, or `unreleased` before the first release",
        ));
    }
    let (mut chain, mut audit) = (quote!(&[]), quote!());
    if !sealed.is_empty() {
        let at = w
            .get("sealed")
            .and_then(|i| i.set.as_ref())
            .map_or(span, |e| e.span());
        let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default();
        let file = format!("{dir}/{sealed}");
        let fail = |e: String| Error::new(at, format!("{sealed}: {e}"));
        let text = std::fs::read_to_string(&file).map_err(|e| fail(e.to_string()))?;
        let past = nebula_form::read_sealed(&text).map_err(fail)?;
        let last = past.last().ok_or_else(|| fail("no edition".into()))?;
        let rows = nebula_form::sealed_lines(&last.form);
        let n = rows.len();
        let rows = rows.iter().map(|(at, kind, absent, range, options)| {
            let absent = Ident::new(absent, Span::call_site());
            let end = |k: &str| match range[k].as_f64() {
                Some(v) => quote!(f::Num::Real(#v)),
                None => quote!(f::Num::Open),
            };
            let (min, max) = (end("min"), end("max"));
            quote!(f::SealedAt { at: #at, kind: #kind, absent: f::Was::#absent, min: #min, max: #max, options: &[#(#options),*] })
        });
        let spent = past.iter().flat_map(|e| {
            let takes = e.moves.takes.iter().map(|t| (t.from.clone(), t.to.clone()));
            takes
                .chain(e.moves.drops.iter().map(|d| (d.clone(), String::new())))
                .collect::<Vec<_>>()
        });
        let spent = spent.map(|(a, b)| quote!((#a, #b)));
        let dropped = dropped(w)?;
        audit = quote_spanned! {me.span()=>
            static PAST: f::Past = f::Past { last: &[#(#rows),*], spent: &[#(#spent),*] };
            const AUDIT: () = f::audit::<#n>(&<#me as f::Ask>::TY, &PAST, &[#(#dropped),*]);
            const _: () = AUDIT;
        };
        chain = quote! {{
            static C: ::std::sync::OnceLock<::std::vec::Vec<f::Edition>> = ::std::sync::OnceLock::new();
            // The macro has read the same file.
            C.get_or_init(|| f::read_sealed(::core::include_str!(#file)).unwrap_or_default())
        }}
    }
    Ok(quote! {
        impl f::Rooted for #me {
            const ID: &'static str = #id;
            fn chain() -> &'static [f::Edition] { #chain }
            fn edition() -> &'static f::Edition {
                static E: ::std::sync::OnceLock<f::Edition> = ::std::sync::OnceLock::new();
                E.get_or_init(|| f::lower(<Self as f::Ask>::TY, #era, Self::chain()))
            }
        }
        #audit
    })
}
