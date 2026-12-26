//! `forms.lock`: every released form, one line per place. The macro turns the lines into const rows; what they mean is `form::covers`.
use proc_macro2::{Ident, TokenStream};
use quote::{ToTokens, quote, quote_spanned};
use syn::{Error, Expr, ExprLit, Lit, LitStr, Result, UnOp};

struct Line { root: String, n: u32, id: String, at: Vec<String>, full: Vec<String>, kind: String, of: String, absent: String, limits: Vec<(String, String)>, reads: Vec<(String, String)> }
/// The same as `form::digest`: the name of a content.
fn digest(s: &str) -> String { format!("{:016x}", s.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |h, b| (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3))) }

type Lock = Option<(String, std::rc::Rc<Vec<Line>>)>;
thread_local! { static LAST: std::cell::RefCell<Option<(String, std::rc::Rc<Vec<Line>>, usize)>> = const { std::cell::RefCell::new(None) }; }
/// All forms of a crate read one file: it is parsed once, as long as its text is the same.
fn read(name: &Ident) -> Result<Lock> {
    let Ok(dir) = std::env::var("CARGO_MANIFEST_DIR") else { return Ok(None) };
    let path = format!("{dir}/{}", std::env::var("FORMS_LOCK").unwrap_or("forms.lock".into()));
    let Ok(all) = std::fs::read_to_string(&path) else { return Ok(None) };
    let print = all.bytes().fold(all.len(), |h, b| h.wrapping_mul(31).wrapping_add(b as usize));
    let had = LAST.with(|c| c.borrow().as_ref().filter(|(p, _, h)| *p == path && *h == print).map(|c| c.1.clone()));
    if let Some(l) = had { return Ok(Some((path, l))) }
    let mut heads: Vec<(String, u32, Option<String>, usize, Vec<&str>)> = vec![];
    for (i, l) in all.lines().enumerate() {
        let bad = |why: &str| Error::new(name.span(), format!("{path}:{}: {why}", i + 1));
        if l.is_empty() || l.starts_with('#') { continue }
        if let Some(h) = l.strip_prefix('[').and_then(|l| l.strip_suffix(']')) { let (id, n) = h.rsplit_once('@').ok_or_else(|| bad("`[id@release content]` is expected"))?; let (n, c) = n.split_once(' ').map_or((n, None), |(n, c)| (n, Some(c.to_owned()))); heads.push((id.to_owned(), n.parse().map_err(|_| bad("a release is a number"))?, c, i, vec![])); continue }
        heads.last_mut().ok_or_else(|| bad("a place before the first `[id@release]`"))?.4.push(l);
    }
    let mut out = vec![];
    for (root, n, said, i, lines) in heads {
        let bad = |why: &str| Error::new(name.span(), format!("{path}:{}: {why}", i + 1));
        let id = digest(&lines.join("\n"));
        if said.is_some_and(|s| s != id) { return Err(bad(&format!("`{root}@{n}` is not what was released: somebody has edited its rows. Take the section from the history, or let the release tool write a new one"))) }
        if out.iter().any(|l: &Line| l.root == root && l.id == id) { return Err(bad(&format!("`{root}@{n}` stands here twice"))) }
        for l in lines {
            let mut w = l.split('\t');
            let (at, kind, of, absent) = (w.next().unwrap_or(""), w.next().unwrap_or(""), w.next().unwrap_or(""), w.next().unwrap_or(""));
            if !at.starts_with('/') || kind.is_empty() { return Err(bad("path, kind, type, absent and limits are expected, with tabs")) }
            let full: Vec<String> = at[1..].split('/').filter(|s| !s.is_empty()).map(|s| s.replace("~1", "/").replace("~0", "~")).collect();
            let (mut at, mut k) = (vec![], 0); while k < full.len() { if full[k].starts_with('?') { k += 2 } else { at.push(full[k].clone()); k += 1 } }
            let (reads, limits): (Vec<_>, Vec<_>) = w.filter_map(|l| l.split_once('=')).map(|(a, b)| (a.to_owned(), b.to_owned())).partition(|p| p.0.starts_with('@'));
            out.push(Line { root: root.clone(), n, id: id.clone(), at, full, kind: kind.into(), of: of.into(), absent: absent.into(), limits, reads });
        }
    }
    let out = std::rc::Rc::new(out);
    LAST.with(|c| *c.borrow_mut() = Some((path.clone(), out.clone(), print)));
    Ok(Some((path, out)))
}
fn lit(e: &Expr) -> TokenStream {
    match e {
        Expr::Lit(ExprLit { lit: Lit::Int(i), .. }) => { let i: i128 = i.base10_parse().unwrap_or(0); let i = proc_macro2::Literal::i128_suffixed(i); quote!(::form::Lit::Int(#i)) }
        Expr::Unary(u) if matches!(u.op, UnOp::Neg(_)) => match &*u.expr { Expr::Lit(ExprLit { lit: Lit::Int(i), .. }) => { let i: i128 = i.base10_parse().unwrap_or(0); let i = proc_macro2::Literal::i128_suffixed(i); quote!(::form::Lit::Int(-#i)) } _ => quote!(::form::Lit::Null) },
        Expr::Lit(ExprLit { lit: Lit::Str(s), .. }) => quote!(::form::Lit::Text(::form::Str::S(#s))),
        Expr::Lit(ExprLit { lit: Lit::Bool(b), .. }) => quote!(::form::Lit::Bool(#b)),
        Expr::Path(p) if p.path.is_ident("null") => quote!(::form::Lit::Null),
        Expr::Call(c) => { let a = &c.args[0]; if c.func.to_token_stream().to_string() == "arm" { quote!(::form::Lit::Arm(::form::Str::S(#a))) } else { let t = match a { Expr::Lit(ExprLit { lit: Lit::Str(s), .. }) => s.value(), _ => String::new() }; let (neg, t) = t.strip_prefix('-').map_or((false, t.as_str()), |t| (true, t)); let f = syn::LitFloat::new(t, proc_macro2::Span::call_site()); crate::dec(&f, neg).unwrap_or_else(|e| e.to_compile_error()) } }
        Expr::Array(a) => { let l: Vec<_> = a.elems.iter().map(lit).collect(); quote!(::form::Lit::List(::form::Seq::S(&[#(#l),*]))) }
        _ => quote!(::form::Lit::Null),
    }
}
fn json(s: &str) -> TokenStream { syn::parse_str::<Expr>(s).map_or(quote!(::form::Lit::Null), |e| lit(&e)) }
/// `All(Eq("channel", arm("bank")), Eq("strict", true))`
fn rule(e: &Expr) -> TokenStream {
    let Expr::Call(c) = e else { return quote!(::form::Cond::Is(false)) };
    let (f, a) = (c.func.to_token_stream().to_string(), &c.args);
    match f.as_str() {
        "All" | "Any" | "Not" => { let f = Ident::new(&f, proc_macro2::Span::call_site()); let l = a.iter().map(rule); quote!(::form::Cond::#f(::form::Seq::S(&[#(#l),*]))) }
        "Is" => { let a = &a[0]; quote!(::form::Cond::Is(#a)) } "Strange" => { let a = &a[0]; quote!(::form::Cond::Strange(::form::Str::S(#a))) }
        op => { let (op, read, arg) = (Ident::new(op, proc_macro2::Span::call_site()), &a[0], lit(&a[1])); quote!(::form::Cond::Test { read: ::form::Str::S(#read), op: ::form::Op::#op, arg: #arg }) }
    }
}
fn row(l: &Line, skip: (usize, usize)) -> TokenStream {
    let (at, full) = (&l.at[skip.0..], &l.full[skip.1..]);
    let mut k = l.kind.chars(); let kind = Ident::new(&(k.next().map(|c| c.to_ascii_uppercase()).into_iter().collect::<String>() + k.as_str()), proc_macro2::Span::call_site());
    let of = &l.of;
    let absent = match l.absent.as_str() { "null" => quote!(Null), "empty" => quote!(Empty), "keep" => quote!(Keep), a => match a.strip_prefix('=') { Some(v) => { let v = json(v); quote!(Fill(#v)) } None => quote!(Refused) } };
    let limits = l.limits.iter().map(|(w, a)| { let a = json(a); quote!((::form::Str::S(#w), #a)) });
    let reads = l.reads.iter().map(|(n, p)| { let n = &n[1..]; quote!((::form::Str::S(#n), ::form::Str::S(#p))) });
    let when = if l.kind == "case" && l.of.ends_with(')') { let c = syn::parse_str::<Expr>(&l.of).map_or(quote!(::form::Cond::Is(false)), |e| rule(&e)); quote!(Some(#c)) } else { quote!(None) };
    quote!(::form::Row { at: ::form::Seq::S(&[#(::form::Str::S(#at)),*]), full: ::form::Seq::S(&[#(::form::Str::S(#full)),*]), kind: ::form::Kind::#kind, of: ::form::Str::S(#of), absent: ::form::Absent::#absent, limits: ::form::Seq::S(&[#(#limits),*]), when: #when, reads: ::form::Seq::S(&[#(#reads),*]) })
}
/// The released forms of a root, and the check that this type still reads them; also for the rows of lists whose type this is.
pub fn root_and_rows(name: &Ident, stable: &str, id: Option<&LitStr>) -> Result<TokenStream> {
    let lock = read(name)?;
    if lock.is_none() && id.is_none() { return Ok(quote!()) }
    let (path, lines) = lock.map_or((None, Default::default()), |(p, l)| (Some(p), l));
    let span = name.span();
    let mut out = path.map_or(quote!(), |p| quote!(const _: &[u8] = include_bytes!(#p);));
    let mut covers = |title: String, rows: Vec<TokenStream>| out.extend(quote_spanned!(span=> const _: () = ::form::covers(#title, &[#(#rows),*], <#name as ::form::Form>::SHAPE);));
    // islands: a list ends what rustc can read of the parent, and the row type checks its own part
    let mut done: Vec<Vec<String>> = vec![];
    for (i, l) in lines.iter().enumerate() { if l.at.last().is_some_and(|s| s == "*") && l.of == stable && (l.kind == "record" || l.kind == "choice") {
        let d = (l.at.len(), l.full.len());
        let part: Vec<&Line> = lines[i..].iter().take_while(|r| r.root == l.root && r.id == l.id && r.full.starts_with(&l.full)).collect();
        let rows: Vec<_> = part.iter().map(|r| row(r, d)).collect();
        let text: Vec<String> = rows.iter().map(ToString::to_string).collect();
        if !done.contains(&text) { covers(format!("{}@{} in /{}", l.root, l.n, l.at.join("/")), rows); done.push(text) }
    } }
    let Some(id) = id else { return Ok(out) };
    let mut ns: Vec<(u32, &str)> = lines.iter().filter(|l| l.root == id.value()).map(|l| (l.n, l.id.as_str())).collect(); ns.sort(); ns.dedup();
    let mut releases = vec![];
    for (n, c) in ns { let rows: Vec<_> = lines.iter().filter(|l| l.root == id.value() && l.id == c).map(|l| row(l, (0, 0))).collect(); covers(format!("{}@{n}", id.value()), rows.clone()); releases.push(quote!(::form::Release { n: #n, id: ::form::Str::S(#c), rows: ::form::Seq::S(&[#(#rows),*]) })) }
    out.extend(quote!(impl ::form::Root for #name { const ID: &'static str = #id; const RELEASES: &'static [::form::Release] = &[#(#releases),*]; }));
    Ok(out)
}
pub fn ids() -> Vec<String> { let mut l: Vec<_> = read(&Ident::new("forms", proc_macro2::Span::call_site())).ok().flatten().map(|r| r.1.iter().map(|l| l.root.clone()).collect()).unwrap_or_default(); l.dedup(); l }
