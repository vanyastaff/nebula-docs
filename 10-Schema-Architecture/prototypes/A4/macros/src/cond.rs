//! `model in ["o3"] && !(tools == 0)` -> `Cond`. Each literal is compared with the type in `by(..)` by rustc.
use crate::{lit, snake, str_};
use proc_macro2::TokenStream;
use quote::{quote, quote_spanned};
use syn::{parse::ParseStream, parse::Parser, punctuated::Punctuated, spanned::Spanned, *};
/// `None`: a rule of an older release. Its names may be gone, so rustc cannot look them up; the lock compares it instead.
type Types<'t> = Option<&'t [(Ident, Type)]>;
type Read = Vec<(Ident, Type)>;

pub fn old(t: TokenStream) -> Result<TokenStream> {
    if let Ok(i) = syn::parse2::<Ident>(t.clone()) { match i.to_string().as_str() { "always" | "otherwise" => return Ok(quote!(::form::Cond::Is(true))), "never" => return Ok(quote!(::form::Cond::Is(false))), _ => {} } }
    Ok(parse(t, None)?.0)
}
pub fn parse(t: TokenStream, types: Types) -> Result<(TokenStream, Read)> {
    let mut read = vec![];
    let c = (|i: ParseStream| { let c = any(i, types, &mut read)?; if i.is_empty() { Ok(c) } else { Err(i.error("the condition should end here; join two with `&&` or `||`")) } }).parse2(t)?;
    Ok((c, read))
}
fn any(i: ParseStream, t: Types, r: &mut Read) -> Result<TokenStream> {
    let mut l = vec![all(i, t, r)?];
    while i.peek(Token![||]) { i.parse::<Token![||]>()?; l.push(all(i, t, r)?) }
    Ok(if l.len() == 1 { l.remove(0) } else { quote!(::form::Cond::Any(::form::Seq::S(&[#(#l),*]))) })
}
fn all(i: ParseStream, t: Types, r: &mut Read) -> Result<TokenStream> {
    let mut l = vec![one(i, t, r)?];
    while i.peek(Token![&&]) { i.parse::<Token![&&]>()?; l.push(one(i, t, r)?) }
    Ok(if l.len() == 1 { l.remove(0) } else { quote!(::form::Cond::All(::form::Seq::S(&[#(#l),*]))) })
}
fn not(c: TokenStream) -> TokenStream { quote!(::form::Cond::Not(::form::Seq::S(&[#c]))) }
fn name(i: ParseStream, t: Types, r: &mut Read) -> Result<(Ident, Option<Type>)> {
    let n: Ident = i.parse()?;
    let Some(t) = t else { return Ok((n, None)) };
    let Some(ty) = t.iter().find(|x| x.0 == n).map(|x| x.1.clone()) else { return Err(Error::new(n.span(), format!("`{n}` cannot be read here; there are: {}", t.iter().map(|x| x.0.to_string()).collect::<Vec<_>>().join(", ")))) };
    if !r.iter().any(|x| x.0 == n) { r.push((n.clone(), ty.clone())) }
    let inner = crate::inner_of(&ty, "Option").unwrap_or(ty); // nothing given: no test on the value holds
    Ok((n, Some(inner)))
}
fn test(n: &Ident, op: &str, arg: TokenStream) -> TokenStream { let (s, op) = (str_(n.to_string()), Ident::new(op, n.span())); quote_spanned!(n.span()=> ::form::Cond::Test { read: #s, op: ::form::Op::#op, arg: #arg }) }
/// `Auth::Basic`, also when the arm has fields: rustc checks that the arm is there.
pub fn arm(p: &Path, ty: &Type) -> TokenStream {
    let v = p.segments.last().map(|s| s.ident.to_string()).unwrap_or_default();
    quote_spanned!(p.span()=> ::form::Lit::Arm(::form::Str::S({ let _ = |x: &#ty| matches!(x, #p { .. }); ::form::arm_key(<#ty as ::form::Form>::SHAPE, #v) })))
}
fn value(e: &Expr, ty: &Option<Type>) -> TokenStream { match (e, ty) { (Expr::Path(p), Some(ty)) => arm(&p.path, ty), (e, Some(ty)) => lit(e, ty), (Expr::Path(p), None) => { let k = snake(&p.path.segments.last().map(|s| s.ident.to_string()).unwrap_or_default()); quote!(::form::Lit::Arm(::form::Str::S(#k))) } (e, None) => crate::raw(e) } }
fn one(i: ParseStream, t: Types, r: &mut Read) -> Result<TokenStream> {
    if i.peek(Token![!]) { i.parse::<Token![!]>()?; return Ok(not(one(i, t, r)?)) }
    if i.peek(token::Paren) { let c; parenthesized!(c in i); return any(&c, t, r) }
    if i.peek2(token::Paren) {
        let f: Ident = i.parse()?; let c; parenthesized!(c in i);
        let (n, _) = name(&c, t, r)?;
        return match f.to_string().as_str() {
            "given" => Ok(test(&n, "Given", quote!(::form::Lit::Null))), "empty" => Ok(test(&n, "Empty", quote!(::form::Lit::Null))),
            o @ ("contains" | "matches") => { c.parse::<Token![,]>()?; let s: LitStr = c.parse()?; Ok(test(&n, if o == "contains" { "Contains" } else { "Matches" }, quote!(::form::Lit::Text(::form::Str::S(#s))))) }
            _ => Err(Error::new(f.span(), "there are: given(x), empty(x), contains(x, \"text\"), matches(x, \"regex\")")),
        };
    }
    let (n, ty) = name(i, t, r)?;
    let side = |i: ParseStream| -> Result<Expr> { if i.peek(Lit) || i.peek(Token![-]) { Ok(if i.peek(Token![-]) { i.parse::<Token![-]>()?; let l: Lit = i.parse()?; parse_quote!(-#l) } else { let l: Lit = i.parse()?; parse_quote!(#l) }) } else { let p: Path = i.parse()?; Ok(parse_quote!(#p)) } };
    if i.peek(Ident) && i.fork().parse::<Ident>().is_ok_and(|w| w == "is") { i.parse::<Ident>()?; let e = side(i)?; return Ok(test(&n, "Eq", value(&e, &ty))) }
    if i.peek(Token![in]) { i.parse::<Token![in]>()?; let c; bracketed!(c in i); let l = Punctuated::<Expr, Token![,]>::parse_terminated(&c)?; let l: Vec<_> = l.iter().map(|e| value(e, &ty)).collect(); return Ok(test(&n, "In", quote!(::form::Lit::List(::form::Seq::S(&[#(#l),*]))))) }
    if i.peek(Token![==]) { i.parse::<Token![==]>()?; let e = side(i)?; return Ok(test(&n, "Eq", value(&e, &ty))) }
    if i.peek(Token![!=]) { i.parse::<Token![!=]>()?; let e = side(i)?; return Ok(not(test(&n, "Eq", value(&e, &ty)))) }
    if i.peek(Token![<=]) { i.parse::<Token![<=]>()?; let e = side(i)?; return Ok(test(&n, "Le", value(&e, &ty))) }
    if i.peek(Token![>=]) { i.parse::<Token![>=]>()?; let e = side(i)?; return Ok(test(&n, "Ge", value(&e, &ty))) }
    if i.peek(Token![<]) { i.parse::<Token![<]>()?; let e = side(i)?; return Ok(test(&n, "Lt", value(&e, &ty))) }
    if i.peek(Token![>]) { i.parse::<Token![>]>()?; let e = side(i)?; return Ok(test(&n, "Gt", value(&e, &ty))) }
    Ok(test(&n, "Eq", quote!(::form::Lit::Bool(true))))
}
