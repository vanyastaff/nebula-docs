//! `#[component("key", version = 2)] impl Step for Refund { .. }` writes the common half: the key, the version and the role.
use proc_macro::{TokenStream, TokenTree};
#[proc_macro_attribute]
pub fn component(args: TokenStream, item: TokenStream) -> TokenStream {
    let args: Vec<TokenTree> = args.into_iter().collect();
    let key = args.first().map(ToString::to_string).unwrap_or_default();
    let version = args.last().filter(|_| args.len() > 1).map_or("1".into(), ToString::to_string);
    let words: Vec<String> = item.clone().into_iter().take_while(|t| !matches!(t, TokenTree::Group(_))).map(|t| t.to_string()).collect();
    let (Some(role), Some(ty)) = (words.iter().skip_while(|w| *w != "impl").nth(1), words.iter().skip_while(|w| *w != "for").nth(1)) else {
        return "compile_error!(\"put it on `impl <Role> for <Type>`, for example `impl Step for Refund`\");".parse().unwrap();
    };
    let common = format!("impl ::k::Component for {ty} {{ const KEY: &'static str = {key}; const VERSION: u32 = {version}; type Role = ::k::role::{role}; }}");
    let mut out: TokenStream = common.parse().unwrap();
    out.extend(item);
    out
}
