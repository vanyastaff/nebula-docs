//! For a request that is a node: `#[component(Operation, on = Postgres, name = "…", about = "…")] pub struct Sql { … }`; the key is the one of its `Operation` impl.
//! `#[component(Call, key = "…", name = "…", about = "…", config = T, needs = N)] pub struct X;` writes `impl Component for X` and nothing else.
use proc_macro::{TokenStream, TokenTree};
#[proc_macro_attribute]
pub fn component(attr: TokenStream, item: TokenStream) -> TokenStream {
    let refuse = |m: &str| -> TokenStream { format!("compile_error!({m:?});").parse().unwrap_or_default() };
    let (mut parts, mut now) = (vec![], vec![]);
    for t in attr { if matches!(&t, TokenTree::Punct(p) if p.as_char() == ',') { parts.push(std::mem::take(&mut now)) } else { now.push(t) } }
    if !now.is_empty() { parts.push(now) }
    let mut on = None; let (mut kind, mut key, mut name, mut about, mut config, mut needs, mut version, mut upgrades) = (None, None, None, None, "()".to_string(), "()".to_string(), "(1, 0)".to_string(), None);
    for p in parts {
        let text = |ts: &[TokenTree]| ts.iter().cloned().collect::<TokenStream>().to_string();
        match p.as_slice() {
            [TokenTree::Ident(k)] if kind.is_none() => kind = Some(k.to_string()),
            [TokenTree::Ident(k), TokenTree::Punct(eq), v @ ..] if eq.as_char() == '=' && !v.is_empty() => match k.to_string().as_str() {
                "on" => on = Some(text(v)), "key" => key = Some(text(v)), "name" => name = Some(text(v)), "about" => about = Some(text(v)), "config" => config = text(v), "needs" => needs = text(v), "version" => version = text(v), "upgrades" => upgrades = Some(text(v)),
                other => return refuse(&format!("`{other}` is not known here: on, key, name, about, config, needs, version, upgrades")) },
            _ => return refuse("write `#[component(Call, key = \"…\", name = \"…\", about = \"…\", config = Form, needs = Needs)]`"),
        }
    }
    if let Some(t) = on { config = "Self".into(); needs = format!("::sdk::Only<{t}>"); key = Some(format!("<Self as ::sdk::Operation<{t}>>::KEY")) }
    let (Some(kind), Some(key), Some(name), Some(about)) = (kind, key, name, about) else { return refuse("a component needs its kind, `key`, `name` and `about`") };
    let mut words = item.clone().into_iter().skip_while(|t| !matches!(t, TokenTree::Ident(i) if i.to_string() == "struct"));
    let Some(me) = words.nth(1) else { return refuse("put `#[component]` on a struct") };
    let ups = upgrades.map_or(String::new(), |u| format!("fn upgrades() -> ::std::vec::Vec<::sdk::Upgrade> {{ {u} }}"));
    let out = format!("impl ::sdk::Component for {me} {{ type Kind = ::sdk::kind::{kind}; type Config = {config}; type Needs = {needs}; const KEY: &'static str = {key};
        fn metadata() -> ::sdk::Metadata {{ let (major, minor) = {version}; ::sdk::Metadata::new({name}, {about}).version(major, minor) }} {ups} }}");
    let Ok(out) = out.parse::<TokenStream>() else { return refuse("this does not read as Rust") };
    item.into_iter().chain(out).collect()
}
