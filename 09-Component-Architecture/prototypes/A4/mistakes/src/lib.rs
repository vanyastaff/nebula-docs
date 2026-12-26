//! Author mistakes: see bad/ and errors/. And, for the tests of rounds 1 and 2 only: their records (`with` / `args`) as documents of round 3.
use nb_core::Json;
type M = std::collections::BTreeMap<String, Json>;
pub fn doc(j: &Json) -> Json { match j {
    Json::Map(m) if (m.contains_key("verb") || m.contains_key("kind")) && m.contains_key("v") => { let mut out: M = m.iter().filter(|(k, _)| !["verb", "kind", "with", "args"].contains(&k.as_str())).map(|(k, v)| (k.clone(), v.clone())).collect();
        out.insert("use".into(), m.get("verb").or(m.get("kind")).cloned().unwrap_or_default()); let (d, s) = halves(j, ""); out.insert("data".into(), Json::Map(d)); if !s.is_empty() { out.insert("sources".into(), Json::List(s)); } Json::Map(out) }
    Json::Map(m) => Json::Map(m.iter().map(|(k, v)| (k.clone(), doc(v))).collect()), Json::List(l) => Json::List(l.iter().map(doc).collect()), j => j.clone() } }
fn halves(r: &Json, at: &str) -> (M, Vec<Json>) {
    let mut d = if let Json::Map(m) = r.at("/args/data") { m.clone() } else { M::new() }; let mut s = vec![];
    let src = |kind: &str, p: String, more: Vec<(&str, Json)>| { let mut m: M = more.into_iter().filter(|x| x.1 != Json::Null).map(|(k, v)| (k.to_owned(), v)).collect(); m.insert("kind".into(), Json::text(kind)); m.insert("path".into(), Json::text(p)); Json::Map(m) };
    let rows = |l: &Json| Json::List(l.items().iter().map(|x| { let mut m: M = if let Json::Map(m) = x { m.clone() } else { M::new() }; for (a, b) in [("as", "name"), ("res", "id"), ("cred", "id")] { if let Some(v) = m.remove(a) { m.insert(b.into(), v); } } if let Some(c) = m.get("call").cloned() { m.insert("call".into(), doc(&c)); } Json::Map(m) }).collect());
    for x in r.at("/args/sources").items() { let p = format!("{at}{}", x.get("at").as_str().unwrap_or("")); s.push(src(if x.get("hole") != &Json::Null { "hole" } else { "value" }, p, vec![("node", x.get("node").clone()), ("hole", x.get("hole").clone()), ("take", x.get("take").clone())])) }
    if let Json::Map(w) = r.get("with") { for (n, x) in w { let p = format!("{at}/{n}");
        if x.get("is") != &Json::Null { let is = x.get("is").as_str().unwrap_or(""); let (d1, s1) = halves(x, &format!("{p}/{is}")); d.insert(n.clone(), Json::map([(is.to_owned(), Json::Map(d1))])); s.extend(s1) }
        else if x.get("hole") != &Json::Null { s.push(src("pick", p, vec![("hole", x.get("hole").clone()), ("take", x.get("take").clone()), ("rows", rows(x.get("among")))])) }
        else if x.get("among") != &Json::Null { s.push(src("among", p, vec![("rows", rows(x.get("among")))])) }
        else if x.get("call") != &Json::Null { s.push(src("call", p, vec![("call", doc(x.get("call")))])) }
        else if let Json::List(_) = x { s.push(src("calls", p, vec![("rows", rows(x))])) }
        else if x.get("node") != &Json::Null { s.push(src("scope", p, vec![("node", x.get("node").clone())])) }
        else { s.push(src("use", p, vec![("id", if x.get("res") != &Json::Null { x.get("res").clone() } else { x.get("cred").clone() })])) } } }
    (d, s) }
