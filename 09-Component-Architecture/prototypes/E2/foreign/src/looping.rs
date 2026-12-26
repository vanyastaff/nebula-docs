use sdk::*;
form! { pub struct WhileForm { first: Json, at_most: i64 } }
#[component(Repeat, key = "core.while", name = "While", about = "Runs the body again while its answer says `more`", config = WhileForm)]
pub struct While;
impl Repeat for While {
    type State = i64;
    type Output = Json;
    fn round(f: WhileForm, n: Option<i64>, last: Vec<Fate>) -> Result<Round<i64, Json>, Fault> {
        let n = n.unwrap_or(0);
        let item = match last.into_iter().next() {
            None => f.first,
            Some(Fate::Done { out }) if out.at("/more") == Some(&Json::Bool(true)) => out,
            Some(Fate::Done { out }) => return Ok(Round::End(out)),
            Some(other) => return bad(format!("round {n}: {other:?}")),
        };
        if n == f.at_most {
            return bad("too many rounds");
        }
        Ok(Round::Body { state: n + 1, items: vec![item], at_once: 1 })
    }
}
