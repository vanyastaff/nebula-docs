use nb_sdk::*;

/// Runs the call again and again while its answer says `more`.
#[verb("while", "While")]
pub fn repeat_while(first: Json, at_most: u32, body: Tools, since: Since<u32>) -> Result<Turn<u32, Json>> {
    let (round, next) = since.into_mark();
    let round = round.unwrap_or(0);
    let item = match body.got().last() {
        None => first,
        Some(Got { ok: Some(out), .. }) if *out.get("more") == Json::Bool(true) => out.clone(),
        Some(Got { ok: Some(out), .. }) => return Ok(Turn::Done(out.clone())),
        Some(Got { failed, .. }) => return Err(Fault::new(Why::Refused, failed.clone().unwrap_or_default())),
    };
    if round == at_most {
        return Err(Fault::wrong("too many rounds"));
    }
    let wish = Wish { id: "body".into(), tool: String::new(), input: Json::map([("item", item)]) };
    Ok(next.ask(round + 1, vec![wish], 1))
}
