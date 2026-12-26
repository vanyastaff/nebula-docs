//! One small plugin per row of the trial. Everything here depends on `nb-sdk` only, plus the wire it speaks.
use nb_sdk::*;
use plug_http::*;
pub mod sql;
use sql::*;

// ── N1, N7: no connection, no `&self` ──────────────────────────────────────────────────────────
/// Adds fields to an object.
#[verb("set", "Set fields")]
pub fn set(input: Json, fields: Json) -> Result<Json> {
    let (Json::Map(mut a), Json::Map(b)) = (input, fields) else { return Err(Fault::wrong("two objects are needed")) };
    a.extend(b);
    Ok(Json::Map(a))
}
pub enum Way { Yes(Json), No(Json) }
impl Ports for Way { const PORTS: &'static [&'static str] = &["yes", "no"]; type Gives = Json; fn port(self) -> (&'static str, Json) { match self { Way::Yes(j) => ("yes", j), Way::No(j) => ("no", j) } } }
/// Sends the input one of two ways.
#[verb("if", "If")]
pub fn when(input: Json, test: bool) -> Result<Pick<Way>> { Ok(Pick(if test { Way::Yes(input) } else { Way::No(input) })) }

// ── N3 ─────────────────────────────────────────────────────────────────────────────────────────
/// A Stripe account.
#[connection("stripe.account", "Stripe")] pub fn Stripe(login: On<dyn SignHttp>) -> Result<HttpTarget> { Ok(HttpTarget::to("https://api.stripe.com")?.signed(login)) }
#[derive(Form, Debug)] pub struct Charge { pub id: String }
#[verbs]
impl Payments for On<Stripe> {
    /// Charges a card, never twice.
    #[verb("charge", "Charge a card")]
    async fn charge(&self, cents: u64, card: String, pay: Step<Once>) -> Result<Charge> {
        let ask = post("/v1/charges").json(Json::map([("amount", cents.write()), ("source", card.write())]));
        self.send(pay, ask.once_in("Idempotency-Key")).await?.json()
    }
}

// ── N6 ─────────────────────────────────────────────────────────────────────────────────────────
/// A Databricks workspace.
#[connection("databricks.workspace", "Databricks")] pub fn Databricks(host: String, login: On<dyn SignHttp>) -> Result<HttpTarget> { Ok(HttpTarget::to(host)?.signed(login)) }
#[derive(Form, Debug)] pub struct SparkRun { run_id: u64 }
#[derive(Form)] struct RunState { state: String, output: Option<Json> }
#[verbs]
impl Jobs for On<Databricks> {
    /// Starts a notebook and waits for its result, for days if it must.
    #[verb("run_notebook", "Run a notebook")]
    async fn run_notebook(&self, notebook: String, start: Step<Once>) -> Result<Ticket<SparkRun>> {
        let run = self.send(start, post("/jobs/runs/submit").json(Json::map([("notebook", notebook.write())])).once_in("idempotency_token")).await?.json()?;
        Ok(self.ticket(run))
    }
}
impl Ends for SparkRun { type On = Databricks; fn end(&self) -> HttpWrite { post("/jobs/runs/cancel").json(self.write()) } }
impl Job for SparkRun { type Gives = Json;
    async fn check(&self, on: &On<Databricks>) -> Result<Progress<Json>> {
        let now: RunState = on.read(get("/jobs/runs/get").query("run_id", self.run_id)).await?.json()?;
        Ok(match now.state.as_str() { "SUCCESS" => Progress::Ended(now.output.unwrap_or_default()), "FAILED" => Progress::Died("the notebook failed".into()), _ => Progress::Going { again_in: 30 } })
    } }

// ── N9 ─────────────────────────────────────────────────────────────────────────────────────────
/// A Slack workspace.
#[connection("slack.workspace", "Slack")] pub fn Slack(login: On<dyn SignHttp>) -> Result<HttpTarget> { Ok(HttpTarget::to("https://slack.com/api")?.signed(login)) }
#[derive(Form, Debug)] pub struct Decision { pub ok: bool, pub limit: u32 }
#[verbs]
impl Asking for On<Slack> {
    /// Asks a person and waits for the form.
    #[verb("ask_approval", "Ask for approval")]
    async fn ask_approval(&self, channel: String, text: String, tell: Step<Again>, answer: AnswerAt<Decision>) -> Result<Question<Decision>> {
        self.send(tell, post("/chat.postMessage").json(Json::map([("channel", channel.write()), ("text", text.write()), ("open", Json::text(answer.url()))]))).await?;
        Ok(answer.asked())
    }
}

// ── N15, and one Google login for two services ─────────────────────────────────────────────────
/// One mailbox.
#[connection("google.gmail", "Gmail")] pub fn Gmail(login: On<dyn SignHttp>) -> Result<HttpTarget> { Ok(HttpTarget::to("https://gmail.googleapis.com")?.signed(login)) }
/// One spreadsheet account.
#[connection("google.sheets", "Google Sheets")] pub fn Sheets(login: On<dyn SignHttp>) -> Result<HttpTarget> { Ok(HttpTarget::to("https://sheets.googleapis.com")?.signed(login)) }
#[derive(Form, Debug)] pub struct Mail { id: String, subject: String }
impl Event for Mail { fn once(&self) -> String { self.id.clone() } }
#[derive(Form)] struct History { mails: Vec<Mail>, at: u64 }
#[verbs]
impl Mailbox for On<Gmail> {
    /// Starts a run for each new message.
    #[verb("new_mail", "New mail")]
    async fn new_mail(&self, label: Option<String>, since: Since<u64>) -> Result<Feed<Mail, u64>> {
        let ask = get("/history").query("since", since.mark().copied().unwrap_or(0)).query("label", label.unwrap_or_else(|| "INBOX".into()));
        let news: History = self.read(ask).await?.json()?;
        Ok(since.feed(news.mails, news.at))
    }
}
#[verbs]
impl Cells for On<Sheets> {
    /// Reads a range.
    #[verb("read_range", "Read a range")]
    async fn read_range(&self, sheet: String, range: String) -> Result<Json> { Ok(self.read(get(path!("/v4/{sheet}/{range}"))).await?.body) }
}

// ── N16 ────────────────────────────────────────────────────────────────────────────────────────
#[derive(Form)] pub struct RepoHook { repo: String, id: u64 }
#[derive(Form)] pub struct Push { delivery: String, branch: String }
impl Event for Push { fn once(&self) -> String { self.delivery.clone() } }
#[derive(Form)] struct Made { id: u64 }
#[verbs]
impl RepoEvents for On<plug_github::Github> {
    /// Starts a run for each push.
    #[verb("on_push", "On push")]
    async fn on_push(&self, repo: String, add: Step<Write>, door: Door) -> Result<Hook<RepoHook>> {
        let made: Made = self.send(add, post(path!("/repos/{+repo}/hooks")).json(Json::map([("url", Json::text(door.url())), ("secret", door.secret())]))).await?.json()?;
        Ok(self.hook(RepoHook { repo, id: made.id }))
    }
}
impl Ends for RepoHook { type On = plug_github::Github; fn end(&self) -> HttpWrite { delete(path!("/repos/{+self.repo}/hooks/{self.id}")) } }
impl Hears for RepoHook { type Event = Push; const PROOF: Proof = Proof::hmac("X-Hub-Signature-256", "sha256=");
    fn hear(&self, letter: &Letter) -> Result<Heard<Push>> {
        if letter.header("X-GitHub-Event") == "ping" { return Ok(Heard::Nothing) }
        let body = letter.json()?;
        Ok(Heard::Events(vec![Push { delivery: letter.header("X-GitHub-Delivery").into(), branch: String::read(body.get("ref"))? }]))
    } }

// ── N13, N5: an agent and a fan-out are verbs that hand back a `Turn` ──────────────────────────
#[derive(Form, Debug, Clone)] pub struct Asked { pub talk: Vec<String>, pub tools: Vec<ToolCard> }
#[derive(Form, Debug, Clone)] pub struct Said { pub text: String, pub wishes: Vec<Wish> }
/// An OpenAI account.
#[connection("openai.account", "OpenAI")] pub fn OpenAi(login: On<dyn SignHttp>) -> Result<HttpTarget> { Ok(HttpTarget::to("https://api.openai.com")?.signed(login)) }
#[verbs]
impl Chat for On<OpenAi> {
    /// One answer of the model.
    #[verb("chat", "Ask the model")]
    async fn chat(&self, model: String, talk: Vec<String>, tools: Vec<ToolCard>, think: Step<Again>) -> Result<Said> {
        self.send(think, post("/v1/responses").json(Json::map([("model", model.write()), ("input", talk.write()), ("tools", tools.write())]))).await?.json()
    }
}
#[derive(Form, Debug)] pub struct Talk { turns: u32, lines: Vec<String> }
/// Lets a model work with tools until it has an answer.
#[verb("agent", "Agent")]
pub async fn agent(goal: String, max_turns: u32, model: Act<Asked, Said>, tools: Tools, since: Since<Talk>) -> Result<Turn<Talk, String>> {
    let (talk, next) = since.into_mark();
    let mut talk = talk.unwrap_or(Talk { turns: 0, lines: vec![format!("goal: {goal}")] });
    for got in tools.got() { talk.lines.push(format!("{} -> {}", got.tool, got.ok.as_ref().map_or_else(|| got.failed.clone().unwrap_or_default(), Json::to_string))) }
    if talk.turns == max_turns { return Err(Fault::wrong("the agent used all its turns")) }
    talk.turns += 1;
    let said = model.run(Asked { talk: talk.lines.clone(), tools: tools.cards()? }).await?;
    if said.wishes.is_empty() { return Ok(Turn::Done(said.text)) }
    Ok(next.ask(talk, said.wishes, 4))
}
/// Runs one call for every item. What fails is in the result, not instead of it.
#[verb("each", "For each")]
pub fn each(items: Vec<Json>, at_once: u32, max_failed: Option<u32>, act: Tools, since: Since<u32>) -> Result<Turn<u32, Vec<Got>>> {
    let (asked, next) = since.into_mark();
    if asked.is_none() { let n = items.len() as u32; return Ok(next.ask(n, items.into_iter().enumerate().map(|(i, item)| Wish { id: i.to_string(), tool: String::new(), input: Json::map([("item", item)]) }).collect(), at_once)) }
    let failed = act.got().iter().filter(|g| g.failed.is_some()).count() as u32;
    if max_failed.is_some_and(|m| failed > m) { return Err(Fault::new(Why::Refused, format!("{failed} items failed"))) }
    Ok(Turn::Done(act.got().to_vec()))
}

// ── S13: a need inside a variant, together with its own data ───────────────────────────────────
#[derive(Uses)] pub enum Sink { Table { db: On<Postgres>, table: String }, Sheet { account: On<Sheets>, sheet: String }, Nowhere }
/// Puts rows where the form says.
#[verb("load", "Load rows")]
pub async fn load(rows: Vec<Json>, into: Sink, put_rows: Step<Again>) -> Result<u32> {
    let n = rows.len() as u32;
    match into {
        Sink::Table { db, table } => { db.send(put_rows, execute(format!("INSERT INTO {} SELECT * FROM json_populate_recordset($1) ON CONFLICT DO NOTHING", ident(&table)?), vec![rows.write()])).await?; }
        Sink::Sheet { account, sheet } => { account.send(put_rows, put(path!("/v4/{sheet}/A1")).json(rows.write())).await?; }
        Sink::Nowhere => {}
    }
    Ok(n)
}

// ── S3: a login that `http.api` has never heard of ─────────────────────────────────────────────
#[derive(Secret)] #[secret("linear.key", dyn SignHttp)] pub struct LinearKey { key: Sealed }
impl SignHttp for LinearKey { fn sign(&self, h: &mut Headers, pass: &Pass) -> Result<()> { h.set("Authorization", self.key.open(pass).to_owned()); Ok(()) } }
/// A key of linear.app.
#[credential("linear.key", "Linear key", hosts = ["api.linear.app"])] pub fn Linear(key: Sealed) -> Result<Leased<LinearKey>> { Ok(Leased::for_good(LinearKey { key })) }

// ── C2: a credential that stands on a connection, which stands on a credential ─────────────────
#[derive(Secret)] #[secret("aws.session", dyn SignHttp)] pub struct AwsSession { token: String }
impl SignHttp for AwsSession { fn sign(&self, h: &mut Headers, _: &Pass) -> Result<()> { h.set("X-Amz-Security-Token", self.token.clone()); Ok(()) } }
/// The token service of AWS.
#[connection("aws.sts", "AWS STS")] pub fn Sts(keys: On<dyn SignHttp>) -> Result<HttpTarget> { Ok(HttpTarget::to("https://sts.amazonaws.com")?.signed(keys)) }
#[derive(Form)] struct Assumed { token: String, until: u64 }
/// Takes on a role with another login.
#[credential("aws.role", "AWS role")]
pub async fn AwsRole(role_arn: String, base: On<Sts>, assume: Step<Again>) -> Result<Leased<AwsSession>> {
    let got: Assumed = base.send(assume, post("/assume").json(Json::map([("role", role_arn.write())]))).await?.json()?;
    Ok(Leased::until(got.until, AwsSession { token: got.token }))
}

// ── N8, N7 while (the author attacker's version, 19 lines), N10 ────────────────────────────────
/// Waits until a second.
#[verb("delay", "Wait until")]
pub fn delay(until: u64) -> Result<Sleep> { Ok(Sleep(until)) }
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
    if round == at_most { return Err(Fault::wrong("too many rounds")) }
    Ok(next.ask(round + 1, vec![Wish { id: "body".into(), tool: String::new(), input: Json::map([("item", item)]) }], 1))
}

// ── N14 ────────────────────────────────────────────────────────────────────────────────────────
#[derive(Form, Debug)] pub struct Tick { at: u64 }
impl Event for Tick { fn once(&self) -> String { self.at.to_string() } }
/// Starts a run every so many seconds. After a pause only the last missed one is made up for.
#[verb("every", "On a schedule")]
pub fn every(seconds: u64, now: Now, since: Since<u64>) -> Result<Feed<Tick, u64>> {
    if seconds == 0 { return Err(Fault::wrong("at least one second")) }
    let due = now.0 - now.0 % seconds;
    let new = since.mark().is_some_and(|last| due > *last);
    Ok(since.feed(if new { vec![Tick { at: due }] } else { vec![] }, due))
}

plugin! { key: "more", lock: "contract.lock", verbs: [&[verb::<set>(), verb::<when>(), verb::<delay>(), verb::<repeat_while>(), verb::<sql::spread>(), verb::<agent>(), verb::<each>(), verb::<load>(), verb::<every>()], <On<Stripe> as Payments>::VERBS, <On<Databricks> as Jobs>::VERBS, <On<Slack> as Asking>::VERBS,
        <On<Gmail> as Mailbox>::VERBS, <On<Sheets> as Cells>::VERBS, <On<plug_github::Github> as RepoEvents>::VERBS, <On<OpenAi> as Chat>::VERBS, <On<Postgres> as Queries>::VERBS], things: [offer_connection::<Stripe>(), offer_connection::<Databricks>(), offer_connection::<Slack>(), offer_connection::<Gmail>(), offer_connection::<Sheets>(), offer_connection::<OpenAi>(), offer_connection::<Sts>(),
        offer_connection::<Postgres>(), offer_connection::<Bastion>(), offer_credential::<Linear>(), offer_credential::<AwsRole>()] }
