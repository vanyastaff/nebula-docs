use k::*;
use std::sync::Arc;
struct Http { token: String }
impl Client for Http { fn get(&self, p: &str) -> Result<String> { Ok(format!("{} as {}", p, self.token)) } fn post(&self, r: &str) -> Result<String> { Ok(format!("made {r}")) } }

#[derive(Clone)] struct StripeAccount { key: Secret }
#[component("stripe.account")]
impl Connection for StripeAccount { type Client = Http; async fn open(self, cx: Cx<hands::Open>) -> Result<Http> { Ok(Http { token: cx.reveal(&self.key).into() }) } }

#[derive(Clone)] struct Refund { stripe: Use<Http>, charge: String }
#[component("stripe.refund", version = 2)]
impl Step for Refund { type Gives = String; async fn run(self, cx: Cx<hands::Step>) -> Result<String> { cx.send(&self.stripe, &format!("refund {}", self.charge)).await } }

#[derive(Clone)] struct Charges { stripe: Use<Http> }
#[component("stripe.charges")]
impl Step for Charges { type Gives = Page<String>; async fn run(self, cx: Cx<hands::Step>) -> Result<Page<String>> { Ok(Page { items: vec![cx.look(&self.stripe, "/charges").await?], more: true }) } }

enum Size { Large, Small }
impl Exits for Size { fn name(&self) -> &'static str { match self { Self::Large => "large", Self::Small => "small" } } }
#[derive(Clone)] struct BySize { amount: i64, limit: i64 }
#[component("core.by_size")]
impl Choice for BySize { type Exits = Size; async fn choose(self, _: Cx<hands::Choice>) -> Result<Chosen<Size>> {
    if self.amount < 0 { return Ok(Chosen::Stop("a negative amount".into())) }
    Ok(Chosen::Go(if self.amount > self.limit { Size::Large } else { Size::Small })) } }

#[derive(Clone)] struct NewCharges { stripe: Use<Http> }
#[component("stripe.new_charges")]
impl Poll for NewCharges { type Event = String; type Cursor = i64; async fn poll(self, after: Option<i64>, cx: Cx<hands::Poll>) -> Result<Polled<String, i64>> {
    let after = after.unwrap_or(0); Ok(Polled { events: vec![cx.look(&self.stripe, &format!("/charges?after={after}")).await?], cursor: after + 1 }) } }

#[derive(Clone)] struct OnCharge { stripe: Use<Http> }
#[component("stripe.on_charge")]
impl Webhook for OnCharge { type Event = String; const PROOF: Proof = Proof::Token("t");
    async fn attach(self, url: String, cx: Cx<hands::Attach>) -> Result<()> { cx.send(&self.stripe, &format!("hook {url}")).await.map(drop) }
    async fn accept(self, l: Letter, _: Cx<hands::Accept>) -> Result<Vec<String>> { Ok(vec![l.body]) } }

// two things at once: many jobs, each with a ticket of its own. No trait for the pair
#[derive(Clone)] struct Report { stripe: Use<Http>, month: String }
#[component("stripe.report")]
impl Step for Report { type Gives = Started<String>; async fn run(self, cx: Cx<hands::Step>) -> Result<Started<String>> { if self.month.is_empty() { return Err("no month".into()) } Ok(Started(cx.send(&self.stripe, &format!("report {}", self.month)).await?)) } }
impl Job for Report { type Ticket = String; type Out = String; async fn look(self, ticket: String, cx: Cx<hands::Poll>) -> Result<Look<String>> { Ok(Look::Done(cx.look(&self.stripe, &ticket).await?)) } }
#[derive(Clone)] struct Reports { stripe: Use<Http>, months: Vec<String> }
#[component("stripe.reports")]
impl Step for Reports { type Gives = Batch<Report>; async fn run(self, _: Cx<hands::Step>) -> Result<Batch<Report>> { Ok(Batch(self.months.into_iter().map(|month| Report { stripe: self.stripe.clone(), month }).collect())) } }

fn stripe() -> Use<Http> { Use(Arc::new(Http { token: "sk".into() })) }

#[test] fn every_role_is_driven_its_own_way_and_shares_one_book() {
    let e = Engine { letter: Some(("t".into(), "ch_1".into())), ..Engine::default() };
    assert_eq!(e.drive(StripeAccount { key: Secret::new("sk") }), Ok(Ended::Opened));
    assert_eq!(e.drive(Refund { stripe: stripe(), charge: "ch_1".into() }), Ok(Ended::Value("\"made refund ch_1\"".into())));
    assert_eq!(e.drive(Charges { stripe: stripe() }), Ok(Ended::Page(1, true)));
    assert_eq!(e.drive(BySize { amount: 9, limit: 5 }), Ok(Ended::Exit("large")));
    assert_eq!(e.drive(BySize { amount: 1, limit: 5 }), Ok(Ended::Exit("small")));
    assert_eq!(e.drive(BySize { amount: -1, limit: 5 }), Ok(Ended::Stopped("a negative amount".into())));
    assert_eq!(e.drive(NewCharges { stripe: stripe() }), Ok(Ended::Starts(vec!["\"/charges?after=0 as sk\"".into()])));
    assert_eq!(e.cursor.lock().unwrap().as_deref(), Some("1"));
    assert_eq!(e.drive(OnCharge { stripe: stripe() }), Ok(Ended::Starts(vec!["\"ch_1\"".into()])));
    assert_eq!(*e.log.lock().unwrap(), ["open stripe.refund refund ch_1", "done stripe.refund refund ch_1"]);
}
#[test] fn an_unproved_letter_does_not_reach_the_author() {
    let e = Engine { letter: Some(("forged".into(), "ch_1".into())), ..Engine::default() };
    assert_eq!(e.drive(OnCharge { stripe: stripe() }), Err("a letter without proof".into()));
}
#[test] fn the_catalog_reads_the_common_half_and_the_role() {
    const ROWS: &[Row] = &[row::<StripeAccount>(), row::<Refund>(), row::<BySize>(), row::<NewCharges>(), row::<OnCharge>()];
    assert_eq!(ROWS.iter().map(|r| (r.key, r.version, r.role)).collect::<Vec<_>>(), [("stripe.account", 1, "connection"), ("stripe.refund", 2, "step"), ("core.by_size", 1, "choice"), ("stripe.new_charges", 1, "poll"), ("stripe.on_charge", 1, "webhook")]);
}
#[test] fn a_batch_of_jobs_is_two_answers_and_no_new_role() {
    let e = Engine::default();
    let ended = e.drive(Reports { stripe: stripe(), months: vec!["may".into(), String::new()] });
    assert_eq!(ended, Ok(Ended::Batch(vec![Ok(Ended::Value("\"made report may as sk\"".into())), Err("no month".into())])));
}
#[test] fn a_registration_is_a_write_in_the_same_book() {
    let e = Engine::default();
    assert_eq!(e.drive(OnCharge { stripe: stripe() }), Ok(Ended::Opened));
    assert_eq!(*e.log.lock().unwrap(), ["open stripe.on_charge hook https://nebula.test/stripe.on_charge", "done stripe.on_charge hook https://nebula.test/stripe.on_charge"]);
}
