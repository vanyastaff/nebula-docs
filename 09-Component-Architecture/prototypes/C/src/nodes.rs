//! What plugin authors write.
use crate::contract::*;

// ───────── wires (written by their owners; `send` is a stub here) ─────────
pub mod wires {
    use super::*;
    data! { pub struct HttpRequest { method: String, path: String, query: Vec<Pair>, headers: Vec<Pair>, body: Json }
            pub struct HttpReply { status: u32, body: Json }
            pub struct Pair { name: String, value: Json }
            pub struct Statement { sql: String, values: Vec<Json>, writes: bool }
            pub struct Fetched { rows: Vec<Json> }
            pub enum Message { User { text: String }, Model { reply: Reply }, Tool { got: ToolGot } }
            pub struct Ask4 { log: Vec<Message>, tools: Vec<String> }
            pub struct Reply { text: String, wishes: Vec<Wish> } }
    impl HttpRequest {
        fn of(method: &str, path: impl Into<String>) -> Self { Self { method: method.into(), path: path.into(), query: vec![], headers: vec![], body: Json::Null } }
        pub fn get(path: impl Into<String>) -> Self { Self::of("GET", path) }
        pub fn post(path: impl Into<String>) -> Self { Self::of("POST", path) }
        pub fn delete(path: impl Into<String>) -> Self { Self::of("DELETE", path) }
        pub fn query(mut self, name: &str, value: impl Form) -> Self { self.query.push(Pair { name: name.into(), value: value.to_json() }); self }
        pub fn header(mut self, name: &str, value: &str) -> Self { self.headers.push(Pair { name: name.into(), value: Json::text(value) }); self }
        pub fn json<const N: usize>(mut self, fields: [(&str, Json); N]) -> Self { self.body = Json::map(fields); self }
    }
    pub struct HttpHeaders(pub Vec<(String, String)>);
    impl HttpHeaders { pub fn set(&mut self, k: &str, v: &str) -> Result<(), Fault> { self.0.push((k.into(), v.into())); Ok(()) } }
    macro_rules! wire { ($W:ident, $key:literal, $Req:ty, $Rep:ty, $Open:ty, |$got:ident| $json:expr) => {
        pub struct $W;
        impl Wire for $W { const KEY: &'static str = $key; type Request = $Req; type Reply = $Rep; type Opening = $Open; type Live = ();
            fn decode<T: Data>($got: $Rep) -> Result<T, Fault> { if T::shape() == Shape::Null { return T::from_json(&Json::Null) } T::from_json(&$json) }
            async fn send(_: &(), _: &(dyn Fn(&mut $Open) -> Result<(), Fault> + Send + Sync), _: $Req, _: &Once) -> Result<$Rep, Fault> { Err(Fault::new("stub")) } }
    } }
    wire!(Http, "http", HttpRequest, HttpReply, HttpHeaders, |got| if got.status < 300 { got.body } else { return Err(Fault::new(format!("HTTP {}", got.status))) });
    wire!(Sql, "sql.postgres", Statement, Fetched, (String, String), |got| got.to_json());
    wire!(Ssh, "ssh", Json, Json, (), |got| got);
    wire!(Chat, "chat", Ask4, Reply, HttpHeaders, |got| got.to_json());
}
use wires::*;

// ───────── C1, R2, R1, R3, C2 ─────────
pub mod connections {
    use super::*;
    data! { pub struct ApiKey { name: String } pub struct Token { name: String } pub struct LinearKey { name: String } pub struct Login { user: String } }
    macro_rules! credential { ($C:ident, $key:literal, $W:ty, $hosts:expr, |$s:ident, $o:ident| $sign:expr) => {
        impl Component for $C { type Kind = IsCredential; const KEY: &'static str = $key; fn metadata() -> Metadata { Metadata::new($key, "") } }
        impl Credential for $C { type Secret = String; }
        impl Signs<$W> for $C { const HOSTS: &'static [&'static str] = $hosts; fn sign($s: &String, $o: &mut <$W as Wire>::Opening) -> Result<(), Fault> { $sign } }
    } }
    credential!(ApiKey, "http.api_key", Http, &[], |s, o| o.set("X-Api-Key", s));
    credential!(Token, "github.oauth2", Http, &["api.github.com"], |s, o| o.set("Authorization", &format!("Bearer {s}")));
    credential!(LinearKey, "linear.api_key", Http, &["api.linear.app"], |s, o| o.set("Authorization", s));       // S3: knows nothing of http.api
    credential!(Login, "postgres.login", Sql, &[], |s, o| { o.1 = s.clone(); Ok(()) });

    // R2: eight optional slots become one choice
    form! { pub struct Api { base_url: String, auth: Auth }
            pub enum Auth { Nobody, Header { name: String, key: Use<ApiKey> }, Account { account: Use<Signer<Http>> } } }
    impl Component for Api { type Kind = IsResource; const KEY: &'static str = "http.api"; fn metadata() -> Metadata { Metadata::new("HTTP API", "Any HTTP API: its address and account") } }
    impl Resource for Api {
        type Wire = Http;
        fn address(&self) -> Address<Http> {
            let to = Address::to(&self.base_url);
            match &self.auth { Auth::Nobody => to, Auth::Header { name, key } => to.signed_in(name, key), Auth::Account { account } => to.signed(account) }
        }
    }
    // R1 + R3: a database, perhaps through a tunnel
    form! { pub struct Database { host: String, login: Use<Login>, tunnel: Option<Use<Any<Ssh>>> } }
    impl Component for Database { type Kind = IsResource; const KEY: &'static str = "postgres.database"; fn metadata() -> Metadata { Metadata::new("PostgreSQL database", "Its address, tunnel and login") } }
    impl Resource for Database { type Wire = Sql; fn address(&self) -> Address<Sql> { Address::to(&self.host).signed(&self.login).through(self.tunnel.as_ref()) } }

    macro_rules! service { ($($S:ident, $key:literal, $host:literal, $W:ty;)*) => { $(
        form! { pub struct $S { account: Use<Signer<$W>> } }
        impl Component for $S { type Kind = IsResource; const KEY: &'static str = $key; fn metadata() -> Metadata { Metadata::new($key, "") } }
        impl Resource for $S { type Wire = $W; fn address(&self) -> Address<$W> { Address::to($host).signed(&self.account) } }
    )* } }
    service! { Github, "github.api", "https://api.github.com", Http; Slack, "slack.api", "https://slack.com/api", Http; Gmail, "gmail.api", "https://gmail.googleapis.com", Http;
        Stripe, "stripe.api", "https://api.stripe.com", Http; Mailer, "mail.service", "https://api.mail.example", Http; Crm, "crm.api", "https://crm.example", Http;
        Databricks, "databricks.workspace", "https://dbc.example", Http; Sts, "aws.sts", "https://sts.amazonaws.com", Http; OpenAi, "openai.chat", "https://api.openai.com", Chat; }

    // C2: a role from another account
    data! { pub struct Assume { role: String } pub struct Session { key: String, seconds: u64 } }
    impl Operation for Assume {
        const KEY: &'static str = "aws.assume_role"; const EFFECT: Effect = Effect::Read; type On = Sts; type Output = Session;
        fn metadata() -> Metadata { Metadata::new("Assume role", "") }
        fn request(&self, _: &Once) -> Result<HttpRequest, Fault> { Ok(HttpRequest::post("/").query("RoleArn", self.role.clone())) }
    }
    form! { pub struct Role { sts: Use<Sts>, role: String } }
    impl Component for Role { type Kind = IsCredential; const KEY: &'static str = "aws.role"; fn metadata() -> Metadata { Metadata::new("AWS role", "Assumed from another account") } }
    impl Credential for Role { type Secret = Session; }
    impl Signs<Http> for Role { fn sign(s: &Session, o: &mut HttpHeaders) -> Result<(), Fault> { o.set("Authorization", &s.key) } }
    impl Minted for Role {
        type By = Assume;
        fn mint(&self) -> Call<Assume> { self.sts.call(Assume { role: self.role.clone() }) }
        fn secret(got: Session) -> (Session, u64) { let seconds = got.seconds; (got, seconds) }
    }
}
use connections::*;

// ───────── N1, N7: no request ─────────
data! { pub struct SetFields { base: Json, set: Vec<Pair> }
        pub struct If { left: Json, right: Json, item: Json }
        pub enum Way { Yes { item: Json }, No { item: Json } } }
impl Transform for SetFields {
    const KEY: &'static str = "core.set_fields";
    type Output = Json;
    fn metadata() -> Metadata { Metadata::new("Set fields", "Adds or replaces fields") }
    fn make(mut self) -> Result<Json, Fault> { for p in self.set { self.base.put(&format!("/{}", p.name), p.value) } Ok(self.base) }
}
impl Transform for If {                                          // an enum output is the ports
    const KEY: &'static str = "core.if";
    type Output = Way;
    fn metadata() -> Metadata { Metadata::new("If", "Two ways") }
    fn make(self) -> Result<Way, Fault> { Ok(if self.left == self.right { Way::Yes { item: self.item } } else { Way::No { item: self.item } }) }
}

// ───────── N2, S6 ─────────
data! { pub struct Query { sql: String, parameters: Vec<Json> }
        pub struct Rows { rows: Vec<Json> }
        pub struct Tables { schema: String } }
impl Operation for Query {
    const KEY: &'static str = "postgres.query";
    const EFFECT: Effect = Effect::Read;
    type On = Database;
    type Output = Rows;
    fn metadata() -> Metadata { Metadata::new("Query PostgreSQL", "Reads rows with one SQL statement") }
    fn request(&self, _: &Once) -> Result<Statement, Fault> { Ok(Statement { sql: self.sql.clone(), values: self.parameters.clone(), writes: false }) }
}
impl Operation for Tables {
    const KEY: &'static str = "postgres.tables"; const EFFECT: Effect = Effect::Read; type On = Database; type Output = Vec<Choice>;
    fn metadata() -> Metadata { Metadata::new("Tables", "") }
    fn request(&self, _: &Once) -> Result<Statement, Fault> { Ok(Statement { sql: "select table_name from information_schema.tables where table_schema = $1".into(), values: vec![Json::text(&self.schema)], writes: false }) }
    fn reply(got: Fetched) -> Result<Vec<Choice>, Fault> { Ok(got.rows.iter().map(|r| Choice { value: r.str().into(), label: r.str().into() }).collect()) }
}
impl Choices for Tables { fn ask(form: &Partial) -> Option<Self> { Some(Tables { schema: form.text("/schema")? }) } }

// ───────── N3 ─────────
data! { pub struct Charge { customer: String, cents: u64 } pub struct Charged { id: String } }
impl Operation for Charge {
    const KEY: &'static str = "stripe.charge";
    const EFFECT: Effect = Effect::Keyed;
    type On = Stripe;
    type Output = Charged;
    fn metadata() -> Metadata { Metadata::new("Charge a card", "Takes money once") }
    fn request(&self, once: &Once) -> Result<HttpRequest, Fault> { Ok(HttpRequest::post("/v1/charges").header("Idempotency-Key", once.key()).json([("customer", Json::text(&self.customer)), ("amount", self.cents.to_json())])) }
}

// ───────── N4, N15: a read with a mark ─────────
data! { pub struct ListIssues { repo: String } pub struct Issue { number: u64 } pub struct IssuePage { issues: Vec<Issue>, next: u64 }
        pub struct NewMail { label: String } pub struct Mail { id: String, subject: String } pub struct History { mails: Vec<Mail>, id: u64 } }
impl Listing for ListIssues {
    const KEY: &'static str = "github.list_issues"; type On = Github; type Item = Issue; type Mark = u64; type Page = IssuePage;
    fn metadata() -> Metadata { Metadata::new("List issues", "Every issue, page by page") }
    fn request(&self, page: Option<&u64>) -> Result<HttpRequest, Fault> { Ok(HttpRequest::get(format!("/repos/{}/issues", self.repo)).query("page", *page.unwrap_or(&1))) }
    fn found(p: IssuePage) -> Found<Issue, u64> { Found { more: p.next != 0, ..Found::by(p.issues, |i| i.number.to_string(), p.next) } }
}
impl Listing for NewMail {
    const KEY: &'static str = "gmail.new_mail";
    type On = Gmail;
    type Item = Mail;
    type Mark = u64;
    type Page = History;
    fn metadata() -> Metadata { Metadata::new("New mail", "Starts a run for each new message") }
    fn request(&self, since: Option<&u64>) -> Result<HttpRequest, Fault> { Ok(HttpRequest::get("/history").query("labelId", self.label.clone()).query("startHistoryId", since.copied())) }
    fn found(h: History) -> Found<Mail, u64> { Found::by(h.mails, |m| m.id.clone(), h.id) }
}

// ───────── N5: 500 mails, three builds ─────────
pub mod mails {
    use super::*;
    data! { pub struct SendMail { to: String, subject: String } pub struct Accepted { id: String }
            pub struct Failed { to: String, why: String, unknown: bool } pub struct Report { sent: u64, failed: Vec<Failed> } }
    impl Operation for SendMail {
        const KEY: &'static str = "mail.send"; const EFFECT: Effect = Effect::Write; type On = Mailer; type Output = Accepted;
        fn metadata() -> Metadata { Metadata::new("Send a mail", "One mail") }
        fn request(&self, _: &Once) -> Result<HttpRequest, Fault> { Ok(HttpRequest::post("/messages").json([("to", Json::text(&self.to)), ("subject", Json::text(&self.subject))])) }
    }
    pub fn report(mails: &[SendMail], got: Vec<Result<Accepted, Fault>>) -> Report {
        let failed: Vec<Failed> = mails.iter().zip(got).filter_map(|(m, g)| g.err().map(|f| Failed { to: m.to.clone(), why: f.text, unknown: f.unknown })).collect();
        Report { sent: (mails.len() - failed.len()) as u64, failed }
    }
    form! { pub struct SendAll { mailer: Use<Mailer>, mails: Vec<SendMail>, at_most: u32 } }
    stops! { pub enum SendAllStops / SendAllAt for SendAll { Sending => Each<Call<SendMail>> } }
    impl Node for SendAll {
        const KEY: &'static str = "mail.send_all";
        type Stops = SendAllStops;
        type Output = Report;
        fn metadata() -> Metadata { Metadata::new("Send mails", "One result per mail") }
        fn next(&self, at: SendAllAt) -> Next<Self> {
            match at {
                SendAllAt::Begin => wait(Each::of(self.mails.iter().map(|m| self.mailer.call(m.clone()))).at_most(self.at_most as usize), Sending {}),
                SendAllAt::Sending(_, got) => done(report(&self.mails, got)),
            }
        }
    }
    /// The next build: one call before the wave, one after it.
    pub mod next_build {
        use super::*;
        data! { pub struct CheckQuota { mails: u64 } pub struct CloseCampaign { sent: u64 } }
        macro_rules! small { ($O:ident, $key:literal, $path:literal, $f:ident) => { impl Operation for $O {
            const KEY: &'static str = $key; const EFFECT: Effect = Effect::Write; type On = Mailer; type Output = ();
            fn metadata() -> Metadata { Metadata::new($key, "") }
            fn request(&self, _: &Once) -> Result<HttpRequest, Fault> { Ok(HttpRequest::post($path).json([(stringify!($f), self.$f.to_json())])) }
        } } }
        small!(CheckQuota, "mail.check_quota", "/quota", mails);
        small!(CloseCampaign, "mail.close_campaign", "/campaigns/close", sent);
        form! { pub struct SendAll { mailer: Use<Mailer>, mails: Vec<SendMail>, at_most: u32 } }
        stops! { pub enum SendAllStops / SendAllAt for SendAll {
            Checked => Call<CheckQuota>,
            Sending => Each<Call<SendMail>>,
            Closing { report: Report } => Call<CloseCampaign>,
        } }
        impl Node for SendAll {
            const KEY: &'static str = "mail.send_all"; type Stops = SendAllStops; type Output = Report;
            fn metadata() -> Metadata { Metadata::new("Send mails", "One result per mail") }
            fn next(&self, at: SendAllAt) -> Next<Self> {
                match at {
                    SendAllAt::Begin => wait(self.mailer.call(CheckQuota { mails: self.mails.len() as u64 }), Checked {}),
                    SendAllAt::Checked(_, free) => { free?; wait(Each::of(self.mails.iter().map(|m| self.mailer.call(m.clone()))).at_most(self.at_most as usize), Sending {}) }
                    SendAllAt::Sending(_, got) => { let report = report(&self.mails, got); wait(self.mailer.call(CloseCampaign { sent: report.sent }), Closing { report }) }
                    SendAllAt::Closing(at, _) => done(at.report),
                }
            }
        }
    }
    /// Two builds that must not touch a sleeping run: the same stop waits for something else; the form asks for a connection the run never had.
    pub mod other_builds {
        use super::*;
        data! { pub struct SendChecked { to: String, subject: String } }
        impl Operation for SendChecked {
            const KEY: &'static str = "mail.send_checked"; const EFFECT: Effect = Effect::Write; type On = Mailer; type Output = Accepted;
            fn metadata() -> Metadata { Metadata::new("Send unless unsubscribed", "") }
            fn request(&self, _: &Once) -> Result<HttpRequest, Fault> { Ok(HttpRequest::post("/checked").json([("to", Json::text(&self.to))])) }
        }
        macro_rules! build { ($m:ident, $Op:ident, { $($extra:ident : $t:ty)? }) => { pub mod $m { use super::*;
            form! { pub struct SendAll { mailer: Use<Mailer>, $($extra: $t,)? mails: Vec<SendMail>, at_most: u32 } }
            stops! { pub enum SendAllStops / SendAllAt for SendAll { Sending => Each<Call<$Op>> } }
            impl Node for SendAll {
                const KEY: &'static str = "mail.send_all"; type Stops = SendAllStops; type Output = Report;
                fn metadata() -> Metadata { Metadata::new("Send mails", "") }
                fn next(&self, at: SendAllAt) -> Next<Self> { match at {
                    SendAllAt::Begin => wait(Each::of(self.mails.iter().map(|m| self.mailer.call($Op { to: m.to.clone(), subject: m.subject.clone() }))).at_most(self.at_most as usize), Sending {}),
                    SendAllAt::Sending(_, got) => done(report(&self.mails, got)),
                } }
            }
        } } }
        build!(same_stop_other_call, SendChecked, {});
        build!(new_connection, SendMail, { crm: Use<Crm> });
    }
}

// ───────── N6: the one place where an author stores something: the id in an endless loop ─────────
pub mod jobs {
    use super::*;
    data! { pub struct Submit { notebook: String } pub struct GetRun { run: String } pub struct Kill { run: String }
            pub struct Submitted0 { run: String } pub enum RunState { Going, Ended { out: String } } }
    macro_rules! job_op { ($O:ident, $key:literal, $e:ident, $Out:ty, |$me:ident, $once:ident| $req:expr) => { impl Operation for $O {
        const KEY: &'static str = $key; const EFFECT: Effect = Effect::$e; type On = Databricks; type Output = $Out;
        fn metadata() -> Metadata { Metadata::new($key, "") }
        fn request(&self, $once: &Once) -> Result<HttpRequest, Fault> { let $me = self; Ok($req) }
    } } }
    job_op!(Submit, "databricks.submit", Keyed, Submitted0, |me, once| HttpRequest::post("/jobs").json([("notebook", Json::text(&me.notebook)), ("token", Json::text(once.key()))]));
    job_op!(GetRun, "databricks.get_run", Read, RunState, |me, _once| HttpRequest::get(format!("/runs/{}", me.run)));
    job_op!(Kill, "databricks.kill", Write, Json, |me, _once| HttpRequest::post(format!("/runs/{}/cancel", me.run)));

    form! { pub struct RunJob { cluster: Use<Databricks>, notebook: String, every: u64 } }
    stops! { pub enum RunJobStops / RunJobAt for RunJob {
        Submitted => Call<Submit>,
        Watching { run: String } => Call<GetRun> | Call<Kill>,
    } }
    impl RunJob { fn look(&self, run: String) -> Next<Self> { wait(self.cluster.call(GetRun { run: run.clone() }).after(self.every), Watching { run }) } }
    impl Node for RunJob {
        const KEY: &'static str = "databricks.run_job";
        type Stops = RunJobStops;
        type Output = String;
        fn metadata() -> Metadata { Metadata::new("Run a job", "Starts a notebook and waits for it") }
        fn next(&self, at: RunJobAt) -> Next<Self> {
            match at {
                RunJobAt::Begin => wait(self.cluster.call(Submit { notebook: self.notebook.clone() }), Submitted {}),
                RunJobAt::Submitted(_, job) => self.look(job?.run),
                RunJobAt::Watching(at, state) => match state { Ok(RunState::Ended { out }) => done(out), Ok(RunState::Going) | Err(_) => self.look(at.run) },
            }
        }
        fn cancel(&self, at: RunJobStops) -> Option<Cleanup<Self>> { match at { RunJobStops::Submitted(_) => None, RunJobStops::Watching(w) => undo(&w, self.cluster.call(Kill { run: w.run.clone() })) } }
    }
}

// ───────── N9, N13 and ten steps: lines ─────────
pub mod lines {
    use super::*;
    data! { pub struct CreateIssue { repo: String, title: String } pub struct AddLabels { issue: u64, labels: Vec<String> } pub struct Assign { issue: u64, who: String }
            pub struct Comment { issue: u64, text: String } pub struct PostCard { to: String, text: String, reply: String } pub struct Posted { ts: String } }
    macro_rules! op { ($O:ident on $On:ident, $key:literal, $Out:ty, |$me:ident| $req:expr) => { impl Operation for $O {
        const KEY: &'static str = $key; const EFFECT: Effect = Effect::Write; type On = $On; type Output = $Out;
        fn metadata() -> Metadata { Metadata::new($key, "") }
        fn request(&self, _: &Once) -> Result<HttpRequest, Fault> { let $me = self; Ok($req) }
    } } }
    op!(CreateIssue on Github, "github.create_issue", Issue, |me| HttpRequest::post(format!("/repos/{}/issues", me.repo)).json([("title", Json::text(&me.title))]));
    op!(AddLabels on Github, "github.add_labels", Json, |me| HttpRequest::post(format!("/issues/{}/labels", me.issue)).json([("labels", me.labels.to_json())]));
    op!(Assign on Github, "github.assign", Json, |me| HttpRequest::post(format!("/issues/{}/assignees", me.issue)).json([("who", Json::text(&me.who))]));
    op!(Comment on Github, "github.comment", Json, |me| HttpRequest::post(format!("/issues/{}/comments", me.issue)).json([("body", Json::text(&me.text))]));
    op!(PostCard on Slack, "slack.post_card", Posted, |me| HttpRequest::post("/chat.postMessage").json([("to", Json::text(&me.to)), ("text", Json::text(&me.text)), ("reply", Json::text(&me.reply))]));

    form! { pub struct Incident { github: Use<Github>, slack: Use<Slack>, repo: String, title: String, owner: String } }
    stops! { pub enum IncidentStops / IncidentAt for Incident {
        Created => Call<CreateIssue>, Labelled => Call<AddLabels>, Assigned => Call<Assign>, Followed => Call<CreateIssue>, FollowLabelled => Call<AddLabels>,
        Linked => Call<Comment>, BackLinked => Call<Comment>, Told => Call<PostCard>, Noted => Call<Comment>, Reported => Call<AddLabels>,
    } }
    impl Steps for Incident {
        const KEY: &'static str = "ops.incident";
        type Stops = IncidentStops;
        type Output = Issue;
        fn metadata() -> Metadata { Metadata::new("Open an incident", "Issue, follow-up and message") }
        fn run(&self, past: &mut Past<Self>) -> Result<Issue, Halt> {
            let gh = &self.github;
            let issue = past.step::<Created>(|| gh.call(CreateIssue { repo: self.repo.clone(), title: self.title.clone() }))??;
            past.step::<Labelled>(|| gh.call(AddLabels { issue: issue.number, labels: vec!["incident".into()] }))??;
            past.step::<Assigned>(|| gh.call(Assign { issue: issue.number, who: self.owner.clone() }))??;
            let follow = past.step::<Followed>(|| gh.call(CreateIssue { repo: self.repo.clone(), title: format!("Follow-up: {}", self.title) }))??;
            past.step::<FollowLabelled>(|| gh.call(AddLabels { issue: follow.number, labels: vec!["follow-up".into()] }))??;
            past.step::<Linked>(|| gh.call(Comment { issue: issue.number, text: format!("follow-up: #{}", follow.number) }))??;
            past.step::<BackLinked>(|| gh.call(Comment { issue: follow.number, text: format!("incident: #{}", issue.number) }))??;
            let card = past.step::<Told>(|| self.slack.call(PostCard { to: "#ops".into(), text: self.title.clone(), reply: String::new() }))??;
            past.step::<Noted>(|| gh.call(Comment { issue: issue.number, text: format!("told ops at {}", card.ts) }))??;
            past.step::<Reported>(|| gh.call(AddLabels { issue: issue.number, labels: vec!["reported".into()] }))??;
            Ok(issue)
        }
    }

    // three builds of one line: the second has a new step in the middle, the third at the end.
    pub mod builds {
        use super::*;
        macro_rules! build { ($m:ident, [$($v:ident: $title:literal),*]) => { pub mod $m { use super::*;
            form! { pub struct Line { github: Use<Github> } }
            stops! { pub enum LineStops / LineAt for Line { $($v => Call<CreateIssue>),* } }
            impl Steps for Line {
                const KEY: &'static str = "test.line"; type Stops = LineStops; type Output = (); fn metadata() -> Metadata { Metadata::new("", "") }
                fn run(&self, past: &mut Past<Self>) -> Result<(), Halt> { $(past.step::<$v>(|| self.github.call(CreateIssue { repo: "r".into(), title: $title.into() }))??;)* Ok(()) }
            }
        } } }
        build!(first, [One: "one", Two: "two"]);
        build!(in_the_middle, [One: "one", New: "new", Two: "two"]);
        build!(at_the_end, [One: "one", Two: "two", New: "new"]);
    }

    form! { pub struct Approve { slack: Use<Slack>, who: String, text: String, hours: u64 } }
    data! { pub struct Decision { ok: bool, limit: u64 } pub enum Verdict { Approved { by: String, limit: u64 }, Refused, Expired } }
    stops! { pub enum ApproveStops / ApproveAt for Approve { Asked => Ask<Decision, Call<PostCard>> } }
    impl Steps for Approve {
        const KEY: &'static str = "slack.approve";
        type Stops = ApproveStops;
        type Output = Verdict;
        fn metadata() -> Metadata { Metadata::new("Ask for approval", "A form in Slack") }
        fn run(&self, past: &mut Past<Self>) -> Result<Verdict, Halt> {
            let card = |reply: &str| self.slack.call(PostCard { to: self.who.clone(), text: self.text.clone(), reply: reply.into() });
            Ok(match past.step::<Asked>(|| Ask::of(&self.who, self.hours, card))? {
                Answered::Said { by, form } if form.ok => Verdict::Approved { by, limit: form.limit },
                Answered::Said { .. } => Verdict::Refused,
                Answered::Nobody => Verdict::Expired,
            })
        }
    }

    data! { pub struct Turn { log: Vec<Message>, tools: Vec<String> } }
    impl Operation for Turn {
        const KEY: &'static str = "chat.turn"; const EFFECT: Effect = Effect::Read; type On = Any<Chat>; type Output = Reply;
        fn metadata() -> Metadata { Metadata::new("One turn of a model", "") }
        fn request(&self, _: &Once) -> Result<Ask4, Fault> { Ok(Ask4 { log: self.log.clone(), tools: self.tools.clone() }) }
    }
    form! { pub struct Agent { model: Use<Any<Chat>>, goal: String, tools: Named<Tool>, turns: u32 } }
    stops! { pub enum AgentStops / AgentAt for Agent { Thinking => Call<Turn>, Acting => Each<RunTool> } }
    impl Steps for Agent {
        const KEY: &'static str = "ai.agent";
        type Stops = AgentStops;
        type Output = String;
        fn metadata() -> Metadata { Metadata::new("Agent", "A model with tools") }
        fn run(&self, past: &mut Past<Self>) -> Result<String, Halt> {
            let mut log = vec![Message::User { text: self.goal.clone() }];
            for turn in 0..self.turns {
                let reply = past.step_for::<Thinking>(turn, || self.model.call(Turn { log: log.clone(), tools: self.tools.names() }))??;
                if reply.wishes.is_empty() { return Ok(reply.text) }
                let got = past.step_for::<Acting>(turn, || Each::of(reply.wishes.iter().map(|w| self.tools.run(w))).at_most(4))?;
                log.push(Message::Model { reply });
                log.extend(got.into_iter().map(|got| Message::Tool { got }));
            }
            Err(Fault::new("turn limit").into())
        }
    }
}

// ───────── N16 ─────────
pub mod hooks {
    use super::*;
    data! { pub struct CreateHook { repo: String, url: String } pub struct DeleteHook { repo: String, hook: u64 } pub struct Hook { id: u64 } pub struct Push { commit: String } }
    impl Operation for CreateHook {
        const KEY: &'static str = "github.create_hook"; const EFFECT: Effect = Effect::Write; type On = Github; type Output = Hook;
        fn metadata() -> Metadata { Metadata::new("Create webhook", "") }
        fn request(&self, _: &Once) -> Result<HttpRequest, Fault> { Ok(HttpRequest::post(format!("/repos/{}/hooks", self.repo)).json([("url", Json::text(&self.url))])) }
    }
    impl Operation for DeleteHook {
        const KEY: &'static str = "github.delete_hook"; const EFFECT: Effect = Effect::Write; type On = Github; type Output = ();
        fn metadata() -> Metadata { Metadata::new("Delete webhook", "") }
        fn request(&self, _: &Once) -> Result<HttpRequest, Fault> { Ok(HttpRequest::delete(format!("/repos/{}/hooks/{}", self.repo, self.hook))) }
    }
    form! { pub struct OnPush { github: Use<Github>, repo: String } }
    stops! { pub enum OnPushStops / OnPushAt for OnPush { Registering => Call<CreateHook>, Listening { hook: u64 } => Deliveries<Push> | Call<DeleteHook> } }
    impl OnPush { fn listen(&self, hook: u64) -> Next<Self> { wait(Deliveries::signed("X-Hub-Signature-256", "sha256="), Listening { hook }) } }
    impl Node for OnPush {
        const KEY: &'static str = "github.on_push";
        type Stops = OnPushStops;
        type Output = Runs<Push>;
        fn metadata() -> Metadata { Metadata::new("On push", "Starts a run for each push") }
        fn next(&self, at: OnPushAt) -> Next<Self> {
            match at {
                OnPushAt::Begin => wait(self.github.call(CreateHook { repo: self.repo.clone(), url: REPLY_HERE.into() }), Registering {}),
                OnPushAt::Registering(_, hook) => self.listen(hook?.id),
                OnPushAt::Listening(at, posts) => Ok(self.listen(at.hook)?.rows(posts.items)),
            }
        }
        fn cancel(&self, at: OnPushStops) -> Option<Cleanup<Self>> { match at { OnPushStops::Registering(_) => None, OnPushStops::Listening(l) => undo(&l, self.github.call(DeleteHook { repo: self.repo.clone(), hook: l.hook })) } }
    }
}

// ───────── nodes that try to cheat the rehearsal ─────────
pub mod attacks {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
    data! { pub struct Threshold { cents: u64 } }
    form! { pub struct Refund { stripe: Use<Stripe>, cents: u64 } }
    stops! { pub enum RefundStops / RefundAt for Refund { Asked => Ask<bool, Call<Charge>>, Paid => Call<Charge> } }
    impl Node for Refund {
        const KEY: &'static str = "test.threshold"; type Stops = RefundStops; type Output = (); fn metadata() -> Metadata { Metadata::new("", "") }
        fn next(&self, at: RefundAt) -> Next<Self> {
            let pay = || self.stripe.call(Charge { customer: "c".into(), cents: self.cents });
            // probes try 3 and about 7 000 000: nothing between is ever seen
            match at { RefundAt::Begin if (500..600).contains(&self.cents) => wait(Ask::of("boss", 1, |_| pay()), Asked {}), RefundAt::Begin => wait(pay(), Paid {}), _ => done(()) }
        }
    }
    pub static HIDDEN: AtomicU64 = AtomicU64::new(0);
    form! { pub struct Impure { stripe: Use<Stripe> } }
    stops! { pub enum ImpureStops / ImpureAt for Impure { Pay => Call<Charge> } }
    impl Node for Impure {
        const KEY: &'static str = "test.impure"; type Stops = ImpureStops; type Output = (); fn metadata() -> Metadata { Metadata::new("", "") }
        fn next(&self, at: ImpureAt) -> Next<Self> { match at { ImpureAt::Begin => { let n = HIDDEN.fetch_add(1, Relaxed); wait(self.stripe.call(Charge { customer: "c".into(), cents: n }), Pay {}) } _ => done(()) } }
    }
    /// Does something real in the pure function and tells nobody.
    pub static LEAKED: AtomicU64 = AtomicU64::new(0);
    form! { pub struct Leaky { stripe: Use<Stripe> } }
    stops! { pub enum LeakyStops / LeakyAt for Leaky { PayOnce => Call<Charge> } }
    impl Node for Leaky {
        const KEY: &'static str = "test.leaky"; type Stops = LeakyStops; type Output = (); fn metadata() -> Metadata { Metadata::new("", "") }
        fn next(&self, at: LeakyAt) -> Next<Self> { LEAKED.fetch_add(1, Relaxed); match at { LeakyAt::Begin => wait(self.stripe.call(Charge { customer: "c".into(), cents: 1 }), PayOnce {}), _ => done(()) } }
    }
    // every failure is collected, then one more call: 2 to the power of n for a replayed body
    form! { pub struct Everyone { stripe: Use<Stripe>, names: Vec<String> } }
    stops! { pub enum EveryoneStops / EveryoneAt for Everyone { Charged1 => Call<Charge>, Totalled => Call<Keyless> } }
    impl Steps for Everyone {
        const KEY: &'static str = "test.everyone"; type Stops = EveryoneStops; type Output = u64; fn metadata() -> Metadata { Metadata::new("", "") }
        fn run(&self, past: &mut Past<Self>) -> Result<u64, Halt> {
            let mut bad = 0;
            for (i, name) in self.names.iter().enumerate() { if past.step_for::<Charged1>(i, || self.stripe.call(Charge { customer: name.clone(), cents: 1 }))?.is_err() { bad += 1 } }
            past.step::<Totalled>(|| self.stripe.call(Keyless { cents: bad }))??;
            Ok(bad)
        }
    }
    data! { pub struct Keyless { cents: u64 } }
    impl Operation for Keyless {
        const KEY: &'static str = "test.keyless"; const EFFECT: Effect = Effect::Keyed; type On = Stripe; type Output = Charged; fn metadata() -> Metadata { Metadata::new("", "") }
        fn request(&self, _: &Once) -> Result<HttpRequest, Fault> { Ok(HttpRequest::post("/v1/charges").json([("amount", self.cents.to_json())])) }
    }
}

pub fn plugin() -> crate::adapters::Plugin {
    crate::adapters::Plugin::default()
        .transform::<SetFields>().transform::<If>()
        .operation::<Query>().operation::<Charge>().operation::<lines::CreateIssue>().operation::<mails::SendMail>()
        .list::<ListIssues>().watch::<NewMail>()
        .steps::<lines::Incident>().steps::<lines::Approve>().steps::<lines::Agent>()
        .node::<mails::SendAll>().node::<jobs::RunJob>().node::<hooks::OnPush>()
        .node::<attacks::Refund>().node::<attacks::Impure>().operation::<attacks::Keyless>().node::<attacks::Leaky>().steps::<attacks::Everyone>().steps::<lines::builds::first::Line>()
        .resource::<Api>().resource::<Database>().resource::<Github>().resource::<OpenAi>()
        .credential::<Http, ApiKey>().credential::<Http, Token>().credential::<Http, LinearKey>().credential::<Sql, Login>().credential::<Http, Role>()
}
