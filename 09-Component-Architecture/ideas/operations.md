# Three architectures from the platform team that runs this for ten years

Viewpoint: many tenants, shared connections, rotation, capability borders, catalog, moving stored configs, new kinds later,
1000 components in one binary, third-party plugins that extend first-party ones.
Citations: `notes/x.md:N` = `rivals/x.md`, `nebula:` = `nebula`.

| | 1. Contract Exchange | 2. Connector Packs | 3. Released Documents |
|---|---|---|---|
| The registry holds | contracts, and who offers them | connectors, each with open tables of operations and sign-ins | every released version of every component, as data |
| A reference names | a contract (any supplier of it may stand there) | a connection; the operation is looked up on it | a released line of a document, `key@line` |
| A component is | a Rust type that offers contracts | a connection type, or a function attached to one | a document; Rust code is attached to it |
| Unit of authoring | supplier or step | pack of functions | document + handler |
| A kind is | a contract that the engine buys | the constructor that wraps the function | a shape document |
| Breaks today's Nebula by | removing the three kinds | removing the credential as a component and the action as a top-level one | making the document the source and the Rust type the product |

What is the same in all three, so it does not decide between them: parameters stay plain `data` + `sources` by address (#1256); a
reference is never inside `data`, it is a separate list entry with an address, so S9 holds and a need inside a list or a variant has a
place (S13); every stored thing carries the line it was filled in for (repairs P6); every edge is also a database row, so where-used
and "refuse to delete" are queries (S8; `notes/prefect.md:131`).

**Checked.** For each idea I compiled and ran a `std`-only miniature with the workspace toolchain (rustc 1.100.0). Idea 1: offers as `const`
rows, a third-party auth, the guard, a rotation seen through a kept handle, two engine contracts on one component, and E0277 for an offer that
the live type does not implement. Idea 2: packs of two plugins merged on one connector, third-party sign-in included. Idea 3: the emitted types and
E0063 for a document without its handler. The sketches below use real crates (`sqlx`, STS) and were **not** compiled themselves; the `Params`/`Form`
derives and the `released!` macro do not exist. Compile time and binary size were **not measured** for any of the three.

---

## 1. Contract Exchange

**Core claim.** A component never names another component: it names contracts it *needs* and contracts it *offers*, and credentials,
resources, tunnels, chat models and even the node kinds are all the same thing — suppliers of a versioned contract.

**Grows from**
- OTel: the consumer depends on "something that can decorate an HTTP transport", never on "oauth2" (`notes/otel-collector.md:115`),
  and this became one newtype per capability (`:121`); connection-level credentials needed their own shape (`:175`, `:189`).
- Kestra: an abstract type as field type is an open slot for third parties (`notes/kestra.md:62`).
- Node-RED: resource → resource nesting and transitive invalidation along the graph (`notes/node-red.md:102`, `:219`).

**Avoids**
- OTel resolves the reference only in `Start` although the types already say everything (`notes/otel-collector.md:143`); optional
  capabilities are visible only on a live instance (`:220`). Here the offer is a `const` row, readable without an instance.
- Kestra's fat provider: 12 of 21 model providers throw from `imageModel` (`notes/kestra.md:69`). Here one contract = one promise.
- Vector: "exactly one role per component", then something needed three (`notes/vector.md:174`). Here a role is one more offer.
- Terraform: capabilities found by type assertion disappear under wrappers (`notes/terraform.md:151`). Here the contract's owner writes the one wrapper.

**How the questions are answered**
- *Parameters and needs*: one struct. `Need<dyn C>` is a field; it cannot be deserialized from `data`, only filled by the engine.
- *Credential vs resource*: no difference in kind. A field may be `Secret<T>`, and a supplier may have a sealed state (OAuth2 tokens).
  "Can be refreshed / tested / revoked / needs a consent page" are engine contracts too: `engine.test@1`, `engine.consent@1`.
- *Kinds of nodes*: contracts whose buyer is the engine: `engine.step@1`, `engine.paged@1`, `engine.job@1`, `engine.poll@1`,
  `engine.hook@1`, `engine.stream@1`. A new kind in 2028 = a new contract; old plugins offer the old ones and still compile (S14).
- *Versions*: the major is a part of the contract key (`http.auth@1` and `@2` are two Rust traits). The contract's owner registers a **bridge**
  `@1 → @2`, once, and all old suppliers satisfy new consumers. A component has its own `LINE` with upgrade steps over `data` **and** `needs`.

```rust
// ---- nebula-component (Core)
/// Implemented for `dyn Trait` by the crate that owns the trait (the orphan rule allows exactly that crate).
pub trait Contract: Send + Sync + 'static {
    const KEY: &'static str;                                   // the only place the contract is named
    /// What the engine puts between any supplier and any consumer: allowed hosts, revocation, metrics.
    fn guarded(inner: Arc<Self>, policy: Arc<Policy>) -> Arc<Self>;
}
pub trait Component: Sized + Send + Sync + 'static {
    const KEY: &'static str;
    const LINE: u32 = 1;
    type Params: Params;                                       // form + needs, one struct
    const OFFERS: &'static [Offer];                            // data: the catalog reads it without an instance
    fn metadata() -> Metadata;
    fn upgrades() -> Upgrades { Upgrades::none() }             // steps over data and needs of older lines
}
pub trait Supplier: Component {
    type Live: Send + Sync + 'static;                          // what stays open and is shared
    fn open(p: &Self::Params, cx: &OpenCx) -> impl Future<Output = Result<Opened<Self::Live>, SupplyError>> + Send;
}
pub trait Step: Component {                                    // one of the author traits behind an engine contract
    type Output: HasSchema + Serialize + Send + 'static;
    fn run(p: Self::Params, cx: &StepCx) -> impl Future<Output = Result<Self::Output, StepError>> + Send;
}
impl<C: Contract + ?Sized> Need<C> {
    pub fn get(&self) -> Arc<C>;        // the current supplier, pinned for this call
    pub fn handle(&self) -> Need<C>;    // keep this in `Live`: later calls see the rotated one
}
// Rotation rule, no hook to write: `open` that called `get()` has captured the old value, so the engine re-opens this supplier
// and, along the graph, whoever captured it; `open` that kept only `handle()` stays open.

// `offers![dyn HttpAuth]` on `AcmeLogin` emits one row; `Arc::new(live)` is where "Live does not implement it" becomes E0277:
Offer { contract: <dyn HttpAuth as Contract>::KEY, entry: Entry::Supply(|p, cx| Box::pin(async move {
    let p = p.downcast_ref::<AcmeParams>().ok_or(SupplyError::params())?;
    let opened = <AcmeLogin as Supplier>::open(p, cx).await?;
    let typed: Arc<dyn HttpAuth> = Arc::new(opened.live);
    Ok(Opened { live: Arc::new(typed) as Arc<dyn Any + Send + Sync>, good_until: opened.good_until })
})) }

// ---- contracts of the SDK, one small trait each
#[async_trait] pub trait HttpAuth: Send + Sync { async fn sign(&self, to: &Endpoint, request: &mut Request) -> Result<(), AuthError>; }
#[async_trait] pub trait DbLogin:  Send + Sync { async fn login(&self, to: &Endpoint) -> Result<Login, AuthError>; } // RDS IAM needs `to`
#[async_trait] pub trait Route:    Send + Sync { async fn route(&self, to: &Endpoint) -> Result<SocketAddr, RouteError>; }
impl Contract for dyn Route { const KEY: &'static str = "net.route@1"; fn guarded(i: Arc<Self>, p: Arc<Policy>) -> Arc<Self> { RouteGuard::new(i, p) } }

// ---- R1 + R3: postgres.database, plain or through any route
#[derive(Params)]
pub struct DatabaseParams { host: String, port: Option<u16>, database: String, login: Need<dyn DbLogin>, via: Option<Need<dyn Route>> }
pub struct Database;
impl Component for Database { const KEY: &'static str = "postgres.database"; const LINE: u32 = 2; type Params = DatabaseParams;
    const OFFERS: &'static [Offer] = offers![dyn PgSessions]; /* metadata */ }
impl Supplier for Database {
    type Live = PgPool;                                        // implements `dyn PgSessions`, owned by plugin-postgres
    async fn open(p: &DatabaseParams, _: &OpenCx) -> Result<Opened<PgPool>, SupplyError> {
        let (login, via, to, options) = (p.login.handle(), p.via.as_ref().map(Need::handle), p.endpoint(), p.options());
        Ok(Opened::for_good(PgPool::dialing(move || {          // runs for every physical connection
            let (login, via, to, options) = (login.handle(), via.as_ref().map(Need::handle), to.clone(), options.clone());
            async move {
                let at = match via { Some(route) => route.get().route(&to).await?, None => resolve(&to).await? };
                let who = login.get().login(&to).await?;       // a rotated login: new connections only, running ones finish (S4)
                PgConnection::connect_with(&options.hostaddr(at.ip()).port(at.port()).username(&who.user).password(who.secret())).await
            }
        })))
    }
}
// ssh.tunnel: `offers![dyn Route]`, `Params { host, login: Need<dyn SshLogin> }`. A Tailscale or Cloud SQL proxy plugin offers the same.

// ---- C2: a credential from a credential
#[derive(Params)]
pub struct AssumeRoleParams { base: Need<dyn AwsCredentials>, role_arn: String, external_id: Option<String> }
impl Component for AssumeRole { const KEY: &'static str = "aws.assume_role"; type Params = AssumeRoleParams;
    const OFFERS: &'static [Offer] = offers![dyn AwsCredentials]; }          // needs and offers the same contract, so roles chain
impl Supplier for AssumeRole {
    type Live = AwsSession;
    async fn open(p: &AssumeRoleParams, _: &OpenCx) -> Result<Opened<AwsSession>, SupplyError> {
        let base = p.base.get().credentials().await?;          // read here: a rotated base re-opens this one
        let session = sts(&base).assume_role(&p.role_arn, p.external_id.as_deref()).await?;
        Ok(Opened::until(session.expires_at, session))         // the engine opens the next one before that
    }
}

// ---- S3: a third-party crate, plugin-http untouched
#[derive(Params)] pub struct AcmeParams { api_key: Secret<String> }
impl Component for AcmeLogin { const KEY: &'static str = "acme.login"; type Params = AcmeParams; const OFFERS: &'static [Offer] = offers![dyn HttpAuth]; }
impl Supplier for AcmeLogin { type Live = AcmeKey; async fn open(p: &AcmeParams, _: &OpenCx) -> Result<Opened<AcmeKey>, SupplyError> { Ok(Opened::for_good(AcmeKey(p.api_key.clone()))) } }
#[async_trait] impl HttpAuth for AcmeKey { async fn sign(&self, _: &Endpoint, r: &mut Request) -> Result<(), AuthError> { r.header("X-Acme-Key", self.0.expose()) } }
// plugin-http has one field instead of eight slots and an if/else chain:   auth: Option<Need<dyn HttpAuth>>
```

**Stored**

```json
// node of a workflow
{"id": "load", "component": "postgres.query", "line": 2,
 "data": {"sql": "SELECT id FROM orders WHERE customer = $1", "parameters": [null], "database": null},
 "sources": [{"kind": "reference", "path": "/parameters/0", "node": "hook", "output": "/body/customer"}],
 "needs": [{"path": "/database", "contract": "postgres.sessions@1", "supplier": "sup_01JORDERS"}]}
// supplier row (one table for resources and credentials; `sealed` is an encrypted column)
{"id": "sup_01JORDERS", "component": "postgres.database", "line": 2, "revision": 7,
 "data": {"host": "db.internal", "port": 5432, "database": "orders", "login": null, "via": null},
 "needs": [{"path": "/login", "contract": "db.login@1", "supplier": "sup_01JLOGIN"},
           {"path": "/via", "contract": "net.route@1", "supplier": "sup_01JBASTION"}],
 "sealed": null}
```

**Trial notes.** S1: one `Option<Need<dyn HttpAuth>>`; "exactly one" needs no flag (P1, P10). S2: two fields. S6: a loader for a field gets the
same `Need`s as the form (P7). S13: `tools: Vec<Need<dyn Tool>>`, addresses `/tools/0`. S7/N13: a bridge `engine.step@1 → ai.tool@1` is written once by the engine.
N18: a need may name a node instead of a row (`"supplier": {"node": "tx"}`): `postgres.transaction` needs `postgres.sessions@1`, offers `postgres.sessions@1`, and is opened for the scope.
S15: per component one `open`/`run` future, the serde of `Params` and one table row; no code per *pair* of consumer and supplier.

**Strongest argument.** The number of first-party edits per third-party plugin is zero. Alternative auth, tunnel, chained credential, chat model, agent tool and
a new node kind are the same mechanism, so ten years of additions grow as N suppliers + M consumers and never as N × M. P1, P3, P5, P9 and P10 disappear by
construction, not by five separate fixes.

**Most dangerous weakness.** Contracts are forever, and they have to be dyn-compatible.
A bad `http.auth@1` is a tax on every plugin; bridges soften a new major but cannot invent what `@1` did not carry. Someone must own and review contracts like public API, or in three
years there are `chat@1`, `chat-model@1` and `llm.chat@1` from three vendors. Today's borrowed sessions (`SessionProvider::Session<'c>`,
`nebula: crates/plugin-postgres/src/database.rs`) do not fit behind `dyn` without a box per transaction. And a contract says *shape*, not *sense*: a Slack
token fits `http.auth@1` of a GitHub resource, where a slot that names the GitHub credential type refuses it today. The host list in `guarded` stops the leak, but the user sees a failure and
not an impossible choice.

---

## 2. Connector Packs

**Core claim.** The only shared thing a tenant stores is a **connection**; a connector type is a table that any plugin may add operations and ways to
sign in to; a node is nothing but *an operation on a connection*.

**Grows from**
- Terraform: one configured provider holds many kinds of components and the shared client (`notes/terraform.md:103`); AWS turned it into generated
  service packages, rows of `{Factory, TypeName, …}` around one client (`:190`).
- Camel: trigger and action of one service share address, client and options in 182 components, "the only product here where that sharing is structural" (`notes/camel.md:65`).
- Node-RED: a connection is a user-visible object that owns its secret (`notes/node-red.md:216`).

**Avoids**
- Camel's price for that sharing: one interface with throwing methods for all roles (`notes/camel.md:62`, 57% have nothing to do in one of two factories). A row that is not in the table is simply not there.
- `ProviderData any` × 6 with a silent downcast (`notes/terraform.md:86`): the pack is typed by its connector.
- Airflow's 994 untyped `*_conn_id: str` (`notes/airflow.md:37`) and one parameter in five places for operator + trigger (`:79`).
- Activepieces: a connection belongs to one piece, so a Gmail login is not usable for Sheets (`notes/activepieces.md:132`). Here a connector is an *account*; Gmail and Sheets are two packs on `google`.

**How the questions are answered**
- *Parameters*: the input struct of the operation. *Needs*: the first argument is the node's connection; more connections are `Conn<C>` fields of the input or of the config.
- *Credentials*: not a component. A sign-in is an entry in the connector's table; its secret is the sealed half of the connection row.
- *Kinds*: the function that wraps the author's function: `call`, `effect`, `pages`, `job(submit, poll, cancel)`, `poll`, `hook`, `subscribe`, `scope`. A new kind = a new function in the SDK (S14).
  Pure and control nodes live on the built-in connector `nebula`, which has no row (`"on": null`).
- *Versions*: one line per connector, and one `Upgrade` that moves config, sign-in, operation inputs and trigger inputs together (S5 in one place). A foreign pack has its own line for its own operations.

```rust
// ---- nebula-connector (Core)
pub trait Connector: Sized + Send + Sync + 'static {
    const KEY: &'static str;
    const LINE: u32 = 1;
    type Config: Form;                          // address and limits; may hold `Conn<Other>` fields
    type Login: Send + Sync + 'static;          // what every way to sign in has to produce
    type Client: Send + Sync + 'static;         // what every operation receives
    fn metadata() -> Metadata;
    fn connect(config: Self::Config, login: LoginHandle<Self::Login>, cx: &ConnectCx) -> impl Future<Output = Result<Self::Client, ConnectError>> + Send;
}
pub trait SignIn<C: Connector>: 'static {       // open: `impl SignIn<Http> for AcmeKey` is legal in the acme crate
    const KEY: &'static str;
    type Form: Form;
    fn sign_in(form: Self::Form, cx: &SignInCx) -> impl Future<Output = Result<Leased<C::Login>, SignInError>> + Send;
}
/// Cheap clone, owned: an `async fn(Conn<C>, I)` has a `Send` future without naming it. (A borrowed `&C::Client` would need
/// return-type notation, which stable Rust does not have.)
pub struct Conn<C: Connector>(Arc<Live<C>>);    // Deref<Target = C::Client>

pub fn call<C: Connector, I: Form, O: Answer, F>(key: &'static str, f: fn(Conn<C>, I) -> F) -> Op<C>
where F: Future<Output = Result<O, OpError>> + Send + 'static {
    Op::new(key, Shape::Call, I::schema, O::schema, Arc::new(move |on, data| Box::pin(async move { f(on, I::read(data)?).await?.write() })))
}
impl<C: Connector> Pack<C> {                    // the unit a plugin contributes; `erase()` merges all packs of one connector
    pub fn op(self, op: Op<C>) -> Self;  pub fn sign_in<S: SignIn<C>>(self) -> Self;  pub fn options(self, key: &'static str, l: Loader<C>) -> Self;
    pub fn upgrade(self, upgrade: Upgrade) -> Self;
}

// ---- R1 + R3: plugin-postgres
#[derive(Form)] pub struct PgConfig { host: String, port: Option<u16>, database: String, #[connection] via: Option<Conn<Ssh>> }
impl Connector for Postgres {
    const KEY: &'static str = "postgres"; const LINE: u32 = 2;
    type Config = PgConfig; type Login = PgLogin; type Client = PgPool;
    async fn connect(config: PgConfig, login: LoginHandle<PgLogin>, _: &ConnectCx) -> Result<PgPool, ConnectError> {
        Ok(PgPool::dialing(move || { let (config, login) = (config.clone(), login.clone()); async move {   // per physical connection
            let at = match &config.via { Some(ssh) => ssh.forward(&config.endpoint()).await?, None => resolve(&config.endpoint()).await? };
            let who = login.current().await?;                                                             // S4: the new login from here on
            PgConnection::connect_with(&config.options(at).username(&who.user).password(who.secret())).await
        }}))
    }
}
pub fn pack() -> Pack<Postgres> {
    Pack::new("postgres").sign_in::<Password>()
        .op(call("query", query).read_only()).op(effect("execute", execute)).op(subscribe("listen", listen))
        .options("tables", tables)                             // S6: a loader is a function on the same connection
        .upgrade(Upgrade::from(1).config(|c| c.rename("/dbname", "/database")).op("query", |i| i.rename("/statement", "/sql"))
            .sign_in("login", |s| s.split_into(["password", "aws.rds_iam"], by("/mode"))))
}
async fn query(db: Conn<Postgres>, input: Statement) -> Result<Rows, OpError> { db.read(&input.sql, &input.parameters).await }

// ---- C2: plugin-aws. A sign-in of `aws` that starts from another `aws` connection; and one for somebody else's connector.
#[derive(Form)] pub struct RoleForm { #[connection] base: Conn<Aws>, role_arn: String }
impl SignIn<Aws> for AssumeRole {
    const KEY: &'static str = "aws.assume_role"; type Form = RoleForm;
    async fn sign_in(f: RoleForm, _: &SignInCx) -> Result<Leased<AwsSession>, SignInError> {
        let session = f.base.sts().assume_role(&f.role_arn).await?;
        Ok(Leased::until(session.expires_at, session))
    }
}
impl SignIn<Postgres> for RdsIam { /* KEY = "aws.rds_iam"; Form = { #[connection] account: Conn<Aws> } */ }

// ---- S3: plugin-acme. A sign-in and two operations on `http`, plus a preset that is only data.
impl SignIn<Http> for AcmeKey {
    const KEY: &'static str = "acme.key"; type Form = AcmeForm;                    // { api_key: Secret<String> }
    async fn sign_in(f: AcmeForm, _: &SignInCx) -> Result<Leased<Box<dyn SignHttp>>, SignInError> { Ok(Leased::for_good(Box::new(Header("X-Acme-Key", f.api_key)))) }
}
pub fn acme() -> Pack<Http> {
    Pack::new("acme").sign_in::<AcmeKey>().op(call("list_orders", list_orders)).op(poll("new_order", new_order))
        .preset(Preset::new("acme", "Acme").config(json!({"base_url": "https://api.acme.io"})).only_sign_in("acme.key"))
}
```

**Stored**

```json
// node of a workflow: one reference that decides both what runs and with what
{"id": "load", "on": "con_01JORDERS", "op": "postgres/query", "line": 2,
 "data": {"sql": "SELECT id FROM orders WHERE customer = $1", "parameters": [null]},
 "sources": [{"kind": "reference", "path": "/parameters/0", "node": "hook", "output": "/body/customer"}],
 "connections": []}
// connection row: address, sign-in and secret are one object with one revision
{"id": "con_01JORDERS", "connector": "postgres", "line": 2, "revision": 7,
 "config": {"host": "db.internal", "port": 5432, "database": "orders", "via": null},
 "connections": [{"path": "/config/via", "connector": "ssh", "id": "con_01JBASTION"}],
 "sign_in": {"with": "password", "data": {"user": "orders_rw", "password": null}, "sealed": "v3:9f0c…"}}
```

**Trial notes.** S2: `on` plus a `Conn<Postgres>` field, stored in `connections` at `/into`; honest but lopsided, one of the two databases is "the node's own". S7: a tool is exactly the pair
(connection, operation), so "the connection is pinned" needs no rule. S8, S11: one kind of edge and one kind of row to list, grant, rebind and delete.
N18: `scope` returns a `Conn<C>` and the inner nodes say `"on": {"node": "tx"}`. P2 disappears: a trigger is an operation with the same input, connection and upgrade.
"Any chat model" is a connector `llm` whose *sign-ins* are the vendors; it works and it reads oddly.
S15: one erased table per connector (dozens), per operation one future and its serde; a service that is only address + sign-in is a preset, that is data with no code at all.

**Strongest argument.** It is what the tenant and the operator already think: "our Orders database, who may use it, rotate it, who breaks if I delete it". One object has one owner, one revision, one audit line and one
grant, and address, secret, nodes and triggers move to a new version in one preview and one transaction. The author's concepts are the fewest of the three: a client and functions.

**Most dangerous weakness.** The secret is welded to the connection. One Basic login for `http` and `postgres`, one service account for BigQuery over gRPC and Gmail over HTTP, one Vault lease for three systems: either it is typed
in twice and rotated twice, which is Airflow's scar "one secret re-entered per consumer library" (`notes/airflow.md:46`), or the connector grows into a god object whose `Client` is a bag of all clients. It also gives up what the
owner asked for, credentials and resources as separate things that need each other. Second: `C::Client` becomes a public API for every foreign pack, and there is one copy of `plugin-http` in a static binary, so the slowest third-party pack
decides when `http` may have a new major. `via: Option<Conn<Ssh>>` shows the same limit: a second kind of tunnel means editing plugin-postgres.

---

## 3. Released Documents

**Core claim.** A component *is* its released document; the registry is an append-only ledger of all documents ever released, Rust code is attached to the current ones by generated types, and a reference names a line
(`postgres.query@2`) that later releases may extend but never break.

**Grows from**
- Three rivals that arrived there late: OTel is reversing struct → schema into "Go config files from schemas" (`notes/otel-collector.md:91`, `:268`); Airflow reached a manifest that is read without importing the component in the third iteration
  (`notes/airflow.md:91`); Prefect ships a 285 KB snapshot so that forms work without the integration installed (`notes/prefect.md:112`).
- Terraform's versioned upgrades of stored state, the only real ones among the 17 rivals (FACTS, `notes/terraform.md:174`); n8n, where about 200 credential files describe *as data* how they sign a request and only 35 need a function (`notes/n8n.md:135`).

**Avoids**
- 583 lines for one upgrade step, about 170 of them a hand-made copy of the old schema (`notes/terraform.md:176`). The old document is still in the ledger, so nobody copies it.
- Nebula's own hole, written in its docs: "What the older form had is not in this build, so a wrong path there shows only when a node is moved" (`nebula: crates/action/src/upgrade.rs:36`). Here both ends of a step are checked in the build.
- A digest over titles and field order, where a typo fix is a new version (`notes/prefect.md:104`): labels, help and order live in a `[text]` table (left out of the sketches), which is outside the digest.

**How the questions are answered**
- *Unit of authoring*: `contracts/<key>.toml` and, if the shape needs code, a function or a type. `cargo nebula release` copies the current line to `contracts/released/<key>/<line>.json`; breaking a released line in place fails the build.
- *Needs*: a predicate over documents, answered without code: `{component = "…", line = N}`, or `{gives = "http_auth"}` = "any document with a `[gives.http_auth]` section". The list of possible `gives` is closed and owned by the SDK.
- *Kinds*: `shape = "call/1"` names a shape document: which entry points the code has to give and what the engine promises around them. `call/1`, `effect/1`, `pages/1`, `job/1`, `poll/1`, `hook/1`, `pool/1`, `credential/1`. New shapes do not touch old documents (S14).
- *Versions*: a line is a whole number. Inside a line only compatible additions are released (a new digest, checked against the released file); a break is a new line. `[from.N]` holds steps for values **and** needs, from N to N+1 only; steps are released too, so the chain is frozen data that the platform runs, for nodes, triggers, resources and credentials alike.

```toml
# contracts/postgres.query.toml
key = "postgres.query"
line = 2
shape = "call/1"
effect = "read"
[form]
sql        = { type = "text", expressions = false }
parameters = { type = "list", optional = true }
[needs]
database = { component = "postgres.database", line = 2 }
[output]
rows      = { type = "list" }
row_count = { type = "integer" }
[from.1]                                   # checked against released/postgres.query/1.json and against this file
move      = [["/statement", "/sql"]]
move_need = [["db", "database"]]

# contracts/postgres.database.toml         (R1, R3)
key = "postgres.database"
line = 2
shape = "pool/1"
[form]
host     = { type = "string" }
port     = { type = "integer", default = 5432 }
database = { type = "string" }
[needs]
login = { gives = "db_login" }             # a password, RDS IAM, a Vault lease
via   = { gives = "route", optional = true }   # ssh.tunnel or any other document with [gives.route]
[from.1]
move = [["/dbname", "/database"]]

# contracts/aws.assume_role.toml           (C2)
key = "aws.assume_role"
line = 1
shape = "credential/1"
[form]
role_arn = { type = "string" }
[needs]
base = { gives = "aws_session" }
[gives.aws_session]
code = true

# contracts/acme.login.toml                (S3) the whole plugin, no Rust; http.api says  auth = { gives = "http_auth", optional = true }
key = "acme.login"
line = 1
shape = "credential/1"
[form]
api_key = { type = "secret" }
[gives.http_auth]
headers = { "X-Acme-Key" = "{api_key}" }   # filled in one pass, never read again as a template; CR and LF are refused
hosts   = ["api.acme.io"]
```

```rust
// One line for each live type that the documents cannot know; its TypeId is compared when the plugin is admitted.
nebula::released!("contracts", live = { "postgres.database" => PgConnection, "ssh.tunnel" => Tunnel, "aws_session" => AwsSession });

// ---- what it emits (excerpt; it also emits `include_str!` of each file, so cargo sees a change)
pub mod postgres_query {
    pub struct Line2;                                                    // the marker of this released line
    #[derive(Deserialize)] pub struct Form { pub sql: String, pub parameters: Option<Vec<Value>> }
    pub struct Needs { pub database: ResourceHandle<PgConnection> }
    #[derive(Serialize)] pub struct Output { pub rows: Vec<Value>, pub row_count: u64 }
    impl Released for Line2 { type Shape = shape::Call1; type Form = Form; type Needs = Needs; type Output = Output;
        const KEY: &'static str = "postgres.query"; const LINE: u32 = 2; const DIGEST: Digest = Digest::hex("9c1e…"); }
}
pub mod aws_assume_role {
    pub struct Line1;  pub struct Form { pub role_arn: String }  pub struct Needs { pub base: Given<AwsSession> }  /* impl Released … */
}
/// One field for each document that needs code: a document without its code is E0063 "missing field" where the plugin is built.
/// `acme.login` is not here: everything it does is data.
pub struct Handlers {
    pub postgres_query: Handler<postgres_query::Line2>,
    pub postgres_database: Handler<postgres_database::Line2>,
    pub ssh_tunnel: Handler<ssh_tunnel::Line1>,
    pub aws_assume_role: Handler<aws_assume_role::Line1>,
}
pub static DOCUMENTS: &[&str] = &[/* every released line, canonical JSON */];

// ---- what the author writes
pub fn plugin() -> Release {
    Handlers { postgres_query: call(query), postgres_database: pool(dial), ssh_tunnel: resident(tunnel).gives_route(forward), aws_assume_role: credential(assume) }.release()
}
async fn query(form: postgres_query::Form, needs: postgres_query::Needs, _: Call) -> Result<postgres_query::Output, StepError> {
    let rows = needs.database.read(&form.sql, form.parameters.unwrap_or_default()).await?;
    Ok(postgres_query::Output { row_count: rows.len() as u64, rows })
}
/// `pool/1` asks for one function: open one connection. The pool, its limits and the replacement after a rotation are the engine's.
async fn dial(form: postgres_database::Form, needs: postgres_database::Needs, _: Open) -> Result<PgConnection, OpenError> {
    let to = Endpoint::new(&form.host, form.port);
    let at = match &needs.via { Some(route) => route.to(&to).await?, None => resolve(&to).await? };
    let who = needs.login.at(&to).await?;                                // pulled for this connection: S4
    Ok(PgConnection::connect_with(&options(&form, at).username(&who.user).password(who.secret())).await?)
}
async fn assume(form: aws_assume_role::Form, needs: aws_assume_role::Needs, _: Open) -> Result<Leased<AwsSession>, OpenError> {
    let session = sts(&needs.base.now().await?).assume_role(&form.role_arn).await?;
    Ok(Leased::until(session.expires_at, session))
}
```

**Stored**

```json
// node of a workflow; `filled` is the digest of the exact document whose form the person saw
{"id": "load", "is": "postgres.query", "line": 2, "filled": "sha256:9c1e…",
 "data": {"sql": "SELECT id FROM orders WHERE customer = $1", "parameters": [null]},
 "sources": [{"kind": "reference", "path": "/parameters/0", "node": "hook", "output": "/body/customer"}],
 "needs": [{"path": "/database", "id": "res_01JORDERS"}]}
// resource row
{"id": "res_01JORDERS", "is": "postgres.database", "line": 2, "filled": "sha256:41ab…", "revision": 7,
 "data": {"host": "db.internal", "port": 5432, "database": "orders"},
 "needs": [{"path": "/login", "id": "crd_01JLOGIN"}, {"path": "/via", "id": "res_01JBASTION"}]}
// ledger row, append-only, one per release, the same for all tenants
{"key": "postgres.query", "line": 2, "digest": "sha256:9c1e…", "document": {…}, "code": ["flavor_7f…"]}
```

**Trial notes.** S1: one need, `gives = "http_auth"`; the core password document gives `db_login` and `http_auth` as data. S5: `move_need`, and `split_need` with a table of cases, for all kinds of rows. S7: the document *is* the tool schema; pinned fields are subtracted as data. S14: a shape document. N18: a need may name a node.
S15: the server, the editor and the CLI load documents and link **no plugin**; today `apps/server` links all of them through `apps/deployment`. Many services become a document without Rust, so they cost no compile time. In a mixed fleet each worker reports
which `(key, line)` it has code for, and a node goes only where its line is served.

**Strongest argument.** *Plan before deploy.* `nebula release plan new-ledger.json` runs the new documents against every stored workflow, trigger, resource and credential of every tenant, **before** the new binary exists in production, and answers how many
move by themselves, which ones need a person and why, and which would be refused. The other two can export a catalog from a finished build and come close, but the older ends of the upgrades are not in it, and somebody has to link the new code first. For a team that upgrades 1000 components a year this is the difference between a release and an incident.

**Most dangerous weakness.** It is a second language for types, and the author meets it first. The document format must reach everything `#[derive(Schema)]` does today — tagged variants, `visible_when`/`required_when`, option loaders, validators — and every gap ends in
`code = true` or in an extension of the format, which is how such formats grow for ten years. "Go to definition" on `Form` lands in generated code; a newtype of the author's own cannot be a field. It reverses the rule that the Rust type is the source
(`nebula: docs/INTEGRATION_MODEL.md`) and turns the owner's `const KEY` from something the author writes into something generated, so it needs the owner's explicit yes; all existing components have to be exported to documents once. The closed list of `gives` also means that a new
*kind of capability* waits for an SDK release, where Contract Exchange would not. And option loaders and credential tests still need code: a server without plugins has to send them to a worker as short jobs.

---

## Considered and rejected: one graph of derivations

Everything is a function from needs to a value with a lifetime: a token (valid until T), a pool (until its login changes), a step result (for this run). The registry holds derivations, a reference names a node of the graph, and rotation is plain
invalidation, as in a build system. It is the shortest theory of S4, C2 and R3.

Rejected because the lifetimes look alike and are not. A token may be thrown away and derived again at any time; a charge on a card must **never** be derived again, however stale it looks. With one mechanism the difference between "refresh" and "pay twice" (N3, S10) is one wrong
constant in a plugin, while the operation ledger exists exactly to keep them apart. The kinds would also come back under another name, as lifetime constants, without a compiler that knows them.
What survived is in idea 1: the engine sees whether `open` *read* a need or only kept its handle, and re-opens the dependents along the graph.

## Where the three really disagree

1. **Who may extend whom.** Exchange: anyone, at any contract. Packs: anyone, but only a connector's own tables. Documents: anyone with a component, only the SDK with a new capability.
2. **What the platform can know without code.** Exchange: offers and needs, after linking. Packs: the same. Documents: everything, before linking and before deploying.
3. **What is one object for the tenant.** Exchange and Documents: a secret and a database are two rows with two owners. Packs: one row with one owner.
4. **What is hard to change in 2036.** Exchange: a contract trait. Packs: a connector's client API. Documents: the document format.
