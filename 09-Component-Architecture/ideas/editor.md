# Three contracts seen from the stored document, the form and the model

Viewpoint: what is written into the workflow, what the editor has to draw, what a model may fill in.

| | A. Needs at Addresses | B. Connections with Verbs | C. Wired Parts |
|---|---|---|---|
| A component is | a form and a behaviour | a kind of connection | a part that offers abilities |
| Unit of authoring | one struct for the form, one `run` | one service and its verbs | one struct of values, one of plugs |
| Stored | one tree of values and one list of addresses | calls: who, which verb, which arguments | parts, wires, and a second document with the bindings |
| Parameters live | in `data` of the tree | in `args` of the call | in `with` of the part |
| A need lives | at an address in the same tree, at any depth | in `on`, the receiver of the call | in a wire; the id stands outside the workflow |
| Kinds differ by | the type `run` returns | the type the verb returns | the ability a part offers |
| A version belongs to | the form of a component | a verb, and the form of a connection | a part |
| Breaks today's Nebula | `slot_bindings`, `credential_bindings`, `TriggerBinding.config` go | `Action` is no component; one table for resources and credentials | workflows hold no ids; the `resources` table becomes documents |

What all three keep: `const KEY`, `*Metadata` written and `*Definition` admitted, `data` that never becomes code or
a reference, plugins in Rust in the process, all bindings frozen before the first step, one closed set of step results.

The Rust below compiles (1.100, edition 2024) as three groups of crates: the contract, a plugin, and in A and B a
third-party plugin that is not known to the first one. `derive(Form)`, `derive(Data)`, `derive(Receiver)` and `derive(Plugs)`
were stand-ins that emit an empty impl; what the real derive has to emit is written out by hand once in every sketch.
Helper types (`Metadata`, `Upgrade`, `Cx`, `Lease`, `Offers`, `PageAsk`) were stubs. The JSON was checked: every source points
at a `null`, every wire at two existing ends.

Paths that begin with `crates/` or `docs/` are in the nebula repository. `notes/x.md:n` is `rivals/x.md`, line n. A path behind a rival's
name is in its clone under `rival-sources`; I opened those that are quoted.

---

## A. Needs at Addresses

**Claim.** A component is one form, and what it needs is an ordinary field of that form at any depth; every stored record is
`{data, sources}`, where a chosen connection is one more kind of source at an address.

### Where it comes from

- **Grows from Prefect**: a dependency is a typed field, and the reference is taken out of the payload and stored as a row with the
  field's name (`notes/prefect.md` §4; `src/prefect/server/models/block_documents.py:87-107`).
- **Grows from Node-RED**: a value and the tag that says where it comes from, one evaluator (`notes/node-red.md` §3; `UTIL/util.js:664-729`).
- **Grows from Nebula itself**: `ValueSource` already has `expression`, `template`, `reference` by address
  (`crates/workflow/src/parameters.rs:58-87`), and an upgrade already moves them "together with the place they fill"
  (`crates/workflow/src/upgrade.rs:3-7`).
- **Avoids** Prefect's break on lists: "any block references will be stored on a key of the block document data and not nested"
  (`block_documents.py:158-160`). An address reaches a row and a variant.
- **Avoids** Windmill's `$res:` inside data and its defence (`notes/windmill.md` §11.1; `windmill-common/src/variables.rs:32-190`), and the regular
  expression that finds a connection in Activepieces (`flow-structure-util.ts:260`).

### Contract

```rust
/// What every action, trigger, resource and credential declares.
pub trait Component: Sized + Send + Sync + 'static {
    const KEY: &'static str;
    type Form: Form;                       // the data and the needs, in one struct
    fn metadata() -> Metadata;             // name, version, upgrades
}
/// A need: an ordinary field, at any depth. It holds no id and cannot be read from plain data.
pub struct Use<A: ?Sized + Ability> { grip: u32, of: PhantomData<fn() -> Box<A>> }
impl<'de, A: ?Sized + Ability> Deserialize<'de> for Use<A> {
    fn deserialize<D: Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
        // Only the engine's decoder answers this name, at a place that a source fills.
        from.deserialize_newtype_struct(GRIP, GripVisitor).map(|grip| Self { grip, of: PhantomData })
    }
}
/// What a need may ask for: one resource or credential type, or an ability of several.
pub trait Ability: Send + Sync + 'static { const KEY: &'static str; }
impl<C: Shared> Ability for C { const KEY: &'static str = <C as Component>::KEY; }
/// A resource or a credential: opened once, shared, replaced when what it needs changes.
#[diagnostic::on_unimplemented(message = "`{Self}` cannot fill a need: it is no resource, credential or ability")]
pub trait Shared: Component {
    fn open(form: Self::Form, cx: &Cx<()>) -> impl Future<Output = Result<Self, Fault>> + Send;
    fn offers(_: &mut Offers<Self>) {}
}
/// An action. `Reply` is the kind of the node: Done, Page, Batch, Job, Pick, Ask, Turn.
pub trait Step: Component {
    type Reply: Reply;
    fn run(form: Self::Form, cx: &Cx<Self::Reply>) -> impl Future<Output = Result<Self::Reply, Fault>> + Send;
}
/// Options of a field. The question is a struct of the fields beside it, needs included.
pub trait Options: 'static {
    const KEY: &'static str;
    type Reads: Form;
    fn load(reads: Self::Reads, page: PageAsk, cx: &Cx<()>) -> impl Future<Output = Result<OptionPage, Fault>> + Send;
}
```

### R2, S6, S7 and N13

```rust
// ---- R2: http.api, one of several ways to sign in ----
pub trait SignsHttp: Send + Sync + 'static { fn sign(&self, request: &mut Request); }
impl Ability for dyn SignsHttp { const KEY: &'static str = "http.sign"; }

#[derive(Form, Deserialize)]
#[serde(tag = "mode", content = "value", rename_all = "snake_case")]
pub enum SignIn {
    Nothing,
    Account { account: Use<dyn SignsHttp> },    // any credential that signs, a third party's too
    Header { name: String, key: Use<ApiKey> },  // a way with a field of its own
}
#[derive(Form, Deserialize)]
pub struct ApiForm { base_url: String, sign_in: SignIn }

pub enum Signer { Nobody, Account(Lease<dyn SignsHttp>), Header(String, Lease<ApiKey>) }
pub struct Api { base_url: String, signer: Signer }
impl Component for Api {
    const KEY: &'static str = "http.api";
    type Form = ApiForm;
    fn metadata() -> Metadata {
        Metadata::new("HTTP API").version(2).upgrade(Upgrade::from(1)
            .choose_by_need("/token", "/sign_in", &[("bearer_token", "account", "account"), ("api_key", "header", "key")]))
    }
}
impl Shared for Api {
    async fn open(form: ApiForm, cx: &Cx<()>) -> Result<Self, Fault> {
        let signer = match form.sign_in {
            SignIn::Nothing => Signer::Nobody,
            SignIn::Account { account } => Signer::Account(cx.open(&account).await?),
            SignIn::Header { name, key } => Signer::Header(name, cx.open(&key).await?),
        };
        Ok(Self { base_url: form.base_url, signer })
    }
}
// ---- S6: the tables of the chosen database, in every place that has one ----
#[derive(Form, Deserialize)]
pub struct InSchema { database: Use<Database>, schema: Option<String> }
pub struct Tables;
impl Options for Tables {
    const KEY: &'static str = "postgres.tables";
    type Reads = InSchema;
    async fn load(reads: InSchema, page: PageAsk, cx: &Cx<()>) -> Result<OptionPage, Fault> {
        cx.open(&reads.database).await?.tables(reads.schema.as_deref(), page).await
    }
}
#[derive(Deserialize)] // + Form, whose derive emits the impl below
pub struct TableRef { database: Use<Database>, schema: Option<String>, table: String }
impl Form for TableRef {
    fn describe(fields: &mut Fields) {
        fields.need::<Database>("database");    // {"type":"need","accepts":"postgres.database"}
        fields.value::<Option<String>>("schema");
        fields.value::<String>("table").options::<Tables>(); // admission: InSchema's fields stand beside it
    }
}
#[derive(Form, Deserialize)]
pub struct CopyForm { from: TableRef, to: TableRef } // S2. S13 is `Keyed<TableRef>`: rows with a name, not a number
pub struct CopyTable;
impl Component for CopyTable {
    const KEY: &'static str = "postgres.copy_table";
    type Form = CopyForm;
    fn metadata() -> Metadata { Metadata::new("Copy table").version(2).upgrade(Upgrade::from(1).move_value("/source_db", "/from/database")) }
}
impl Step for CopyTable {
    type Reply = Done<u64>;
    async fn run(CopyForm { from, to }: CopyForm, cx: &Cx<Done<u64>>) -> Result<Done<u64>, Fault> {
        let (source, target) = (cx.open(&from.database).await?, cx.open(&to.database).await?);
        source.copy(&from.table, &target, &to.table).await.map(Done)
    }
}
// ---- S7, N13: any step is a tool; the model fills only the places marked for it ----
#[derive(Form, Deserialize)]
pub struct Tool { approval: Approval, run: Nested<AnyStep> }
#[derive(Form, Deserialize)]
pub struct AgentForm { model: Use<dyn ChatModel>, goal: String, tools: Keyed<Tool> }
pub struct Agent;
impl Component for Agent { const KEY: &'static str = "agent.loop"; type Form = AgentForm; fn metadata() -> Metadata { Metadata::new("Agent") } }
impl Step for Agent {
    type Reply = Turn<String>;
    async fn run(form: AgentForm, cx: &Cx<Turn<String>>) -> Result<Turn<String>, Fault> {
        let said = cx.open(&form.model).await?.chat(&form.goal, cx.tools(&form.tools)).await?;
        Ok(match said { Said::Calls(calls) => Turn::Call(calls), Said::Text(text) => Turn::Done(text) })
    }
}
```

S3, in a crate that `http.api` has never heard of:

```rust
pub struct AcmeLogin;
impl Component for AcmeLogin { const KEY: &'static str = "acme.oauth2"; type Form = (); fn metadata() -> Metadata { Metadata::new("Acme") } }
impl SignsHttp for AcmeLogin { fn sign(&self, request: &mut Request) { request.header("authorization", "Bearer …") } }
impl Shared for AcmeLogin {
    async fn open(_: (), _: &Cx<()>) -> Result<Self, Fault> { Ok(Self) }
    fn offers(o: &mut Offers<Self>) { o.give::<dyn SignsHttp>(|it| it) }
}
```

How a need reaches the struct: the engine's decoder has one more leaf next to the protected text it has today
(`crates/schema/src/validated/typed.rs:23-32`), the grip. I tried a miniature of it. `null`, `0`, `"res_01"` and `{"id": ..}` never decode into
a `Use<_>`, also inside a union. Two limits showed up: a need in a `#[serde(flatten)]` struct is refused, and so is one whose union has its
content before its tag, because serde buffers there. Both fail loudly; the derive has to refuse the first one at compile time, as Nebula does
for a flattened secret, and the engine has to write the tag first.

### Stored: a node with two databases

```json
{
  "id": "copy_orders",
  "name": "Copy orders",
  "plugin_key": "postgres",
  "action_key": "postgres.copy_table",
  "form_version": "2.0.0",
  "parameters": {
    "data": {
      "from": {"database": null, "schema": "public", "table": "orders"},
      "to": {"database": null, "schema": "archive", "table": "orders_2026"}
    },
    "sources": [
      {"kind": "resource", "path": "/from/database", "id": "res_01JSHOP", "of": "postgres.database"},
      {"kind": "resource", "path": "/to/database", "id": "res_01JDWH", "of": "postgres.database"}
    ]
  }
}
```

### Stored: `http.api` with a chosen sign-in

```json
{
  "id": "res_01JCRM",
  "display_name": "Acme CRM",
  "kind": "http.api",
  "form_version": "2.0.0",
  "config": {
    "data": {
      "base_url": "https://api.acme.io/v1",
      "sign_in": {"mode": "header", "value": {"name": "X-Acme-Key", "key": null}}
    },
    "sources": [
      {"kind": "credential", "path": "/sign_in/value/key", "id": "cred_01JKEY", "of": "api_key"}
    ]
  }
}
```

A trigger and a credential store the same record. A tool is a named row with the form of another action in it, and the model is a
source like any other:

```json
{
  "data": {
    "model": null,
    "goal": "Answer the customer",
    "tools": {
      "find_customer": {
        "approval": "never",
        "run": {"uses": "postgres.query", "form_version": "2.0.0",
                "with": {"database": null, "sql": "SELECT * FROM customers WHERE email = $1", "parameters": [null]}}
      }
    }
  },
  "sources": [
    {"kind": "resource", "path": "/model", "id": "res_01JLLM", "of": "openai.chat"},
    {"kind": "resource", "path": "/tools/find_customer/run/with/database", "id": "res_01JSHOP", "of": "postgres.database"},
    {"kind": "model", "path": "/tools/find_customer/run/with/parameters/0", "describe": "E-mail of the customer"}
  ]
}
```

The schema for the model is the form of `postgres.query`, cut down to the places with `"kind": "model"`. Activepieces has the same three answers
for a field, chosen, left to the agent, left empty (`piece-input-plan.ts:26-42`), and Windmill the same cut (`ai/utils.rs:81-125`).

### Strongest argument

A need, its dropdown and its row are in one place, so everything that works on values works on needs. The loader of `table` reads the
`database` beside it, in `from`, in `to` and in every row. Today that is refused on principle: a source needs "exactly one `#[credential]` slot of
that type", because with two "the form could not tell which is meant" (`crates/schema/docs/FORM_SCHEMA.md:417-419`). Renaming a need becomes
`move_value`, which exists. A choice of sign-in is a union, which exists. The server's error for a missing connection becomes a field error at a pointer,
which exists. One record and one set of upgrade steps then serve nodes, triggers, resource rows and credentials (P1, P2, P6, P7, P10). A person, a model and an
upgrade have the same single operation: put a value or a source at an address.

### Most dangerous weakness

**An address decides about authority, and no type notices a wrong one.** I gave the present `NodeParameters` two rows `a` and `b` whose sources fill
`/to/0/db` and `/to/1/db`, put a new row in front of `data` and left `sources` alone. It was accepted: two sources, both places `null`, and table `a` now goes to the
database of table `b`. With expressions this is a bug; with connections it writes staging data into production. The sketch therefore admits a need in a list only if
the rows have names (`Keyed<T>`, stored as an object), so that a stale address finds no place and is refused. That rule is load-bearing. It costs a
new kind of list in schema, form and editor, it forbids an expression above a need (rows computed at run time cannot bring connections), and it does not
help the `reference` sources that are in numbered rows already.

Second: what a component needs can be told only for a stored record. The catalog shows places where a need can stand, not a flat list of slots.

---

## B. Connections with Verbs

**Claim.** The only component is a kind of connection; a node, an agent's tool, a dropdown and a row of a fan-out are all the same stored
value, a **call**: which connection, which verb, which arguments.

### Where it comes from

- **Grows from Pipedream**: fields and their loaders belong to the app and are wired to local arguments, 26,413 uses (`notes/pipedream.md:44`;
  `postgresql.app.mjs:21-28`).
- **Grows from Restate**: one `impl` block gives a manifest as data and an erased dispatcher (`notes/restate.md` §1; `macros/src/struct_generator.rs:80-171`), after they gave up
  the trait whose signature differs from what the author implements.
- **Avoids** Pipedream's 1,644 actions that only expose one loader to an agent (`notes/pipedream.md:159`; `list-template-id-options.mjs:18`): here the loader is a verb, so
  it is a tool already.
- **Avoids** Kestra's drift: 13 AWS triggers copied the connection fields and none has `webIdentityToken`, which the tasks got
  (`notes/kestra.md:58`). A trigger is a verb of the same connection and has no fields of its own to drift.
- **Avoids** one app per way to sign in: 45 directories, 253 files that rebind them (`notes/pipedream.md:117`, `:197`).

### Contract

```rust
/// The one component: a kind of connection. Its verbs are the nodes, the tools and the dropdowns.
pub trait Service: Sized + Send + Sync + 'static {
    const KEY: &'static str;
    type Connect: Data;                    // filled in once for each connection
    type Via: Receiver;                    // the connections it stands on: a login, a tunnel, `()`
    fn metadata() -> Metadata;             // the version of the two above; a verb has its own
    fn open(form: Self::Connect, via: Self::Via) -> impl Future<Output = Result<Self, Fault>> + Send;
    fn offers(_: &mut Offers<Self>) {}
}
/// Who a call goes to: a connection, a struct or an enum of connections, a list of them, `()`.
pub trait Receiver: Send + Sync + 'static { fn shape(_: &mut Shape) {} }
pub struct On<S: ?Sized>(Arc<S>);          // derefs to the live connection
/// A concrete service, or what several of them can do.
pub trait Ability: Send + Sync + 'static { const KEY: &'static str; }
impl<S: Service> Ability for S { const KEY: &'static str = <S as Service>::KEY; }
/// One thing a connection can do. `Out` is the kind of the node.
pub trait Verb: 'static {
    const KEY: &'static str;
    const EFFECT: Effect;                  // Read, Write, Once (with an operation id)
    fn metadata() -> Metadata { Metadata::new(Self::KEY) }
    type On: Receiver;
    type Args: Data;                       // `On<_>` is not `Data`: it does not compile in here
    type Out: Outcome;                     // Ready, Pages, Batch, Job, Emits, Picks, Asks, Turn
    fn call(on: Self::On, args: Self::Args, cx: Cx<Self::Out>) -> impl Future<Output = Result<Self::Out, Fault>> + Send;
}
```

### R2, S6, S7 and N13

```rust
// ---- R2: http.api. The sign-in is a connection of its own; what a way needs stands in its form ----
pub trait SignHttp: Send + Sync + 'static { fn sign(&self, request: &mut Request); }
impl Ability for dyn SignHttp { const KEY: &'static str = "http.sign"; }
#[derive(Receiver)]
pub enum SignIn { Public, Signed(On<dyn SignHttp>) } // exactly one, of any plugin
#[derive(Data, Deserialize)]
pub struct Address { base_url: String, request_timeout_ms: Option<u32> }
pub struct Api { address: Address, sign_in: SignIn }
impl Service for Api {
    const KEY: &'static str = "http.api";
    type Connect = Address;
    type Via = SignIn;
    fn metadata() -> Metadata {
        Metadata::new("HTTP API").version(2)
            .upgrade(Upgrade::from(1).via(&[("bearer_token", "signed"), ("api_key", "signed")]))
    }
    async fn open(address: Address, sign_in: SignIn) -> Result<Self, Fault> { Ok(Self { address, sign_in }) }
}
// #[verbs] on `impl Api { #[verb(write)] async fn request(&self, ..) }` emits, for each method:
#[derive(Data, Deserialize)]
pub struct Ask { path: String, body: Option<String> }
impl Api {
    pub async fn request(&self, ask: Ask, _cx: Cx<Ready<Response>>) -> Result<Ready<Response>, Fault> {
        let mut request = Request;
        if let SignIn::Signed(login) = &self.sign_in { login.sign(&mut request) }
        self.send(request, ask).await.map(Ready)
    }
}
pub struct ApiRequest;
impl Verb for ApiRequest {
    const KEY: &'static str = "http.api/request";
    const EFFECT: Effect = Effect::Write;
    fn metadata() -> Metadata {
        Metadata::new("Send a request").version(2).upgrade(Upgrade::from(1).renamed_from("http.api/send").move_value("/url", "/path"))
    }
    type On = On<Api>;
    type Args = Ask;
    type Out = Ready<Response>;
    async fn call(on: On<Api>, args: Ask, cx: Cx<Self::Out>) -> Result<Self::Out, Fault> { on.request(args, cx).await }
}
// ---- S6: the dropdown is a verb of the same connection, so it is a node and a tool as well ----
pub struct Database;
impl Service for Database {
    const KEY: &'static str = "postgres"; type Connect = Server; type Via = ();
    fn metadata() -> Metadata { Metadata::new("PostgreSQL") }
    async fn open(_: Server, _: ()) -> Result<Self, Fault> { Ok(Self) }
}
#[derive(Data, Deserialize)]
pub struct InSchema { schema: Option<String> }
pub struct Tables;
impl Verb for Tables {
    const KEY: &'static str = "postgres/tables"; const EFFECT: Effect = Effect::Read;
    type On = On<Database>; type Args = InSchema; type Out = Pages<String>;
    async fn call(_on: On<Database>, _: InSchema, _: Cx<Pages<String>>) -> Result<Pages<String>, Fault> { Ok(Pages(vec![], None)) }
}
#[derive(Deserialize)]
pub struct Copy { schema: Option<String>, table: String, into: String }
impl Data for Copy {                       // what derive(Data) emits for `#[property(options(Tables, on = source, args(schema)))]`
    fn describe(fields: &mut Fields) {
        fields.value::<Option<String>>("schema");
        fields.value::<String>("table").options::<Tables, _>(&["schema"]);
        fields.value::<String>("into");
    }
}
#[derive(Receiver)]
pub struct Between { source: On<Database>, target: On<Database> } // S2: two of a kind is a receiver with two names
pub struct CopyTable;
impl Verb for CopyTable {
    const KEY: &'static str = "postgres/copy_table"; const EFFECT: Effect = Effect::Write;
    type On = Between; type Args = Copy; type Out = Ready<u32>;
    async fn call(on: Between, args: Copy, _: Cx<Ready<u32>>) -> Result<Ready<u32>, Fault> {
        on.source.copy(&args.table, &on.target, &args.into).await.map(Ready)
    }
}
// ---- S7, N13: a tool is a stored call with holes; an agent is called on a model and a list of such calls ----
#[derive(Receiver)]
pub struct Crew { model: On<dyn Chat>, tools: Vec<Offered> }
#[derive(Data, Deserialize)]
pub struct Goal { goal: String }
pub struct RunAgent;
impl Verb for RunAgent {
    const KEY: &'static str = "agent/run"; const EFFECT: Effect = Effect::Write;
    type On = Crew; type Args = Goal; type Out = Turn<String>;
    async fn call(on: Crew, args: Goal, cx: Cx<Turn<String>>) -> Result<Turn<String>, Fault> {
        Ok(match on.model.chat(&args.goal, cx.tools(&on.tools)).await? { Said::Calls(calls) => Turn::Call(calls), Said::Text(text) => Turn::Done(text) })
    }
}
```

S3, and what a closed service would not allow, a verb for somebody else's connection:

```rust
pub struct AcmeLogin;
impl Service for AcmeLogin {
    const KEY: &'static str = "acme.login"; type Connect = (); type Via = ();
    fn metadata() -> Metadata { Metadata::new("Acme") }
    async fn open(_: (), _: ()) -> Result<Self, Fault> { Ok(Self) }
    fn offers(o: &mut Offers<Self>) { o.give::<dyn SignHttp>(|it| it) }
}
impl SignHttp for AcmeLogin { fn sign(&self, request: &mut Request) { request.header("authorization", "Bearer …") } }
pub struct Vacuum; // a verb of `postgres` from a plugin that does not own `postgres`
impl Verb for Vacuum {
    const KEY: &'static str = "acme/vacuum"; const EFFECT: Effect = Effect::Write;
    type On = On<Database>; type Args = (); type Out = Ready<()>;
    async fn call(_: On<Database>, _: (), _: Cx<Ready<()>>) -> Result<Ready<()>, Fault> { Ok(Ready(())) }
}
```

A connection among the arguments does not compile: "`On<Database>` is not plain data … a connection goes into `type On` of the verb, not
among its arguments". The long kinds are built of verbs too: a `Job<T>` names the verbs that check and cancel it, a webhook names the verbs that register and
unregister it, so those calls go through the same journal.

### Stored: a node with two databases

```json
{
  "id": "copy_orders",
  "name": "Copy orders",
  "call": {
    "verb": "postgres/copy_table",
    "version": "2.0.0",
    "on": {
      "source": {"id": "conn_01JSHOP", "of": "postgres"},
      "target": {"id": "conn_01JDWH", "of": "postgres"}
    },
    "args": {"data": {"schema": "public", "table": "orders", "into": "orders_2026"}}
  }
}
```

### Stored: `http.api` with a chosen sign-in

```json
[
  {
    "id": "conn_01JCRM",
    "name": "Acme CRM",
    "service": "http.api",
    "version": "2.0.0",
    "via": {"signed": {"id": "conn_01JKEY", "of": "http.api_key"}},
    "connect": {"data": {"base_url": "https://api.acme.io/v1"}}
  },
  {
    "id": "conn_01JKEY",
    "name": "Acme key",
    "service": "http.api_key",
    "version": "1.0.0",
    "via": null,
    "connect": {"data": {"header": "X-Acme-Key"}, "sealed": ["/key"]}
  }
]
```

The name of the header moved to the connection that has the key. `http.api` needs no list of ways to sign in, only `signed`. `sealed` names the places
whose values are in the encrypted column. The agent of the claim, with one call that has a hole and one connection offered as a whole:

```json
{
  "verb": "agent/run",
  "version": "1.0.0",
  "on": {
    "model": {"id": "conn_01JLLM", "of": "openai"},
    "tools": [
      {"as": "find_customer", "approval": "never",
       "verb": "postgres/query", "version": "2.0.0",
       "on": {"id": "conn_01JSHOP", "of": "postgres"},
       "args": {"data": {"sql": "SELECT * FROM customers WHERE email = $1", "parameters": [null]},
                "sources": [{"kind": "model", "path": "/parameters/0", "describe": "E-mail of the customer"}]}},
      {"as": "crm", "approval": "writes", "on": {"id": "conn_01JCRM", "of": "http.api"}, "verbs": "all"}
    ]
  },
  "args": {"data": {"goal": "Answer the customer"}}
}
```

### Strongest argument

One stored shape for four things that rivals keep apart, and it nests. A tool is a call with holes. A dropdown is a call that the editor makes. A fan-out over
N databases is a list of calls, each with its own connection, arguments and dropdown, and the addresses inside a call are local to it, so a new row in front
moves nothing. For a person the order of work is the natural one: choose the connection, see what it can do. For a model a connection is a set of tools with
the connection pinned by construction, because `args` cannot hold one. Most integration nodes fit: of about 15,246 Pipedream components, 2 use more than one app
(`notes/pipedream.md` §4).

### Most dangerous weakness

**The author stands inside the live connection.** `#[verbs] impl Api` gives a method `&self` with the raw client in it. Nebula's rule is that every external
effect goes through a handle and into the operation ledger. In B the ledger sees one call per verb, but nothing stops the body from sending three requests: create an
issue, then labels, then assignees. After a crash between them the journal knows one operation with an unknown end, and `EFFECT = Once` promises
what the body does not keep. To close the hole, `self` must be a guarded handle on which each request is an operation of its own, and then most of the
charm of "just a method" is gone. Prefect's block is built that way, it "couples business logic with data"
(`src/prefect/blocks/core.py:337`), and has no owner for the life of a connection (`notes/prefect.md` §12).

Second: with two connections `on` becomes a struct with names, that is today's slot map with its renames. And `set`, `if`, `delay`, `cron` and sub-workflows have
no connection at all: they are verbs with `On = ()`, for which the central idea says nothing. Third: with credentials and resources in one table, the line between who
may change an address and who may handle a secret is a permission and no longer a type.

---

## C. Wired Parts

**Claim.** The document is a flat set of small parts with plain values and typed wires between them; a component never declares that it needs a credential, only
that something with an ability must be plugged in, and the workflow has sockets to the outside that each workspace binds in a document of its own.

### Where it comes from

- **Grows from n8n's sub-nodes**: typed edges `ai_tool`, `ai_languageModel` (`notes/n8n.md` §7; `interfaces.ts:3262-3276`), **and from Node-RED**: a connection is a
  node, and one connection can use another (`notes/node-red.md` §4; `10-mqtt.js:721-726`).
- **Grows from the OpenTelemetry collector**: the reference names a capability, not a type (`notes/otel-collector.md` §4; `config/configauth/configauth.go:29-56`).
- **Avoids** Node-RED's graph by coincidence, where any property that equals an id is a reference (`runtime/lib/flows/Flow.js:215-235`).
- **Avoids** inputs that are an expression, written a second time as data for the AI builder (`AgentV3.node.ts:36-54`): seats are static, the wiring decides.
- **Avoids** the scar that Vector writes into its source, "components … match exactly one of the roles" (`src/config/enrichment_table.rs:59-71`): a part
  offers as many abilities as it has.
- **Avoids** ids that a model cannot know. n8n's AI builder writes credential names, its SDK turns them into `undefined`, and a "separate channel" of 844 lines puts
  ids back (`instance-ai/src/tools/workflows/resolve-credentials.ts:49-52`).

### Contract

```rust
/// The one component. A part has plain data and plugs, and offers abilities. What it offers is its kind.
pub trait Part: Sized + Send + Sync + 'static {
    const KEY: &'static str;
    type Params: Data;                     // values only: no connection, no secret, no other part
    type Plugs: Plugs;                     // what has to be wired to it
    fn metadata() -> Metadata;
    fn offers(it: &mut Offers<Self>);
    fn build(params: Self::Params, plugs: Self::Plugs) -> impl Future<Output = Result<Self, Fault>> + Send;
}
/// Something a part can do for another part, or for the engine.
pub trait Ability: Send + Sync + 'static { const KEY: &'static str; }
impl<P: Part> Ability for P { const KEY: &'static str = <P as Part>::KEY; }
/// Named seats for wires. `One`, `Maybe` and `Many` are the only field types.
pub trait Plugs: Send + Sync + 'static { fn seats(_: &mut Seats) {} }
pub struct One<A: ?Sized>(Arc<A>);
pub struct Maybe<A: ?Sized>(Option<Arc<A>>);
pub struct Many<A: ?Sized>(Vec<(String, Arc<A>)>); // the name of the part, in the order of the wires

/// Abilities that the engine itself asks for. A new kind of node is one more of these.
pub trait Step: Send + Sync + 'static { fn run<'a>(&'a self, cx: &'a Cx) -> BoxFuture<'a, Result<Outcome, Fault>>; }
impl Ability for dyn Step { const KEY: &'static str = "step"; }
pub trait Scope: Send + Sync + 'static { fn close(&self, done: bool) -> BoxFuture<'_, Result<(), Fault>>; }
impl Ability for dyn Scope { const KEY: &'static str = "scope"; }
/// Options of a field, asked of what is plugged into a seat of the same part.
pub trait Options<A: ?Sized>: 'static {
    const KEY: &'static str;
    type Reads: Data;
    fn load(from: One<A>, reads: Self::Reads, page: PageAsk) -> impl Future<Output = Result<OptionPage, Fault>> + Send;
}
```

### R2, S6, S7 and N13

```rust
// ---- R2: http.api. The way to sign in is whatever part is plugged in ----
pub trait SignHttp: Send + Sync + 'static { fn sign(&self, request: &mut Request); }
impl Ability for dyn SignHttp { const KEY: &'static str = "http.sign"; }
pub struct SignedBy { sign_in: Maybe<dyn SignHttp> }
impl Plugs for SignedBy { fn seats(it: &mut Seats) { it.maybe::<dyn SignHttp>("sign_in"); } } // derive(Plugs) emits this
pub struct Api { address: Address, login: SignedBy }
impl Part for Api {
    const KEY: &'static str = "http.api";
    type Params = Address;
    type Plugs = SignedBy;
    fn metadata() -> Metadata {
        Metadata::new("HTTP API").version(2).upgrade(Upgrade::from(1).rename_plug("bearer_token", "sign_in").rename_plug("api_key", "sign_in"))
    }
    fn offers(it: &mut Offers<Self>) { it.give::<Api>(|it| it); }
    async fn build(address: Address, login: SignedBy) -> Result<Self, Fault> { Ok(Self { address, login }) }
}
/// A key in a header of any name. The name is a value of this part, not of the API.
#[derive(Data, Deserialize)]
pub struct Header { header: String }
#[derive(Plugs)]
pub struct KeySeat { key: One<dyn Secret> }
pub trait Secret: Send + Sync + 'static { fn expose(&self) -> &str; }
impl Ability for dyn Secret { const KEY: &'static str = "secret.text"; }
pub struct ApiKey { params: Header, seat: KeySeat }
impl SignHttp for ApiKey { fn sign(&self, request: &mut Request) { request.header(&self.params.header, self.seat.key.expose()) } }
impl Part for ApiKey {
    const KEY: &'static str = "http.api_key"; type Params = Header; type Plugs = KeySeat;
    fn metadata() -> Metadata { Metadata::new("API key in a header") }
    fn offers(it: &mut Offers<Self>) { it.give::<dyn SignHttp>(|it| it); }
    async fn build(params: Header, seat: KeySeat) -> Result<Self, Fault> { Ok(Self { params, seat }) }
}
// ---- S2, S6: two databases are two seats; the loader names the seat it asks ----
pub trait Sql: Send + Sync + 'static {
    fn tables<'a>(&'a self, schema: Option<&'a str>, page: PageAsk) -> BoxFuture<'a, Result<OptionPage, Fault>>;
    fn copy<'a>(&'a self, table: &'a str, to: &'a dyn Sql, into: &'a str) -> BoxFuture<'a, Result<u64, Fault>>;
}
impl Ability for dyn Sql { const KEY: &'static str = "sql.postgres"; } // a database, or a transaction in one
#[derive(Data, Deserialize)]
pub struct InSchema { schema: Option<String> }
pub struct Tables;
impl Options<dyn Sql> for Tables {
    const KEY: &'static str = "postgres.tables";
    type Reads = InSchema;
    async fn load(from: One<dyn Sql>, reads: InSchema, page: PageAsk) -> Result<OptionPage, Fault> { from.tables(reads.schema.as_deref(), page).await }
}
#[derive(Data, Deserialize)]
pub struct Copy { schema: Option<String>, #[property(options(source = Tables, seat = source))] table: String, into: String }
#[derive(Plugs)]
pub struct Between { source: One<dyn Sql>, target: One<dyn Sql> }
pub struct CopyTable { what: Copy, on: Between }
impl Step for CopyTable {
    fn run<'a>(&'a self, _: &'a Cx) -> BoxFuture<'a, Result<Outcome, Fault>> {
        Box::pin(async { Ok(Outcome::Out(json!({"copied": self.on.source.copy(&self.what.table, &*self.on.target, &self.what.into).await?}))) })
    }
}
impl Part for CopyTable {
    const KEY: &'static str = "postgres.copy_table"; type Params = Copy; type Plugs = Between;
    fn metadata() -> Metadata { Metadata::new("Copy table").version(2).upgrade(Upgrade::from(1).rename_plug("db", "source")) }
    fn offers(it: &mut Offers<Self>) { it.give::<dyn Step>(|it| it); }
    async fn build(what: Copy, on: Between) -> Result<Self, Fault> { Ok(Self { what, on }) }
}
// ---- S7, N13: whatever offers `step` fits into `tools`; approval is a part on the wire ----
#[derive(Data, Deserialize)]
pub struct Goal { goal: String }
#[derive(Plugs)]
pub struct Crew { model: One<dyn Chat>, tools: Many<dyn Step> }
pub struct Agent { params: Goal, crew: Crew }
impl Step for Agent {
    fn run<'a>(&'a self, _: &'a Cx) -> BoxFuture<'a, Result<Outcome, Fault>> {
        Box::pin(async {
            let said = self.crew.model.chat(&self.params.goal, self.crew.tools.tools()).await?;
            Ok(match said { Said::Calls(calls) => Outcome::Call(calls), Said::Text(text) => Outcome::Out(Value::String(text)) })
        })
    }
}
#[derive(Plugs)]
pub struct Around { inner: One<dyn Step> }
pub struct Approve { around: Around }      // `human.approve`: a step around a step
impl Step for Approve {
    fn run<'a>(&'a self, cx: &'a Cx) -> BoxFuture<'a, Result<Outcome, Fault>> {
        Box::pin(async { if cx.answered() { self.around.inner.run(cx).await } else { Ok(Outcome::Wait) } })
    }
}
```

### Stored: a node with two databases

```json
{
  "outside": {
    "shop": {"needs": "sql.postgres", "note": "Read access is enough"},
    "warehouse": {"needs": "sql.postgres"}
  },
  "parts": {
    "copy_orders": {
      "is": "postgres.copy_table",
      "version": "2.0.0",
      "with": {"data": {"schema": "public", "table": "orders", "into": "orders_2026"}}
    }
  },
  "wires": [
    {"from": "shop", "to": "copy_orders", "seat": "source"},
    {"from": "warehouse", "to": "copy_orders", "seat": "target"}
  ]
}
```

and next to it, for each workspace and environment, never exported:

```json
{"document": "wf_01JCOPY", "environment": "prod", "bind": {"shop": "lib_01JSHOP/db", "warehouse": "lib_01JDWH/db"}}
```

### Stored: `http.api` with a chosen sign-in

A shared connection is a document of the same shape without steps, a library. It says what it gives.

```json
{
  "outside": {"acme_key": {"needs": "secret.text"}},
  "parts": {
    "key": {"is": "http.api_key", "version": "1.0.0", "with": {"data": {"header": "X-Acme-Key"}}},
    "api": {"is": "http.api", "version": "2.0.0", "with": {"data": {"base_url": "https://api.acme.io/v1"}}}
  },
  "wires": [
    {"from": "acme_key", "to": "key", "seat": "key"},
    {"from": "key", "to": "api", "seat": "sign_in"}
  ],
  "gives": {"api": "http.api"}
}
```

```json
{"document": "lib_01JCRM", "environment": "prod", "bind": {"acme_key": "cred_01JKEY"}}
```

An agent with two tools, one of which a person has to approve:

```json
{
  "outside": {"llm": {"needs": "chat.model"}, "shop": {"needs": "sql.postgres"}, "pay": {"needs": "stripe.account"}},
  "parts": {
    "agent": {"is": "agent.loop", "version": "1.0.0", "with": {"data": {"goal": "Answer the customer"}}},
    "find_customer": {
      "is": "postgres.query",
      "version": "2.0.0",
      "with": {"data": {"sql": "SELECT * FROM customers WHERE email = $1", "parameters": [null]},
               "sources": [{"kind": "model", "path": "/parameters/0", "describe": "E-mail of the customer"}]}
    },
    "refund": {"is": "stripe.refund", "version": "1.0.0", "with": {"data": {"charge": null}, "sources": [{"kind": "model", "path": "/charge"}]}},
    "ask_lead": {"is": "human.approve", "version": "1.0.0", "with": {"data": {}}}
  },
  "wires": [
    {"from": "llm", "to": "agent", "seat": "model"},
    {"from": "find_customer", "to": "agent", "seat": "tools"},
    {"from": "ask_lead", "to": "agent", "seat": "tools"},
    {"from": "refund", "to": "ask_lead", "seat": "inner"},
    {"from": "shop", "to": "find_customer", "seat": "db"},
    {"from": "pay", "to": "refund", "seat": "account"}
  ]
}
```

### Strongest argument

One mechanism does what the other designs need several for. Approval of one tool is a part on its wire, and so are a cache, a limit or a second model to fall back on.
A transaction (N18) is a part that takes `sql.postgres` and offers `sql.postgres` and `scope`: nodes plugged into it instead of the database are inside it, and the
picture shows it. A new kind of node in 2028 is a new ability that old plugins do not offer. A split of one sign-in into two needs no migration while both offer
`http.sign`. Export is the document itself: it has no ids, so staging and production run the same text, and the list of what is missing before a run is the list of
unbound sockets. A model edits a graph of names it has chosen itself and never sees an id.

### Most dangerous weakness

**One choice of a person is an edit of a graph.** "Sign in with a key in the header `X-Acme-Key`" is a value in A and one id in B. Here it is a part, two wires, a socket and
a binding, and one GET with a key takes 11 stored pieces instead of 3 (workflow: socket, part, wire; library: socket, two parts, two wires; two bindings; the
secret). The form has to hide all that and keep it whole: a half-made choice is an orphan part, undo spans several records, and two people in one
workflow collide in `wires`. If the editor does not succeed in this, C is a system for engineers. A wire also carries no value, so "this database with this table, that database with
that table" is not a list with two rows but two parts.

Second: who owns a pool. A database part inside a workflow is one more pool whenever one parameter differs, the way that ended with "Connections are no longer
pooled" in Kestra (`notes/kestra.md` §5; `AbstractJdbcBaseQuery.java:47-50`). So a part with a pool may stand only in a library, a rule that a type can state and only admission can check.

---

## The three against the trial

**weak** and **best** mark where a design does clearly worse or better than the other two.

| | A | B | C |
|---|---|---|---|
| N1, N7, N8 | form without needs; ports are the enum in `Pick<P>` | **weak**: verbs without a connection | parts without seats |
| N3, S10 | effect in the metadata, ledger at the handle | **weak**: ledger at the verb, see the weakness | ledger at the plugged ability |
| N4, N5, N6 | `Page`, `Batch`, `Job` as `Reply`; illegal answers do not compile | **best**: the same, and check and cancel are verbs in the journal | **weak**: one sum `Outcome`, legal answers checked at run time |
| N9, N10 | `Ask<T>` with a typed answer | `Asks<T>` | `Outcome::Wait`, answer typed only in the part |
| N11 | a nested form, chosen workflow as a need | a call on a workflow | **best**: a workflow with sockets has the shape of a part |
| N13, S7 | named rows with a nested form | **best**: calls with holes, or a whole connection | whatever offers `step`; approval by a wire |
| N14 to N17 | one trait `Trigger` with four modes, same form | verbs that return `Emits`, `Hook`, `Stream` | abilities `schedule`, `poll`, `hook`, `subscribe` |
| N18 | **weak**: source `{"kind": "scope", "node": "tx"}` at the need | `"on": {"scope": "tx"}`, a verb returns a connection | **best**: a part between database and nodes |
| R3, C2 | `Use<SshTunnel>`, `Use<AwsKeys>` in the form | `Via` | a wire |
| S3 | `give::<dyn SignsHttp>` | `give::<dyn SignHttp>` | the same |
| S5 | **best**: `move_value` for a need too; a split asks for the stored `of` | rename in `on`; **weak**: the header name moves into another record | `rename_plug`; a new part on a wire if the split has values |
| S6 | **best**: the need beside the field, also in rows | by receiver, `on = source` if there are two | by seat; the editor sends the graph |
| S8 | index of `sources`, written with the record | index of `on` | **best**: the bindings are the index |
| S9 | ids only in `sources`, refused in `data` | ids only in `on` and `via` | **best**: no ids in the document |
| S11 | walk `sources`, ask once for each id | walk the calls | **best**: nothing to do |
| S13 | only in named rows and variants | **best**: a row with a need is a call | a seat `Many`, no values on the wire |
| S14 | a new trait and `Reply` | a new `Outcome` | **best**: a new ability |
| S15 | generic decoder for each form | one erased function for each verb | boxed futures at every plug |
| Way from 0.47.0 | shortest: new source kinds, new leaf in the decoder, slots move into forms | long: actions rewritten, two tables merged | longest: document, bindings, library, editor |

Changed lines in pretty-printed JSON, measured on generated records with three tools:

| Edit | A | B | C |
|---|---:|---:|---:|
| Point one side at another database | 2 | 2 | 0, and 2 in the bindings |
| Put a tool in front of three others | 25 (36 with numbered rows: 11 lines about tools nobody touched) | 25 | 29 |

All three share one cost: a dropdown that asks a resource opens a pool for somebody who fills in a form. Today's `FormSources` opens
credentials only (`crates/engine/src/form_sources.rs:1-10`).

---

## Considered and rejected: the form as a conversation

A component is one async function that asks questions: `let db = ask.pick::<Database>("db").await?; let table = ask.choose("table", db.tables()).await?;`. The stored document is the
list of answers, and the form, the tool call of a model and the run all replay the function. Dependent dropdowns, alternative sign-ins and needs in rows are plain Rust, and there is no
schema to write.

Rejected because the catalog must know schema, needs and ports without running anything, and because rivals tried it. Pipedream has 422 `additionalProps` functions:
162 of them are plain conditions, 24 are repeated rows, and one creates a Pub/Sub topic while the form is drawn
(`notes/pipedream.md` §3 and §11.3). In Activepieces the 332 `DynamicProperties` lose values and types (`notes/activepieces.md` §3), and a model
cannot see question three before it has answered question two. An upgrade would have to understand what an old version of a function would have asked.
