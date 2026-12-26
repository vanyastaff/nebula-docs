# Workflow engines written in Rust — component contract evidence

Read-only study. Nothing was built or run. Clones: `rival-sources/rust/<name>`; every `path:line` below is relative to that clone.

| Engine | Repo | Commit (date) | Why read |
|---|---|---|---|
| **Flow-Like** | Rheosoph/flow-like, ~995 stars | `993ad6a4` (2026-12-20) | closest rival: visual typed graph, 2249 `#[register_node]` nodes, statically linked Rust crates |
| **Cano** | nassor/cano, 28 | `98cd3740` (2026-11-19, v0.17.0) | best typed trait *family* + macro design; documents its Rust problems |
| **Acts** | yaojianpin/acts, 66 | `e1dbf6de` (2026-12-08) | object-safe package trait + `inventory` + JSON Schema to UI |
| **Sayiir** | sayiir/sayiir, 85 | `76a7149b` (2026-12-22) | code-first durable; one trait used typed and erased; `#[inject]` |
| **r8r** | estatic/r8r, 4 | `0f37aa8b` (2026-10-10) | n8n reimplemented in Rust: what an untyped contract costs |
| **Obelisk** | obeli-sk/obelisk, 772 | `fb12a77e` (2026-12-25) | WIT as schema, identity by digest, secrets by placeholder |
| **Trigix** | bj-qizhi/trigix, 4 | `4b398e76` (2026-12-20) | negative control: closed `enum NodeType` + `match`, 187 variants |
| short remarks | tinyflows `78fbd50a`, z8run `2e2cba61`, duroxide `b8f699e7`, dagrs `32e4021f`, reflow `d9dc9fd6`, floxide `1d8567ba` | | one lesson each |

Star counts are from the GitHub search at study time. Popularity is low except for Flow-Like and Obelisk: treat the small ones as *design samples*, not proof in production. r8r calls itself "AI slop" in its README. `akrantz01/flowrs` could not be cloned (GitHub asked for auth). Flow-Like is a sparse checkout (core, catalog, macros, types, storage); other files were read with `git show`.

---

## 0. Comparative table

| | Flow-Like | Cano | Acts | Sayiir | r8r | Obelisk | Trigix |
|---|---|---|---|---|---|---|---|
| Node trait | `NodeLogic` (1 trait, ~10 methods) | 9 traits, one per kind | `ActPackage` (1) | `CoreTask` (1) | two: `Node` and `NodeType` | none for authors (WASM/JS/exec exports) | none: `enum` + `match` |
| I/O | pins by **string name** + `T: Deserialize` | typed Rust (state enum, assoc types) | `serde_json::Value` / `Vars` | `type Input/Output` | `Value` / `param_str("a.b")` | WIT types | `Option<Value>`, JSON strings |
| Erasure | already erased | crate-private `ErasedXTask` + `XAdapter`, JSON bytes | already erased, `Self: Sized` statics | same trait, assoc types fixed to `Bytes` | already erased | component boundary | not needed |
| Async | `#[async_trait]` | own async-trait clone, 12 attribute macros | `#[async_trait]` | assoc `Future`, newtype `BytesFuture` | `#[async_trait]` | `#[async_trait] Worker` (internal) | hand-written `Pin<Box<..>>` |
| Macro does | marker only | impl + companion + registrable + inferred assoc types | nothing | full struct + DI from a fn | nothing | nothing | nothing |
| Registration | `build.rs` scans source text | explicit `register` | `inventory` + explicit | `register()` / `from_deps` | HashMap insert | deployment TOML | compile-time enum |
| Duplicate key | custom overrides by name | n/a | **silently replaces** | **silently overwrites** | **silently overwrites** | rejected | impossible |
| Credential to node | OAuth: declared + token getter; DB: **plain string pins** | not found | operator config file only | not found (inject a client) | id/type string lookup at run | placeholder swapped at HTTP egress | `{{credential.x}}` text substitution |
| Long-lived resource | per-run registry + handle on wire | `Resource` trait, per workflow | one instance per package process-wide | `Arc<T>` from `Deps` | **pool per execution** | none | **pool per execution** |
| Schema to UI | same `Node` struct serialized | none | hand JSON Schema + rjsf `ui:*` | none | methods on trait; n8n's `nodes.json` | WIT | hand-written React per type |
| Node version | `Option<u32>` in placed node | none | display string | field exists, macro cannot set it | n8n `typeVersion` compared in code | component digest | none (serde rewrites) |
| Suspend | `HumanApproval` effect, `drive` | `SuspendTask` typed input | `ActRunAs::Irq` | signals (not studied) | error with `wait: Some` | `activity_stub` | `Approval`, `Wait` variants |

---

## 1. Flow-Like

**Unit.** `#[async_trait] pub trait NodeLogic` — `fn get_node(&self) -> Node` returns the descriptor, `run(&self, &mut ExecutionContext)` works, plus `drive`, `on_drop`, `get_progress`, `on_update(&mut Node, &Board)`, `on_delete`, `inline` (`packages/core/runtime/src/flow/node.rs:932-982`). No associated types: I/O is `context.evaluate_pin::<T>("host")` (`.../flow/execution/context.rs:1601-1607`) and `set_pin_value("x", json!(..))` (`:1872`). 6497 `evaluate_pin` calls take a string key; a typo is a run-time error. Smallest node: boolean `or`, 87 lines (`packages/catalog/std-numbers/src/utils/bool/or.rs`); it declares **two pins with the same name** `"boolean"` (`:32,40`) and needs a second API, `get_pins_by_name` (`:64`). `context.rs` is 3593 lines and carries UI, toast, OAuth, cache, files.

**Definition = instance.** One `struct Node` is the catalog entry *and* the placed node: `name`, `category`, `effects`, `version` sit beside `id`, `coordinates`, `comment`, `error` (`node.rs:172-235`). The cost is written in the field docs: "Governance reads the catalog's entry by `name`, never a placed copy" (`:180-183`); WASM metadata: "never trust frontend-supplied values" (`:206-208`).

**Identity.** `name` string; namespace/alias/receiver are "Presentation only — never part of node identity" (`node.rs:209-221`). Good: presentation can change without breaking stored graphs.

**Dynamic pins — the main scar.** `on_update` may mint pins; 239 implementations. The engine then needs to know *which* nodes do so: `mints_pins_on_update(node_type: &str)` is a hard-coded `matches!` of 50 node names inside core (`node.rs:984-1059`): "Three separate mechanisms have to agree on this membership" (schema sync, lint, FlowScript reconciler). Two hard-won rules worth keeping: unreadable source literal means *unknown*, "never 'declares nothing'" (`:1061-1066`), and a stale pin with a wire is never dropped silently but reported on the node (`:1084-1092`).

**Versioning.** `version: Option<u32>`, "Bump this when changing pins" (`node.rs:203-205`). `needs_sync`: catalog > placed (`.../flow/board/cleanup/sync_node_schema.rs:18-28`); `sync_node_with_catalog` matches pins **by name**, keeps ids and wires, clears them if the type changed (`:189-320`); "never overwrite a newer board with an older registry" (`:351-353`). There is **no author-written migration function**; renames are not expressible. When a real one was needed, core got a `match (node, pin)` with node names (`.../cleanup/migrate_typed_pins.rs:22-41`). Distribution of `set_version(N)`: 400×1, 109×2, 27×3, 37×4, 25×5, 12×6, 1×7, 1×8 — nodes do evolve.

**Registration.** `#[register_node]` is a marker that re-emits the item. `build.rs` scans *text* for lines starting with `#[crate::register_node` and looks ≤10 lines ahead for `struct` (`packages/catalog-build-helper/src/lib.rs:89-90`, via `git show HEAD:`), then writes `$OUT_DIR/node_registry.rs` (`:18-20`). README admits it does not "interpret module declarations or `cfg` attributes" (`packages/catalog/README.md:86-89`). `inventory`/`linkme`: not found (grep over all Cargo.toml).

**Compile time as design driver.** Catalog split into domain crates: each "has its own compiler invocation, so independent domains can compile together" (`packages/catalog/README.md:3-5`); `tools/compile-times.sh` measures it (`:109-111`). `execute` feature gates every `run()` body, so a **metadata-only build** of the whole catalog exists (`packages/catalog/core/src/lib.rs:23-60`); price: such checks "do not type-check code behind that feature" (`README.md:26-28`). Type identity trap: "independently recreated structs would break runtime downcasts even if their fields were identical" (`README.md:51`).

**Resources.** A connection is a *handle on a wire*: `NodeDBConnection { cache_key: String }` (`packages/catalog/core/src/types/db_connection.rs:32-35`); the object is `Arc<dyn Cacheable>` fetched by key and downcast (`:85-105`). `trait RunResource: Any { fn abort(&self); async fn shutdown(&self) }` with a registry "created for one execution", closed for good afterwards, aborting on `Drop` (`.../flow/execution/resources.rs:9-39,129-133`). So lifetime is per run; nothing is shared between runs. Rotation was bolted on: `CachedDBRefresher` with `generation()` so holders rebuild only if the store was swapped (`db_connection.rs:37-58`).

**Credentials — second scar.** `RegisterPostgresNode` has `host`, `port`, `database`, `username`, **`password` as ordinary `String` input pins** (`packages/catalog/data/src/data/datafusion/databases.rs:42-118`); `set_sensitive` appears 0 times in that file although `PinOptions.sensitive` exists (`.../flow/pin.rs:28-36`). The same password pin is repeated in five of the file's nine nodes (`:105,290,737,915,1119`). OAuth is better declared: `add_oauth_provider(id)` + required scopes are metadata, so the UI asks *before* the run (`node.rs:441-476`), but the provider node then **puts `access_token` into a Struct output pin** (`packages/catalog/data/linkedin/src/data/linkedin/provider.rs:11-15,80-85`): the secret becomes graph data.

**Kinds.** Trigger = node with `set_start(true)`. Loops are an engine protocol: "Its counters and items live in a `DriveState` the engine keeps for it, not in Rust locals" (`.../flow/execution/drive.rs:1-12`), `Drive::{Chains,Repeat,Continue,Done}` (`:53-72`) — that is what makes a loop checkpointable. **Declared effects**: `NodeEffect::{ModelCall, NetworkEgress, UntrustedInput, WritesData, ExecutesCode, UsesCredentials, HumanApproval..}`, "governance derives every board finding from these facts plus context … never from per-node grades" (`node.rs:89-123`), covered by a catalog-wide test (`packages/catalog/tests/effects_coverage.rs`).

---

## 2. Cano — typed kinds, one trait each

**Family.** Base `Task<TState>`: one required `run(&self, &Resources) -> Result<TState, _>`, optional `config()`, `name()` (`cano/src/task.rs:166-200`). Specialised traits have *their own* associated types and outcome enum instead of flags:

| Trait | Contract | Where |
|---|---|---|
| `BatchTask` | `type Item; type ItemOutput; load → process_item(&Item) → finish(Vec<Result<..>>)`; partial-failure policy lives in `finish` | `cano/src/task/batch.rs:242-317` |
| `PollTask` | `poll → Ready / Pending{delay_ms}` | `poll.rs:207-260` |
| `SteppedTask` | `type Cursor: Serialize+DeserializeOwned; step(Option<Cursor>) → More(cursor) / Done(s)` | `stepped.rs:189-231` |
| `SuspendTask` | `type Input; suspend(res); resume(res, Input)` | `suspend.rs:144-185` |
| also | `TimerTask` `timer.rs:202`, `RouterTask` `router.rs:139`, `StreamTask` `stream.rs:178`, `CompensatableTask` `saga.rs:96` | |

`SuspendTask` is honest about limits: `validate` rejects it without a checkpoint store, both halves are at-least-once, no built-in deadline, resources are not checkpointed (`suspend.rs:23-37`).

**Erasure.** Authors never see it: `pub(crate) trait ErasedSuspendTask<TState>` returns `BoxFuture`, inputs cross "as JSON bytes"; `SuspendAdapter<T>(pub T)` bridges (`suspend.rs:186-266`; same pattern `stepped.rs:314-361`). `check_input` decodes *before* resuming, so a wrong answer is rejected at the door rather than inside the task.

**Macros.** One declarative table `Model { attr, trait_ident, required, optional, assoc, res_first, infer_assoc, companion_run, entry }` per kind and one `expand` (`cano-macros/src/model.rs:42-68`). An inherent `#[task::batch(state = S)] impl T {..}` infers associated types from signatures, inserts an omitted `&Resources` parameter, and lists allowed methods in errors (`model.rs:213-300`).

**Rust lessons, in the authors' words** (`cano-macros/src/model.rs:17-30`):
- E0119: "A blanket `impl<P: PollTask<..>> Task<..> for P` would conflict (E0119) with the analogous blanket impls for the other model traits … so the companion is generated per use site."
- HRTB: awaiting a generic driver inside an async-trait body "demands `for<'0> BatchTask<S, Cow<'0, str>>` ('implementation is not general enough')"; a hand-written `Box::pin(driver(self, res))` avoids it.
- Costs: an own async-trait clone with 12 attributes "functionally identical … they differ only in name" (`cano-macros/src/lib.rs:12-29`).

**Resources.** `trait Resource { setup; teardown; health → Healthy/Degraded/Unhealthy }` (`cano/src/resource.rs:113-203`); map keyed by type, second one via `insert_named`/`get_named` (`:237-330`); FIFO setup, LIFO teardown, rollback on partial setup, teardown errors never abort (`:69-78`). Gaps: order is by hand (no resource→resource declaration), a missing one is found only at run, no rotation. Credentials: not found (grep `secret|SecretString`). UI schema: not found (grep `schemars|JsonSchema`).

**What they regretted.** 0.16.0 "API Simplification" (`CHANGELOG.md:184-217`): one `register` instead of `register_router/_stepped/_stream/_with_compensation`; the `TResourceKey` generic removed "from `Resources`, `Workflow` and every task trait"; `Task::run_bare` and `TaskResult` removed; retries off by default. Extra generics and parallel variants did not survive contact with users.

---

## 3. Acts — object-safe trait with static metadata

**Contract** (`crates/acts/src/package/mod.rs:66-120`): `fn new(&Config) -> Result<Self> where Self: Sized`, `fn definition() -> ActPackageDefinition where Self: Sized`, `fn idempotent() -> bool where Self: Sized`, and object-safe `prepare_params`, `execute(&Context, &Value)`, `start(..)`. The statics are lifted into a record of function pointers:

```rust
pub struct ActPackageRegister {           // :233-239
    pub meta: fn() -> ActPackageDefinition,
    pub create: fn(config: &Config) -> Result<Arc<dyn ActPackage>>,
    pub idempotent: fn() -> bool,
}
```

`const fn new::<T>()` (`:241-263`), `inventory::collect!` (`:353`), one `submit!` per built-in (`package/core/irq.rs:37`). The UI reads definitions published to the store at start (`:355-370`): **metadata without constructing the node**. This is the cleanest answer among the seven to "dyn trait vs associated consts".

**Kind as data**: `ActRunAs::{Func, Irq, Msg}` (`:133-143`); the human/interrupt package has no `execute` at all (`package/core/irq.rs:9-35`, 82-line file).

**Idempotency declared by the author**: default "not provable", so "every ambiguous effect [stays] in manual reconciliation" (`:76-91`). Fail-safe default for a durable engine.

**Schema scar with proof.** The schema is hand-written `json!` beside a separate serde struct, and they drifted. `acts.app.state` declares `op`, `key`, `value` with `required: ["op","key"]` (`packages/acts-package-state/src/package.rs:35-43`) but deserializes `StatePackageParams { op, params: Vars }` and reads `params.key` (`:19-23,124-127`). Its own test must send **every value twice** to satisfy both: `{"op":"SET","key":"greeting",…,"params":{"key":"greeting",…}}` (`src/tests.rs:269,273`). Runtime validation does exist and is cached by content (`scheduler/shell/validation.rs:41-46`, `validator.rs:216-227`); it validates the wrong shape. Validation at creation is commented out (`mod.rs:250-256`).

**Resource scar.** The instance is cached per registration to keep "one connection alive" (`mod.rs:304-324`), with the Redis URI in the server config file (`packages/acts-package-state/src/config.rs`; `package.rs:85-105`). Therefore **one Redis per deployment**: no second connection, no per-tenant credential, no rotation. `register` with an existing id silently replaces (`mod.rs:278-288`). `version` is a display string; one version per id.

---

## 4. Sayiir — one trait, typed and erased

**Trait** (`sayiir-core/src/task.rs:332-342`): `CoreTask { type Input; type Output; type Future: Future<..> + Send; fn run(&self, Self::Input) -> Self::Future }`. It is object-safe *once the associated types are fixed*, so the erased form is a type alias, not a second trait:

```rust
pub type UntypedCoreTask =                 // task.rs:425-426
    Box<dyn CoreTask<Input = Bytes, Output = Bytes, Future = BytesFuture> + Send + Sync>;
```

`BytesFuture` is a newtype for "Better error messages and stack traces" (`:393-419`). Codec is pluggable through sealed `EncodeValue<T>/DecodeValue<T>` (`sayiir-core/src/codec.rs:16-46`). Limit: `&self` cannot be borrowed by the future (no lifetime in `Future`), so state is cloned into it.

**Macro.** `#[task(id, timeout, retries, …)] async fn charge(order: Order, #[inject] stripe: Arc<Stripe>)` generates the struct, metadata, `register`, and keeps the original fn callable in tests (`sayiir-macros/src/lib.rs:41-105`). `verify_deps(&Deps) -> Vec<MissingDep>` lists everything missing **before** running, while `from_deps` panics (`sayiir-macros/src/task/codegen.rs:237-262`). `Deps` is keyed by `TypeId`, "no coercion to traits or supertypes" (`sayiir-core/src/deps.rs`): two Postgres connections need two newtypes; nothing comes from the user.

**Identity scar, documented.** Default id = fn name: "renaming the function silently changes the ID, breaking in-flight workflows on resume. Always set `id` in production" (`sayiir-macros/src/lib.rs:44-48`). Yet the README example omits `id` (`README.md:73,78`). `TaskMetadata.version` "forces a new workflow version" (`sayiir-core/src/task.rs:44-47`), but the macro has no `version` attribute (grep of `parse.rs`). Registry insert overwrites, `merge` keeps the first (`sayiir-core/src/registry.rs:112-114,267`): two rules for one problem. UI schema: not found.

---

## 5. r8r — n8n semantics on an untyped Rust trait

- **Two contracts for one idea**: `trait Node` (`src/node.rs:90-165`) and `trait NodeType` (`src/n8n/node.rs:356-372`), each with its own registry and context, plus a third for long-lived triggers dispatched by `match` on type name (`src/n8n/server/triggers.rs:27-59`).
- **Flags as kinds**: `resolves_parameters`, `keeps_input_fields`, `runs_per_item`, `input_count` — each a bool default with a paragraph naming the exceptions (`src/node.rs:94-124`).
- **Overloaded empty**: `credential_types()` empty means "no credential" *or* "any credential" (`src/node.rs:145-153`).
- **Suspend smuggled as an error**: `NodeError.wait: Option<WaitRequest>` — "Not a failure: the node asks to pause" (`src/n8n/node.rs:38-51`).
- **Pool per execution**: `connect(..)` … `pool.close().await` around each run (`src/n8n/nodes/mysql.rs:598-607`; same in `ai.rs:1742-1746`, `ai_vector.rs:379,524,673,683`).
- **Versions as float comparisons in bodies**: 19 comparisons such as `node.type_version >= 1.2` (`src/n8n/nodes/ai_vector.rs:68,204,310,352,358`).
- **Rust lessons**: a borrowed tool executor "would need a lifetime parameter on `NodeExecutionContext` itself, which would then need to appear on every `Node::execute()` signature" → `Arc<dyn ..>` (`src/node.rs:49-58`). `sqlx::raw_sql` hit "implementation of `Send`/`Executor` is not general enough"; the kept fix is *plan first, then I/O on owned data only* (`src/n8n/nodes/postgres.rs:31-43`).

---

## 6. Obelisk — interface first, identity by digest

WASM is out of scope for Nebula; the *contract* ideas are not.

- **Kinds are a closed enum**: `ComponentType::{Activity, ActivityStub, Workflow, WebhookEndpoint, Cron}` (`crates/concepts/src/component_id.rs:25-31`). Internally one trait, `Worker { run(WorkerContext); exported_functions_noext() -> &[FunctionMetadata] }` (`crates/executor/src/worker.rs:20-27`).
- **Two identities.** Callers use a stable name, `FunctionFqn { ifc_fqn, function_name }` = `namespace:package/interface@version.function` (`crates/concepts/src/naming.rs:462-466`); executions record `ComponentId { type, name, component_digest }` (`component_id.rs:53-57`). Which one picks the code is policy: `LockingStrategy::{ByFfqns, ByComponentDigest, Auto}` (`crates/executor/src/executor.rs:183-187`); `auto` replays the workflow on the new code and upgrades only compatible executions (`deployment-help.toml`, "Locking strategy").
- **Schema without author code**: parameter/return types come from WIT; `FunctionMetadata { ffqn, parameter_types, return_type, extension, submittable }` (`crates/concepts/src/lib.rs:481-489`).
- **Human step = function without an implementation**: `[[activity_stub]]` has only a signature; the result is supplied through an API. Same mechanism for approval, external callback, and tests (`deployment-help.toml`, "Stub Activity"). The engine derives `-submit`, `-await-next`, `-schedule`, `-stub`, `-get` from one author function (`crates/concepts/src/lib.rs:426-452`).
- **Secrets never reach the node**: it gets a random `OBELISK_SECRET_<64 hex>` (`crates/wasm-workers/src/http_request_policy.rs:831-842`); the runtime swaps it only for an allowed host and location; unresolved name "mints no placeholder … so the request fails closed" (`crates/wasm-workers/src/policy_builder.rs:114-120`). Works because the host owns HTTP; a native SQL driver could not use it.
- **Scars**: retryability from a *name*: an error variant is permanent if its name `contains("permanent")` (`crates/concepts/src/lib.rs:158-163`). Per-component `exec.instance_limiter` removed: "mostly reached for as a singleton lock, which it never was: a second node runs its own limiter" (`CHANGELOG.md:790-794`). Dozens of **Breaking** entries; pre-release by its own README.

---

## 7. Trigix — closed enum, the negative control

- `struct Node { id, node_type: NodeType, config: Option<Value> }` (`crates/workflow-core/src/graph.rs:52-58`), `enum NodeType` with 187 variants (`:116` ff.), one `match` (`services/executor/src/executor.rs:666` ff.).
- **One node is spread over about ten places.** `slack`: enum; dispatch; handler; a second `NodeType → "slack"` table in another service although serde already does it (`services/platform-rs/src/execution.rs:3340`); TS union (`apps/web/src/types/index.ts:4`); descriptions, labels, colours, outputs, config form (`apps/web/src/components/NodeConfigPanel.tsx:84,184,264,357,734`); icon (`nodeIcons.tsx:68`); preview (`nodePreview.ts:45`); palette (`WorkflowEditor.tsx:81`). `NodeConfigPanel.tsx` has 179 `nt === '…'` tests.
- **Properties become lists of names.** `runtime_kind` ends in `_ => External` (`services/executor/src/executor/registry.rs:52-100`); the egress guard has its own exceptions, `is_non_http_or_operator_external_node` (`executor.rs:604-622`) plus an inline `!matches!` (`:641-648`). A new non-HTTP node forgotten in the second list gets the wrong guard; the compiler is silent because of the wildcard.
- **Per-vendor nodes regretted**: eight LLM vendors merged into `openai_compat`; old workflows are rewritten inside `Deserialize` (`graph.rs:60-93`). Pure on-read upcast — neat, but central and unversioned.
- **Credentials are text**: `{{credential.<name>}}` is replaced in the config JSON (`services/platform-rs/src/credentials.rs:432-461`). If the lookup fails the literal placeholder passes through (`:456-461`), so the node sends `{{credential.x}}` to the vendor. No type: any credential fits any field.
- MySQL: `MySqlPoolOptions::new().max_connections(1).connect(&url)` per execution (`services/executor/src/executor/nodes_warehouse.rs:52-56`).
- In its favour: exhaustive `match` gives a compile error for a missing handler, no registry, no erasure, fast to add HTTP nodes.

---

## 8. Short remarks

- **tinyflows** — 22 *generic* kinds in an enum (`crates/tinyflows/src/nodes/execution.rs:339-363`); integrations are data for `tool_call`. Outside world = injected capabilities, `Capabilities { llm, tools, http, agent: Option<..>, shell: Option<..>, .. }` (`crates/tinyflows/src/caps/mod.rs:219-271`); nodes carry only an opaque `conn: Option<&str>` which the host resolves to secrets (`:50-53`), and an unknown reference "fails closed" (`caps/http_credential.rs:12-26`). Scar: the kind catalog exists **twice**, in `tinyflows` and `tinyflows_bus`, kept equal by a parity test (`src/catalog.rs:4-8`), and field types are prose: "descriptive, not a JSON Schema `type`" (`:74-76`). Load order migrate → parse → validate → compile; a too-new document is refused, never downgraded (`src/migrate.rs:8-10,54-80`).
- **z8run** — `NodeExecutor` + `NodeExecutorFactory` (`crates/z8run-core/src/engine.rs:103-125,203-209`): two-phase init: factories build a default node and then call `configure(&mut self, config)` (`src/utils/node_helpers.rs:179`), so every node type must have an unconfigured state; `set_event_emitter(&mut self, ..)` is a setter injected for streaming. Pool per message in `database.rs:436,484,517,565,584,630`.
- **duroxide** (Microsoft) — registry `HashMap<name, BTreeMap<Version, Arc<H>>>` with policy `Latest | Exact` (`src/runtime/registry.rs:26-39`): several versions of one handler live side by side; duplicates are collected as errors (`:272-276`), a non-monotonic version panics (`:342-346`). But activities are pinned to 1.0.0 (`:7-9`): only orchestrations are versioned. `ActivityHandler::try_admit → Admit(guard) | Defer(delay)` reserves capacity *before* the attempt is counted, guard released on drop (`src/runtime/mod.rs:624-678`): the best back-pressure contract seen.
- **dagrs** — typed layer by blanket impl: `impl<T: TypedAction> Action for T` (`src/node/typed_action.rs:77-89`). It works for exactly **one** typed family (cf. Cano's E0119). Type information leaked back as `has_typed_input()/has_typed_output()` bools on `Node` (`src/node/node.rs:48-58`). The previous design with derive macros sits in `archived/`.
- **reflow** — default method that panics: `create_instance() { panic!("create_instance() not implemented …") }` (`crates/reflow_actor/src/lib.rs:345-356`): a required method hidden as optional. Delivery semantics are strings, `"pool:name"` (`:335-343`). Execution (`#[actor]`) and display (`#[actor_display(id="tpl_…", inputs, outputs)]`) are two macros listing ports separately (`crates/reflow_actor_macro/src/lib.rs:395,576`).
- **floxide** — `Node<C: Context> { type Input; type Output; process(&C, Input) -> Transition<Output> }` (`crates/floxide-core/src/node.rs:5-18`): context as a *trait parameter* is type-safe but infects every signature; `Input` has no `Deserialize` bound here, so nothing can reach a UI. Last commit 2025-05.

---

## 9. Rust-specific lessons (cross-engine)

1. **Typed for authors, erased for the engine, conversion generated or adapted.** Three working forms: private erased twin + adapter (Cano `suspend.rs:186-266`), same trait with associated types fixed (Sayiir `task.rs:425`), fn-pointer record for statics (Acts `mod.rs:233-263`). Engines that skip the typed side (Flow-Like, Acts, r8r, Trigix) all show string-key access and schema drift.
2. **Coherence decides the family.** Blanket `impl Base for T: Typed` works once (dagrs). With several kinds it is E0119 (Cano `model.rs:17-21`). Ways out seen: per-site generated impl, or an adapter newtype at registration. *An adapter newtype per kind needs no macro at all.*
3. **Async.** All seven box futures at the erased boundary. Sources of pain: generic drivers awaited inside async-trait bodies (Cano `model.rs:23-30`), `sqlx::raw_sql` HRTB (r8r `postgres.rs:36-43`), lifetimes in contexts (r8r `node.rs:49-58`). Remedies: `Arc<dyn>` in contexts, owned plans before I/O, hand-written boxed return for drivers.
4. **Static metadata on object-safe traits**: `where Self: Sized` + fn pointers (Acts). Flow-Like instead constructs the node to ask for its definition (`get_node(&self)`), which forces `Default` constructors free of dependencies.
5. **Registration.** Only Acts uses `inventory`. Flow-Like (2249 nodes) chose a build-script text scan and pays with module/`cfg` blindness (`README.md:86-89`). z8run/reflow/r8r have explicit lists. Duplicates are lost silently in Acts (`package/mod.rs:278-288`), Sayiir (`registry.rs:267`), r8r (`src/node.rs:167-183`) and z8run (`engine.rs:387-391`); duroxide, reflow (`reflow_network/src/network.rs:947-957`) and Obelisk (`src/config/deployment/authored.rs:171`) reject them.
6. **Compile time** is an architectural force at ~1000+ nodes: domain crates, `execute` feature, cheap marker macro (Flow-Like). Nobody measured `inventory` as the bottleneck; UNVERIFIED either way.
7. **`TypeId` maps** are pleasant for the *plugin author's* services (Cano, Sayiir) and cannot express what a *workflow user* picks: two connections of one type need names (`get_named`) or newtypes.
8. **Generics on the core trait are paid for by everyone**: Cano removed `TResourceKey` from every trait (`CHANGELOG.md:203-207`); r8r avoided a context lifetime for the same reason.
9. **Identity from code names breaks durable data**: Cano `name()` = `type_name`, Sayiir id = fn name with a warning in its own docs.

---

## 10. What Nebula should steal (max 5)

1. **Kinds as separate typed traits with their own outcome enum, behind crate-private erased adapters** — Cano `stepped.rs:189-231`, `suspend.rs:144-266`. Versus r8r's boolean flags and suspend-as-error.
2. **Static descriptor reachable without an instance, plus author-declared facts the engine acts on**: Acts' fn-pointer record and `idempotent()` with a fail-safe default (`mod.rs:76-91,233-263`); Flow-Like's `NodeEffect` list with a coverage test (`node.rs:89-123`).
3. **Everything missing is reported before the run**: Sayiir `verify_deps`, Flow-Like OAuth scopes in the descriptor (`node.rs:441-476`), Cano `check_input` before resume.
4. **Engine-owned loop/iteration state** (`DriveState`, `Cursor`) rather than Rust locals — Flow-Like `drive.rs:1-12`, Cano `stepped.rs`.
5. **Capacity reservation with a drop guard before the attempt counts** — duroxide `src/runtime/mod.rs:624-678`; and versioned side-by-side handlers (`registry.rs:26-39`).

## 11. What Nebula must not copy (max 5)

1. **Schema written separately from the type that parses it** — Acts `package.rs:19-23` vs `:35-43`, test sends values twice (`tests.rs:269`).
2. **Properties of nodes kept as name lists in core** — Flow-Like `mints_pins_on_update` (`node.rs:995-1059`), Trigix `registry.rs:52-100` and `executor.rs:604-622`.
3. **Secrets as ordinary data**: password pins (Flow-Like `databases.rs:42-118`), access token on a wire (`linkedin/provider.rs:80-85`), text substitution that passes the placeholder through on failure (Trigix `credentials.rs:451-461`).
4. **No shared-resource concept** → pool per execution in r8r (`mysql.rs:598-607`), Trigix (`nodes_warehouse.rs:52-56`), z8run (`database.rs:436-484`); the other extreme, one instance per process from the server config (Acts `mod.rs:304-324`), excludes tenants and rotation.
5. **One struct for definition and placed instance, and identity from code names** — Flow-Like `node.rs:172-235`; Sayiir `lib.rs:44-48`.

## 12. Limits of this note

- No engine was built or run; behaviour is read from code, docs and tests.
- Sayiir signals, Flow-Like's WASM nodes, Obelisk's JS/exec activities, and reflow packs were not studied in depth.
- Counts come from `grep` and may include tests or examples.
- Trigix's public claim of 180 node types matches the enum (187 variants); whether each handler works is UNVERIFIED.
