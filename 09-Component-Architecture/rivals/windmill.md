# Windmill — how a component is modelled (source study)

- Repo: `github.com/windmill-labs/windmill`, SHA `dd6f72a8da592c69d2115a2cab8a799d5e1a14ac` (v1.920.0). All `path:line` below are relative to that repo root.
- Integrations live on the *hub*, whose repo is not public (`git ls-remote` of windmill-integrations / windmill-hub / hub failed). I read them through the public hub API that the backend itself uses (`backend/windmill-common/src/scripts.rs:317`): index of 13,652 approved scripts (259 apps) plus the source of 166 of them (120 random with seed 7, 12 hand-picked, all 34 triggers). Cited as `hub:<script id>:<line>`. That is an API snapshot of 2026-12-25, not a commit.
- `UNVERIFIED` marks anything I did not see in code.

**One-paragraph model.** The unit is a *function in any language*. The platform parses the signature of `main` and derives a JSON Schema; that schema is the form, the tool schema and the validation. A connection ("resource") is an ordinary parameter with a special type, stored in the flow as the string `"$res:f/x/db"`. Control flow is not a component: it is a closed Rust enum (`FlowModuleValue`), and cross-cutting behaviour (retry, suspend, cache, mock, …) is a flat bag of optional settings on every step.

## 1. Unit of authoring

An author writes `main(args…)`. No key, no version, no descriptor.

Small, real — `hub:29624` (Slack "Send Message to Channel", 29 lines total): `main(text: string, channel: string, slack: RT.Slack, thread_ts?: string, …)` — `slack` is the credential.
Database — `hub:28430` (PostgreSQL, 33 lines): declares its own `type Postgresql = {host, port, …}`, then `new Client; connect; query; end` on every run.
Medium — `hub:28410` (MongoDB "recently inserted" trigger, 57 lines, quoted in §7).
Dynamic form — `hub:29717` (SharePoint, 165 lines, §3).

Sample statistics (132 non-trigger scripts): median **36 lines**, min 18, max 2,722. 129/132 take a `resource-*` argument, 6/132 take more than one. **88/132 redeclare the resource type locally** (`type X = {…}`); 37/132 use the shared `RT.X` namespace.

Second authoring model, "workflow as code" (WAC): `workflow(fn)`, `task(fn)`, `step(name, fn)`, `sleep`, `waitForApproval` (`typescript-client/client.ts:2534-2830`), executed by deterministic replay from a checkpoint with `source_hash` and `completed_steps` (`backend/windmill-common/src/wac.rs:22-73`). A script is recognised as WAC from the AST (`main` initialised by `workflow(...)`), and when no entrypoint is found by *substring search*: `code.contains("workflow(") && code.contains("task(") && code.contains("windmill-client")` (`backend/parsers/windmill-parser-ts/src/lib.rs:480-491`).

What the parser yields (`backend/parsers/windmill-parser/src/lib.rs:85-103`):
```rust
pub enum Typ {
    Str(Option<Vec<String>>), Int, Float, Bool, List(Box<Typ>), Bytes, Datetime, Date,
    Resource(String), Email, Sql,
    DynSelect(String), DynMultiselect(String),
    Object(ObjectType), OneOf(Vec<OneOfVariant>),
    #[default] Unknown,
}
```
(reformatted, contents exact). Wrapper `MainArgSignature` at `lib.rs:39-49`.

## 2. Identity

- Identity = workspace path with an owner prefix `u/`, `f/`, `g/`, or `hub/` (`backend/windmill-types/src/flows.rs:245-257`). No key or version is written by the author.
- Version = **content hash** with `parent_hash` lineage (`backend/windmill-types/src/scripts.rs:537-603`). Lineage conflicts are checked on deploy under `FOR UPDATE` (`backend/windmill-api-scripts/src/scripts.rs:1868-1925`).
- The hash is a hand-written `impl Hash` that must be kept in sync: "IMPORTANT: update this Hash impl when adding fields to NewScript" (`scripts.rs:605-607`; ~40 fields). Previews use magic negative hashes (`scripts.rs:276-279`).
- A flow step stores `path` + optional `hash` (`flows.rs:1257-1259`): no hash means *latest at run time*. The agent has to pin the hash at start so that all its tool calls see one schema (`backend/windmill-worker/src/ai_executor.rs:1135`).
- The same runnable was spelled several ways in text (`script/<path>`, `$script:<path>`, bare), so they wrote one parser for it: "The one parser for a script or flow named by path. A check, the resolution after it and preset handler identity read this value, so they cannot disagree" (`backend/windmill-common/src/runnable_ref.rs:1-60`).
- Rename: renaming a resource also moves its linked secret variable (`backend/windmill-store/src/resources.rs:1933-1973, 2431-2567`). Whether other references to the old path are rewritten: not checked (UNVERIFIED).

## 3. Parameters

**Schema = signature + preserved user edits.** `backend/parsers/windmill-parser/src/json_schema.rs:5-16` derives the schema on deploy; it is a declared *port* of the TypeScript function the editor uses (`:161`), so the mapping exists twice. Because types cannot carry UI hints, the user edits them in a schema editor and they are merged back on every re-inference (`json_schema.rs:83-102`):
```rust
/// Keys a user sets on a property in the schema editor, kept whatever the code says.
const USER_FIELDS: &[&str] = &["description", "pattern", "min", "max", "currency", …,
    "showExpr", "password", "order", "dateFormat", "title", "placeholder"];
```
So one schema has two owners: code owns shape, DB owns presentation and visibility.

**Unresolved type becomes a resource type.** `backend/parsers/windmill-parser-ts/src/lib.rs:1400-1408`: any type name the parser cannot resolve falls through to `Typ::Resource(to_snake_case(symbol))`. A typo therefore silently declares a dependency on a non-existent resource type. Changing it is constrained by compatibility (`:1191`).

**Encoding inside JSON Schema.** Resource, dynamic select become `format: "resource-<name>"`, `"dynselect-<name>"` on `type: object` (`json_schema.rs:257-268`), with a special case for `ai_provider` (`:253`). Server validation ignores exactly these: `Typ::Resource(_) => ()`, DynSelect `()`, Unknown `()` (`backend/windmill-worker/src/schema.rs:76-79`).

**Conditional visibility.**
- Typed form: a union of object literals with a string-literal `label`/`kind` discriminator becomes `OneOf` (`backend/parsers/windmill-parser-ts/src/lib.rs:1463-1487`). Compiler-checked, and the variant's fields travel with it.
- Untyped form: `showExpr`, a JS string in the schema, evaluated only by the frontend (`frontend/src/lib/utils/quickjsEval.svelte.ts:236-249`; on an evaluation error the field is shown). Hiding a field *deletes the stored value* (`frontend/src/lib/components/SchemaForm.svelte:252-257`: `delete args[x.value]`). In flows, if any sibling is a JS expression the condition is ignored and the field is always shown (`frontend/src/lib/components/InputTransformForm.svelte:464-498`). The backend knows `showExpr` only as a preserved key (`json_schema.rs:96`). In my 132 hub scripts: 0 uses.
- Side effect: merely opening an item mutates it (defaults materialised, hidden values deleted), which produced phantom drafts (`frontend/src/lib/userDraftEditGate.ts:24-31`).

**Dynamic options.** A parameter typed `DynSelect_site_id` is served by an exported function `site_id` in the same script (`hub:29717`):
```ts
export type DynSelect_site_id = string;
export type DynSelect_drive_id = string;
export async function site_id(auth: RT.MsSharepoint) { … }
export async function drive_id(auth: RT.MsSharepoint, site_id: string) { … }
```
Dependencies are inferred from the *parameter names of the helper*, so only those fields re-trigger it (`frontend/src/lib/components/DynamicInput.svelte:195-223`): "Parameter names declared by the helper function. When known, we restrict the change-detection to only those keys so typing in unrelated form fields no longer retriggers the dynselect job." Costs: each refresh is a real job (`:119-126`), and since it runs as the *viewer*, a per-viewer approval of the code version had to be added (`:132-161`, migration `20261216170451_dynamic_select_approval`). No paging contract; result is an array (`:84-105`).

**Static versus expression.** Per top-level field, tagged (`backend/windmill-types/src/flows.rs:994-1009`):
```rust
pub enum InputTransform {
    Static { value: Box<RawValue> },
    Javascript { expr: String },
    Ai,
}
```
Evaluated immediately before the step job is pushed (`backend/windmill-worker/src/worker_flow.rs:3608-3703`): static copied, JS evaluated in QuickJS with a timeout. The component never sees an expression.

## 4. Dependencies

- A connection is a parameter, not a slot. It is stored as `{"type":"static","value":"$res:f/x/db"}`. The engine learns the *type* from `format: resource-*` and the *instance* by scanning strings.
- Resolution is by string prefix at run time: `$var:`, `$jsonvar:`, `$res:`, `$encrypted:`, any `$NAME` (`backend/windmill-worker/src/common.rs:440-560`). Arrays only when `depth <= 2 && len <= 1000`, otherwise silently left unresolved (`common.rs:556`).
- Recursive on the server (resource → resource → variable) with a depth limit and cycle guard (`backend/windmill-store/src/resources.rs:1056-1279, 1283`). So *resource depends on credential* is just a nested string.
- Two of the same kind: trivial, two parameters. Conditional credential: a `OneOf` parameter or a second optional parameter; no other mechanism found (searched parser types and `json_schema.rs`).
- Not uniform: triggers use typed path columns (`mqtt_resource_path`, `postgres_resource_path`, `backend/windmill-trigger-postgres/src/lib.rs:49-55`), SQL scripts pick the DB with a comment `-- database f/your/path` or an argument literally named `database` (`backend/windmill-worker/src/pg_executor.rs:1120-1182`), agents use `agent: Option<String>` (`flows.rs:1387`). Four spellings of one relation.
- Used assets are additionally *inferred* from the code to build a lineage graph (`backend/windmill-types/src/assets.rs:33-51`).

## 5. Long-lived resources

Scripts connect per run. The only pooled object is in the native Postgres executor, and it is the most carefully written code I read.

- MySQL builds a `Pool` *per job* and disconnects it (`backend/windmill-worker/src/mysql_executor.rs:340,394`); MSSQL (`mssql_executor.rs:241-267`) and Oracle (`oracledb_executor.rs:553`) connect per job.
- Postgres: RAII lease (`pg_executor.rs:191-255`):
```rust
/// A job's claim on a connection. Dropping it checks the connection back in,
/// or closes it when its query did not finish or keeping it would break the
/// cache invariant.
struct PgConnectionLease {
    scope: String,
    own: Option<u64>,
    conn: Option<PgConnection>,
    /// Check the connection back in on drop. Set once the job's query has read
    /// all its results, so every other way out closes the connection.
    keep: bool,
}
```
- Cache key = URI + auth mode + hash of TLS inputs: "Without this a connection established under a weaker sslmode (or a different root cert) could be reused for a stricter request" (`pg_executor.rs:1218-1242`). Because the password is in the key, a rotated credential gives a new key and the old idle connection dies in the 60 s sweep; there is no explicit invalidation.
- State leakage between users of a connection is handled by a reset on return: `RESET ALL; RESET SESSION AUTHORIZATION; UNLISTEN *; CLOSE ALL; SELECT pg_advisory_unlock_all();` (`:94`, rationale `:1254-1293`).
- Bounds: idle 60 s, 8 idle, probe 5 s (`:59-95`). Disabled on the multi-tenant cloud (`:1247`).
- Evidence of pain, all in `CHANGELOG.md`: `:2378` cancel abandoned query, `:2401` "never reuse a pg connection a script left inside a transaction", `:2403` "stop the pg executor cache from pinning a pooler slot", `:2409` keep a connection per database, `:3114` "a cancelled BEGIN cannot poison a pooled connection", `:10614` lock contention.
- Script authors get none of this. `hub:17622` closes the client only on the success path; `hub:28430` has no `finally`.

## 6. Credentials

- One concept, *resource* = path + JSON value + `resource_type` string (`backend/windmill-store/src/resources.rs:172-183`). A *resource type* = name + JSON Schema (`:120-136`), synced daily from the hub (`backend/windmill-common/src/hub_resource_types.rs:9-12, 36-40`). No separate credential contract, no `test`, no request injection.
- The value is not validated on use ("The resource is not validated against a schema", `backend/windmill-worker/src/ai_executor.rs:880`). The Rust side re-declares shapes by hand, e.g. `PgDatabase` with a flag whose `None` "falls back to legacy behavior … so resources that predate this flag … keep working" (`backend/windmill-common/src/lib.rs:1135-1153`).
- OAuth providers are **data**: 40 entries in `backend/oauth_connect.json` (auth_url, token_url, scopes, extra_params, token_response_path).
- The token is a *secret variable* that carries an `account` id; the resource points at it with `$var:`. Refresh is **lazy, on read** of an expired variable (`backend/windmill-store/src/variables.rs:440-456`). Concurrency (`backend/windmill-store/src/oauth_refresh_oss.rs:31-39`): "No connection is held across `exchange` … Concurrent refreshers of one account are serialized within a process, and across processes the account is only committed if its refresh token is still the one exchanged, so a rotated refresh token is never overwritten by a stale one."
- Tokens reach a job as resolved argument values, so a long job holds the token it started with; re-reading requires an SDK call. Inference from §4 resolution, not stated in a comment.
- Native trigger services carry their own OAuth endpoints as Rust constants (`backend/windmill-native-triggers/src/lib.rs:290-295`), separate from `oauth_connect.json`.

## 7. Kinds of nodes

**Closed enum.** `FlowModuleValue` (`backend/windmill-types/src/flows.rs:1252-1401`): `Script, Flow, ForloopFlow, WhileloopFlow, BranchOne, BranchAll, TryCatch, RawScript, Identity, FlowScript, AIAgent, AIDecision`. A plugin cannot add one. Everything that is not control flow is a script.

| Kind | How expressed | Members a plain action does not need |
|---|---|---|
| Action | script `main` | — |
| Loop / branch / try | enum variants holding nested `Vec<FlowModule>` | `iterator`, `parallelism`, `squash`, `skip_failures`, `failure_threshold`; `branches[].expr`; `catch_if` |
| Sub-workflow | `Flow { path }` | none (same `input_transforms`) |
| Poll trigger | ordinary script on a schedule + state + `stop_after_if` | cursor by hand via `getState/setState` |
| Stream trigger | Rust: `TriggerCrud` + `Listener` | 4 + 3 associated types, ~11 consts, own DB table |
| Webhook (native service) | Rust: `trait External` | `create/update/get/delete/maintain/prepare_webhook`, `ServiceConfig`, `OAuthData` |
| Event shape conversion | `preprocessor` function exported by the script | — |
| Approval / human | `suspend` setting on *any* step | `required_events`, `timeout`, `resume_form`, `user_groups_required`, … (`:696-720`) |
| AI agent | `AIAgent { input_transforms, tools, agent, tool_inputs }` | tools list |
| Agent tool | `ToolValue { FlowModule, Mcp, Websearch, Question }` (`:1169-1174`) | `description`, `requires_approval`, `background`, `background_after_secs` (`:1110-1134`) |
| Streaming output, batch / paged | no contract found (searched `FlowModuleValue`, `Typ`, `ScriptKind`); paging is hand-written in the script or a for-loop | — |

**Step settings are orthogonal to the kind.** `FlowModule` (`flows.rs:748-796`) wraps any `value` with `stop_after_if, suspend, mock, retry, sleep, cache_ttl, timeout, priority, continue_on_error, skip_if, debouncing, job_token_scopes, delete_after_secs`. No integration author implements any of these.

**Agent tools reuse steps.** A tool's schema is the step's schema *minus the inputs the user already filled* (`backend/windmill-worker/src/ai/utils.rs:79-125`): "This allows AI agents to only see and fill parameters that don't have user-configured values." `InputTransform::is_completed` decides (`flows.rs:1018-1031`). Per-tool approval and background execution are on the *wrapper* (`AgentTool`), not in the tool.

**Polling trigger = hand-rolled cursor.** 33 of 34 hub triggers call `setState` themselves; the state is a resource of type `state` at a path from an env var (`typescript-client/client.ts:706-712, 773-775`). Nothing ties the cursor to the success of the flow. `hub:28410:25-34` commits it *before* the query, so a failed query loses events:
```ts
const lastCheck: number = (await getState()) ?? 0;
await setState(Date.now() / 1000);
const client = await mongoClient(auth);
```

**Stream triggers.** `trait TriggerCrud` (`backend/windmill-trigger/src/handler.rs:69-200`) mixes storage (`TABLE_NAME`, `ADDITIONAL_SELECT_FIELDS`, hand-written SQL in `create_trigger/update_trigger`), HTTP (`ROUTE_PREFIX`), product policy (`IS_ALLOWED_ON_CLOUD`) and semantics (`FORK_CONFLICT_ON_ENABLE`). `Listener` (`listener.rs:31-55`) adds `get_consumer` / `consume`, a 15 s lease ping (`:81-84`) and a capture mode for testing (`:116-167`). Sizes: MQTT ~1,000 lines, websocket 1,756, Postgres ~4,400. Good detail: required consts have no default "so a trigger that forgets it is a compile error, not a runtime panic" (`handler.rs:97-98`).

**Suspend is evaluated by the *next* step** (`worker_flow.rs:4591-4594`: "when starting a module, if previous module has a non-zero `suspend` value, collect …"). Hence a fake step when it is last (`flows.rs:1631-1641`):
```rust
modules.push(FlowModule {
    id: format!("{}-v", modules[modules.len() - 1].id),
    value: to_raw_value(&FlowModuleValue::Identity),
    …
    summary: Some("Virtual module needed for suspend/sleep when last module".to_string()),
```

## 8. Versioning and migration

- Old script versions stay addressable by hash, so *several versions side by side* works without author effort; a step without a hash floats to latest.
- Migration of stored parameters: **not found** (searched `migrat` near schema/args, deploy path, parsers). When a signature changes, extra stored args are simply unused and missing ones are empty.
- Compatibility of the *flow document* is spread over serde: alias `input_transform` (`flows.rs:1255`), custom `ToolValue` deserializer "for backward compatibility with old flows" (`:1176-1212`), `AIAgentArgs` legacy `messages_context_length` (`backend/windmill-ai/src/types.rs:197-211`), three superseded agent-memory settings still offered as "Legacy", "Legacy (older)" and "Previous messages (legacy)" (`frontend/src/lib/components/flows/flowInfers.ts:12-18`), `#[deprecated(note="Use mode instead")]` (`backend/windmill-trigger/src/types.rs:174`). There is no version field on the document.
- Version-ifs: ~20 `MIN_VERSION_SUPPORTS_*` constants, 123 grep hits for `MIN_VERSION_|VC_|.met()`; they gate *worker* capabilities during rolling upgrades, not node behaviour. Neat: `vc()` is a `const fn` that fails compilation when a gate becomes obsolete — "Remove this obsolete constraint." (`backend/windmill-common/src/min_version.rs:113-130`).

## 9. Registry and catalog

- Components are DB rows (path, content, schema JSON) plus hub over HTTP. The UI reads the stored schema; author code is *not* executed for the catalog. The parser runs as WASM in the browser and natively on the server.
- The only author code executed for the form is a dynselect helper, in a sandboxed job.
- Built-in kinds have no registry: the agent's own form schema is hard-coded in TypeScript (`flowInfers.ts:29-196`), again in Rust (`backend/windmill-ai/src/types.rs:175-195`) and again in `openflow.openapi.yaml:1198`.

## 10. Testing

- Step-level `mock { enabled, return_value, preview_only }` (`flows.rs:738-746`), honoured by the engine; a deployed flow can be run with chosen steps mocked or replaced (`backend/windmill-api/src/flow_test.rs:1-40`).
- A test is a script annotated `// test: script/u/admin/my_script`, run in CI on change (`backend/windmill-common/src/schema.rs:359-412`).
- SDK calls can be answered from a file, `WM_MOCKED_API_FILE` (`typescript-client/client.ts:1732-1765`).
- Trigger "capture" mode runs the real listener and stores events without starting a flow (`backend/windmill-trigger/src/listener.rs:116-167`).

## 11. Scars

1. **References inside data.** Because `"$res:…"` is an ordinary string, any payload that happens to contain one is a privilege escalation. The defence is large: `backend/windmill-common/src/variables.rs:32-190` (`arg_needs_interpolation`, `omit_untrusted_interpolation`), a byte scanner for `\u` escapes and stripped NULs such as `$va\u0000r:` (`:191-236`), provenance checks (`:349-378`), a run-time error when an expression *built* a reference (`worker_flow.rs:3584-3604`), an opt-out comment `-- literal_args` (`common.rs:145-159`), and its own test suite (`backend/tests/untrusted_interpolation.rs`). Related: `CHANGELOG.md:5894` (GHSA-jwg4-v3cj-rvfm), `:5164` recursion bound, `:6797` arrays.
2. **Closed sets that must be edited in many places.** `ADD_NEW_LANG` occurs 51 times in 32 files ("for related places search: ADD_NEW_LANG", `scripts.rs:70`). Native trigger services come with a written checklist of 5 locations and ~10 edits (`backend/windmill-native-triggers/src/lib.rs:6-30`). `TriggerKind` is a closed enum of 16 (`backend/windmill-types/src/triggers.rs:10-27`).
3. **Hand-written deserializer for the enum**: `UntaggedFlowModuleValue`, one flat struct of ~35 `Option`s, then a match (`flows.rs:1407-1594`). Its list of expected variants omits `flowscript`; the `InputTransform` error message omits `ai` (`flows.rs:1043`).
4. **Storage leaks into the model**: `FlowScript`, `modules_node`, `default_node`, `try_node`, `catch_node` exist only so that code can be stored elsewhere; the API swaps `FlowScript` back to `RawScript` (`backend/windmill-common/src/flows.rs:145-178`), and `FlowExtras::capture/reattach` (`:116-125`) exists to keep unknown keys through the round trip.
5. **Untyped nesting**: `value: Box<RawValue>` (`flows.rs:752`) is re-parsed at each level; several partial structs re-read the same JSON (`:803-838`), `get_type()` compares strings (`:859-913`), depth/weight limits were added (`:304-336`). Default drift follows: `skip_failures` true for `ForLoop`, false for `While` (`:1282` vs `1301`); comment on `skip_failure` explains that the worker and this struct read absence differently (`:1100-1103`).
6. **Two owners of one schema** (`USER_FIELDS`, §3), enforced nowhere on the server.
7. **Overloaded text**: JSDoc `@param` text travels in `otyp`, which is also a `T | T[]` debouncing marker, so descriptions containing both `[` and `|` are skipped (`backend/parsers/windmill-parser-ts/src/lib.rs:528-550`); `otyp_inferred` was added to tell a guessed `"text"` from a declared one (`backend/parsers/windmill-parser/src/lib.rs:113-121`).
8. **Resource type drift**: 88 of 132 sampled scripts copy the type; `hub:17622` reads `pg_resource.ssl`, which its own declared type does not have; `hub:28430` ignores `sslmode`.
9. Vocabulary: `CONTEXT.md:7-22` now tells contributors to say "Step", although the type is `FlowModule`.

## 12. For Nebula

**Worth stealing**
1. Schema derived from the author's types at build/deploy time, with no author code run for the catalog (`json_schema.rs:5-16`), including tagged unions as the typed form of conditional fields (`backend/parsers/windmill-parser-ts/src/lib.rs:1463-1487`).
2. Tool schema = action schema minus filled inputs; approval/background on the tool wrapper (`backend/windmill-worker/src/ai/utils.rs:79-125`, `flows.rs:1110-1134`).
3. Orthogonal step settings owned by the engine, not by components (`flows.rs:748-796`).
4. Option loader whose dependencies are its declared parameters (`DynamicInput.svelte:195-223`).
5. Connection lease semantics: returned to the pool only after a proven clean finish, key includes security inputs, session reset; lazy token refresh with compare-and-swap (`pg_executor.rs:191-255, 1218-1293`; `oauth_refresh_oss.rs:31-39`).

**Must not copy**
1. References to secrets/connections encoded as strings inside parameter data (scar 1).
2. A closed enum of kinds plus per-kind tables, routes and checklists (scars 2, 3).
3. "Suspend" as a flag interpreted by the following step (§7).
4. A schema with two owners and UI-only conditions that delete data (`SchemaForm.svelte:252-257`, `json_schema.rs:83-102`).
5. Cursor and connection handling left to each author (33/34 triggers; `hub:28410:26`; `hub:17622`).
