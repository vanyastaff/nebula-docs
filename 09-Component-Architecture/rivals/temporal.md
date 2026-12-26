# Temporal (Rust SDK + Python SDK) — component contract study

Sources (all shallow clones in `rival-sources`):
- `[rs]` = `temporal-sdk-core`, github.com/temporalio/sdk-core (now self-titled `sdk-rust`), commit `043a5cda39fe9bf8188c0f7e4b842d01b7797044` (2026-12-23), SDK 1.4.0
- `[py]` = `temporal-sdk-python`, commit `93fc7628e7dffbc14f5e97157a7af50a7bada570` (2026-12-22)
- `[ai]` = `temporal-ai-integrations`, github.com/temporalio/ai-integrations, commit `f3f9f31bb19dc22484b2fc63aed2b27cde63af83` (2026-12-21). Studied because the SDK's own agent
  integrations were moved out to here (`[py] temporalio/contrib/openai_agents/README.md`); they are the biggest real "integrations" Temporal ships.

Temporal has no node catalog and no connector library, so "integration" = a class of activities + a plugin. That is the point of this study: what is
left of a component contract when there is no visual editor.

## 1. Unit of authoring
An activity is an **ordinary async method in an inherent impl block**; there is no trait to implement by hand.

Smallest real one (9 lines incl. macro), `[rs] crates/sdk/examples/hello_world/workflows.rs:28-36`:
```rust
pub struct GreetingActivities;
#[activities]
impl GreetingActivities {
    #[activity]
    pub async fn greet(_ctx: ActivityContext, name: String) -> Result<String, ActivityError> {
        Ok(format!("Hello, {}!", name))
    }
}
```
Larger: `[rs] crates/sdk/examples/saga/workflows.rs` (179 lines, 6 activities + generic saga helper). Realistic big one: `[ai] python/openai_agents/src/temporalio/openai_agents/`
— `_invoke_model_activity.py` 662 lines, `_mcp.py` 1146, plugin `_temporal_openai_agents.py` 826.

**What the macro emits** (`[rs] crates/macros/src/activities_definitions.rs`), i.e. how a typed method becomes a value and then an erased entry:
1. original method renamed to `__greet` (:330-331);
2. a zero-sized marker struct `greeting_activities::Greet` and `const greet: greeting_activities::Greet` with the *original method name* on the type (:361-365),
   so `GreetingActivities::greet` is a **typed value** usable as `ctx.execute_activity(GreetingActivities::greet, input, opts)`;
3. `impl ActivityDefinition for Greet { type Input; type Output; fn name(&self) }` (:581-590) — caller-side contract;
4. `impl ExecutableActivity for Greet { type Implementer; const REQUIRES_INSTANCE; fn execute(Option<Arc<Implementer>>, ctx, Input) -> BoxFuture }` (:655-677) — worker-side contract;
5. `impl ActivityImplementer for GreetingActivities { fn register_all(self: Arc<Self>, defs) }` (:706-715) — one call registers every method.
Non-async methods are auto-moved to `spawn_blocking` (:645-652).

**Erasure** (`[rs] crates/sdk/src/activities.rs`):
```rust
pub(crate) type ActivityInvocation = Arc<dyn Fn(Vec<Payload>, DataConverter, ActivityContext,
        Vec<Arc<dyn ActivityInboundInterceptor>>) -> ExecuteActivityOutput<'static> + Send + Sync>;   // :511-520
pub struct ActivityDefinitions { activities: HashMap<String, ActivityInvocation> }                   // :567-569
```
`register_activity::<AD>(instance)` (:584-619) closes over `Arc<Implementer>` + the concrete `AD`, and decodes `Vec<Payload> -> AD::Input` *inside* the closure.
The registry entry is a bare closure: after registration **nothing but the name survives** (no input type, no doc, no schema).

The definition/implementation split is explicit: `#[activity_definitions]` declares signatures whose body must be literally `unimplemented!()`
(`[rs] crates/macros/src/activities_definitions.rs:137-156`), and `#[activity(definition = path)]` on the impl generates a zero-cost compile-time type-equality check
(:551-579; error text in `crates/sdk-core/tests/activities_trybuild/mismatched_definition_fail.stderr`).

## 2. Identity
- Rust default name = `"{ImplType}::{method}"`, only the **last path segment** of the type (`activities_definitions.rs:548`, `macro_utils.rs:49-56`). Override `#[activity(name = expr)]`.
  Renaming the Rust struct therefore silently renames the wire identity; there is no alias list. (Not found: `alias|former_name|renamed_from` in `crates/macros`, `crates/sdk`.)
- Python default = function `__name__` (`[py] temporalio/activity.py:80-…`, `_Definition.name` :591-593); `None` name = catch-all "dynamic" activity that receives `Sequence[RawValue]` (:668-680).
- Version is **not** part of identity. Namespace/task queue is a routing scope, not a component namespace.
- Duplicate detection is inconsistent in Rust: workflows error (`[rs] crates/sdk/src/workflow_registry.rs:155-157`, `DuplicateWorkflowType`), Nexus services/operations error
  (`nexus.rs:446-451`, :854-856), but **activities silently overwrite** — `self.activities.insert(...)` with no check, returning `&mut Self` not `Result` (`activities.rs:584-619`);
  same for plugin merge, `self.activities.extend(...)` (:573-575). Python does check: `More than one activity named …` (`[py] temporalio/worker/_activity.py:92-93`).
- Unknown name at runtime: a retryable task failure listing available names (`[rs] crates/sdk/src/lib.rs:1097-1108`, :2041-2044). So "component missing" is discovered on dispatch, not on deploy.

## 3. Parameters
- Schema source = Rust types only: `type Input: TemporalDeserializable + TemporalSerializable + 'static` (`[rs] crates/common-wasm/src/activity_definition.rs:13-21`). **No JSON Schema**:
  `rg -i 'JsonSchema|schemars|json_schema'` over `crates/{sdk,macros,common-wasm,workflow}` and `[py] temporalio/` (minus generated protos) = 0 hits.
- 0..6 positional parameters after the context, hard cap in the macro (:236-241) and hand-expanded wrappers `MultiArgs2..6` (`common-wasm/src/data_converters.rs:1051-1055`).
- No expressions, no conditional visibility, no dynamic options: the caller is code, so inputs are always concrete values at schedule time.
- Decode failure is a normal (retryable) activity failure: `pc.from_payloads(&ctx, payloads)?` (`activities.rs:601`), so a signature mismatch loops under the retry policy instead of failing fast.
- Python on arity mismatch **silently drops all type hints** and passes raw dicts into the function (`[py] temporalio/worker/_activity.py:635-643`):
  ```python
  # Otherwise, we only use arg type hints if they match the input count.
  elif arg_types is not None and len(arg_types) != len(start.input):
      arg_types = None
  ```

## 4. Dependencies
- Rust: constructor injection through the implementer struct. `self: Arc<Self>` is the *only* allowed receiver (`activities_definitions.rs:106-116`: "must use `self: Arc<Self>` as the receiver").
  Real use: `struct AsyncActivities { info_tx: mpsc::Sender<..> }` … `register_activities(AsyncActivities { info_tx })` (`[rs] crates/sdk-core/tests/integ_tests/async_activity_client_tests.rs:54-92`).
- Python: bound methods — "register it from an instance of the class" (`[py] temporalio/worker/_activity.py:101-110` warns if you passed the class method). Real use: `ModelActivity.__init__(model_provider, …)`
  (`[ai] …/_invoke_model_activity.py:485-499`).
- The engine **does not know** a dependency exists: no declaration, no slot, nothing in history or registry. "Two of the same kind" = two struct fields. "Conditional" = `Option` field or an `if` in the body.
  A pool that failed to build is a `main()` error before the worker starts, which is a benefit of constructor injection.
- One activity always runs with *the worker's* dependency: there is no per-call/per-tenant selection. Per-tenant selection has to be smuggled in as an argument — see §5.
- Workflows may receive deps only via `register_workflow_with_factory`, documented "**This can easily cause nondeterminism**" (`[rs] crates/sdk/src/lib.rs:535-565`).

## 5. Long-lived resources — where it hurts
No SDK concept. The lifecycle owner is `main()` or, in Python, a plugin's `run_context` async context manager wrapped round the worker (`[py] temporalio/plugin.py:57,238-246`). Rust `SimplePlugin` has no `run_context`
(`[rs] crates/sdk/src/plugins.rs:215-241`), only an experimental `WorkerInterceptor::run_worker`.

The `[ai]` repo shows them re-inventing a resource manager three times:
1. **Per-call connect** — `StatelessMCPServerProvider`: every activity does `connect(); op(); cleanup()` (`_mcp.py:294-341`). Deprecated in 1.0.0 (:217-222).
2. **A resource disguised as an activity** — `StatefulMCPServerProvider`: a long-running `-server-session` activity opens the connection and **starts a nested `Worker` on a private task queue** named
   `{name}-stateful@{run_id}` so later activities land on the process that owns the connection (`_mcp.py:1057-1146`, worker at :1124-1138). Needed ~150 lines of heartbeat-ordering code
   (`_SessionHeartbeats` :458-623) to tell whether a lost attempt had opened a session. README:673 "Temporal cannot recreate a stateful server's session on another worker". Deprecated (:954-960).
3. **A real pool** — `[ai] python/mcp/src/temporalio/mcp/_pool.py` (296 lines): ref-counted `_ConnectionRecord` with `acquire/release`, idle timer, `retire()` (do not hand out again, but close only when the last user releases),
   distinguishing transport death from application errors (:15-20, :200-209), and generation-safe close (:272-296).
   And the multi-tenant lesson, `[ai] python/openai_agents/README.md:613-621`: a call with a factory argument gets **no caching**, because
   "Caching by only the registered name could otherwise reuse one tenant's endpoint or authorization for another tenant; caching by the argument itself is unsafe because arguments may be unhashable, high-cardinality,
   or refer to configuration that changes worker-side."
Credential rotation → invalidation: not found for user resources (searched `rotat|invalidat|refresh` in `[ai] python/mcp/src` and `python/openai_agents/src`, only one unrelated comment). For the Temporal client itself: `client.api_key = new` setter (`[py] temporalio/client/_client.py:421-430`).

## 6. Credentials
None as a concept. Worse: anything passed as an argument is written to history, so secrets cannot be parameters. The workaround is a *string-typed secret reference* resolved on the worker:
`temporal_worker_env_ref("X")` -> `"temporal.worker_env_ref:{X}"`, substituted by regex inside whitelisted fields, gated by an allow-list `resolvable_worker_env_vars`
(`[ai] …/_temporal_worker_env_ref.py:13-15, 57-120`). A name not allowed is *left as the literal ref string* (:106-109); allowed but unset becomes `""` (:78-79). README:619 "The argument is recorded in workflow history, so it must be a non-secret stable identifier. Resolve secrets inside the factory."

## 7. Kinds of nodes
| Need | How expressed | Extra contract members |
|---|---|---|
| stateless action | `#[activity]` | none |
| local (inline, no queue) | same activity, different call: `execute_local_activity` (`[rs] workflow/src/workflow_context.rs`) | caller-side only |
| long-running / resumable | heartbeat details: `ctx.heartbeat_details().deserialize::<T>()`, `ctx.record_heartbeat(x)` (`[rs] examples/activity_heartbeating/workflows.rs:16-31`) | an *untyped* checkpoint; type is not on the trait |
| remote completion ("done elsewhere") | `return Err(ActivityError::WillCompleteAsync)` + complete by task token / id from any client (`activity_definition.rs:56-58`, `client/src/lib.rs:1393-1404`) | **an error variant** used as control flow; Python raises a `BaseException` (`[py] activity.py:492-500`) |
| wait / human / signal | only in workflows: `#[signal]`, `#[query]`, `#[update]` + `#[update_validator]`, `ctx.wait_condition(|s| ..)` (`[rs] examples/message_passing/workflows.rs:12-47`, 48 lines) | separate macro + 5 method roles |
| sync-or-async remote op | Nexus: `enum TemporalOperationResult<T> { Sync(T), Async(TemporalOperationToken<T>) }` (`[rs] sdk/src/nexus.rs:97-104`) + token-based `cancel` | typed token + cancel handler. Python cancel dispatches on token type WORKFLOW / UPDATE_WORKFLOW / ACTIVITY (`[py] nexus/_operation_handlers.py` `TemporalOperationHandler.cancel`) |
| streaming | experimental contrib: signals publish, updates long-poll (`[py] contrib/workflow_streams/README.md`); model activity has a second twin activity `invoke_model_activity_streaming` (`[ai] _invoke_model_activity.py:528`) | duplicate activity |
| batch/paged, loops, branches, sub-workflow | plain code / `child_workflow` / `continue_as_new` | n/a |
| poll trigger, webhook trigger, stream trigger | **not found**; server-side Schedules start workflows by name | n/a |
| agent tools | `activity_as_tool(fn)` derives a JSON schema from the Python signature + docstring *at the call site* (`[ai] …/workflow.py:251-440`) | the only place a schema exists |

The Nexus enum is the cleanest single idea here: one handler contract that covers instant and remote-completed work, with the token opaque but typed by output (`PhantomData<fn() -> T>`, :109-114).

## 8. Versioning and migration
- No side-by-side versions of an activity, no parameter migration. The convention is a new name; they do it themselves: `call-tool` / `call-tool-v2`, `get-prompt` / `get-prompt-v2` with
  `call_tool_deprecated` still registered (`[ai] _mcp.py:1028-1052`).
- Workflows: `if ctx.patched("id") {new} else {old}`, later `deprecate_patch` (`[rs] workflow_context.rs:2155-2243`) — branch per change in author code; plus experimental `patch_activation_callback` for rolling deploys (`sdk/src/lib.rs:345-360`).
- Whole-worker versioning: `WorkerDeploymentVersion { deployment_name, build_id }` with Pinned / AutoUpgrade / OneTime (`common-wasm/src/versioning_override.rs:13-25`). Default build id = CRC32 of the running executable (`common/src/worker.rs:150-176`) —
  nice free property of static linking: *the binary is the version*.
- Counts: `patched(` in `[ai]` openai_agents src: 2. Version compare chains `if version >=`: not applicable.

## 9. Registry & catalog
- Registry is a `HashMap<String, closure>`; task types to poll are derived from what is registered (`[rs] CHANGELOG.md:554-556`: separate configuration was removed because "mismatched poll loops" hung shutdown).
- Closest thing to a descriptor: `WorkflowDefinitionDescriptor { workflow_type, has_init, init_takes_input, signals: Vec<String>, queries, updates }` (`workflow/src/runtime/types.rs:30-45`) — names only. It exists because the WASM host must
  list workflows without running them (`sdk/wit/guest.wit: list-workflows`). In that WIT the real payloads are `type workflow-command = list<u8>` (`sdk/wit/types.wit`) — a typed envelope over opaque protobuf bytes.
- UI metadata: `__temporal_workflow_metadata` query returns type/description/signals, but only by **running** the workflow (`protos/.../sdk/v1/workflow_metadata.proto:12-34`).

**Missing for a visual engine** (all verified absent by the searches above): input/output schema, display name/description/icon/group per activity, field order/widgets/conditional visibility, dynamic options, credential & resource slots,
component version + migration, trigger kinds, side-effect/idempotency class, output samples, a way to list components without linking the worker.

## 10. Testing
Very good for one component. `ActivityEnvironment::builder().register_activities(X{fake}).build().run(X::greet, input)` keeps input/output typed, no serialization, no server
(`[rs] crates/sdk/src/testing.rs:1-43, 281-377`); can preset `heartbeat_details`, observe `on_heartbeat`, `cancel()`. Missing instance is an explicit `MissingImplementer` error. Compile-fail tests for the macro via trybuild
(`crates/sdk-core/tests/activities_trybuild/`). Whole-workflow: `WorkflowEnvironment::start_local` downloads a dev server.

## 11. Scars
1. **Arity × form explosion.** `[py] temporalio/workflow/_activities.py`: 2127 lines, **76 `@overload`s** for `{start,execute} × {fn, class, method} × {remote, local} × arity`. Multi-positional args is the cause; the Rust SDK repeated it with `MultiArgs2..6`.
2. **"Untyped" escape hatches sit next to the typed path.** `UntypedActivity`/`RawValue` (`activity_definition.rs:23-43`); interceptors carry `Box<dyn Any>` and must match on the name string then `args_ref::<GreetingRequest>()`
   (`examples/activity_interceptor/worker.rs:24-31`); returning a wrong type is only a runtime error "returned arguments with wrong concrete type" (`activities.rs:646-655`).
3. **Static methods still need an instance.** `execute(receiver: Option<Arc<..>>)` + generated `receiver.unwrap()` (`activities_definitions.rs:603-626`), and a removed marker trait: "redundant `HasOnlyStaticMethods` marker trait has been removed" (`CHANGELOG.md:485-486`).
4. **Macro attribute that lied**: `#[workflow(name=…)]` was accepted and ignored; now a compile error (`CHANGELOG.md:598-599`, `macros/src/lib.rs:96-106`).
5. `ActivityDefinition::name()` had to change from associated `fn() -> &'static str` to `&self -> &str` so runtime-named (untyped/external) activities could implement the trait (`CHANGELOG.md:602-603`) — **a static-name trait does not survive dynamic components**.
6. Registration moved from `Worker` to `WorkerOptions` (CHANGELOG:531-532): the set must be frozen before the runtime exists.
7. ~15 breaking changes were just "X is now `#[non_exhaustive]`, use the builder" (`CHANGELOG.md:493-525`) — option structs exposed as literals before 1.0.
8. Plugin double-application trap: "Do not also register the plugin on `WorkerOptions`, or its worker configuration will be applied twice" (`plugins.rs:60-62`); plugin order decides who overwrites whom, all fields are `&mut WorkerOptions` (:25-47).
9. Macro type detection is by last path segment text (`== "ActivityContext"`, `activities_definitions.rs:208-214`), so a type alias for the context breaks with "must have an ActivityContext parameter".

## 12. Steal / do not copy
Steal
1. Marker value per handler with associated `Input/Output` (`Type::method` is a typed value *and* the registry key) — macro steps 2-4.
2. Constructor injection on a shared `Arc<Self>` group with one `register_all` — trivial tests (§10), many small actions on one client.
3. `Sync(T) | Async(Token<T>)` result + token-based cancel as one contract for immediate and remote completion (`nexus.rs:97-114`).
4. Definition/impl split with compile-time type equality (`activity_definitions`, :551-579).
5. Pool semantics worked out in `_pool.py`: retire vs close, error classification, never cache by name alone across tenants.

Do not copy
1. Registry entry that forgets types, docs and schema — no catalog can be rebuilt afterwards (`activities.rs:511-569`).
2. Silent overwrite on duplicate names (`activities.rs:590`), identity defaulting to a Rust type name (`:548`).
3. Dependencies invisible to the engine; secrets then become magic strings (`_temporal_worker_env_ref.py`) and connections become fake activities (`_mcp.py:1057-1146`).
4. Positional multi-args (76 overloads; type hints dropped on arity mismatch).
5. Suspension expressed as an error variant (`WillCompleteAsync`).
