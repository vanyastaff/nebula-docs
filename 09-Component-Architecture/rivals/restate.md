# Restate (Rust SDK) — component contract study

Source: `rival-sources/restate-sdk-rust`, github.com/restatedev/sdk-rust, commit `49bec3ce744dd6f846a32ed8e7308b413c086973` (2026-12-22), crate 0.14.0.
Scope: SDK only. The server/admin side (catalog UI, deployment revisions) lives in another repo and is marked UNVERIFIED where mentioned.

Why it matters for Nebula: it is the closest existing thing to "a Rust proc-macro that turns an ordinary impl block into a self-describing, statically linked component", **and they already redesigned it once** (trait → impl).

## 1. Unit of authoring
An inherent `impl` block with an attribute + per-method `#[handler]`. Kind is chosen by the attribute: `#[service]`, `#[object]` (keyed state, single writer), `#[workflow]` (run-once + interactions).

Smallest (6 lines), `examples/services/my_service.rs` / docs `src/lib.rs`:
```rust
struct MyService;
#[restate_sdk::service]
impl MyService {
    #[handler]
    async fn my_handler(&self, ctx: Context<'_>, greeting: String) -> Result<String, HandlerError> { Ok(format!("{greeting}!")) }
}
```
With a real dependency (32 lines): `examples/run.rs:4-32` — `struct RunExample(reqwest::Client)`, HTTP call inside `ctx.run(|| ..).name("get_ip")`. Biggest in-repo: `test-services/src/virtual_object_command_interpreter.rs` (424 lines).

**Macro output** (`macros/src/struct_generator.rs`, 655 lines) for one impl block:
1. user impl re-emitted verbatim minus `#[handler]` (`stripped_impl`, :80-92);
2. a hidden `RestateServe { service: Arc<Self> }` inside `const _` (:106-109) implementing the erased trait `Service { type Future; fn handle(&self, ContextInternal) -> Self::Future }` (`src/service.rs:8-13`) as a **`match ctx.handler_name()`** with one arm per handler,
   decoding input *inside the arm* (:147-171) and falling through to `unknown_handler`;
3. `Discoverable::discover() -> discovery::Service` — a plain-data manifest (:174-311);
4. `IntoServiceDefinition` = `(manifest, boxed dispatcher)` (`src/service.rs:29-41`) so `Endpoint::builder().bind(MyService)` takes the value directly;
5. two typed clients: `MyServiceClient` (from inside handlers) and `MyServiceIngressClient<E>` (from outside) (:313-655).

`ServiceDefinition { discovery, dispatcher }` is the key shape: **one data half + one behaviour half, produced together by the macro, both inspectable before running.**

Type inference used as contract: the *context type* decides handler mode — `SharedObjectContext` ⇒ `HandlerType::Shared`, checked against the attribute at compile time (`macros/src/struct_ast.rs:658-689`):
"context type `ObjectContext` does not match the `#[service]` service kind; expected Context" (`tests/ui/struct_wrong_context.stderr`).

Capabilities are **sealed marker traits per context**: `ContextReadState/WriteState/Promises` are blanket-implemented only for contexts marked `SealedCanReadState/WriteState/UsePromises` (`src/context/mod.rs:1111, 1175, 1215, 1319-1389`). Calling `ctx.set` in a shared handler does not compile.

## 2. Identity
- Service name = Rust type name, handler name = method name; override by `name = ".."` at either level (`struct_ast.rs:462, 649`). No version, no namespace, no aliases.
- Names validated at start-up by the generated manifest newtype: `ServiceName::try_from(..).expect("Service name valid")` (`struct_generator.rs:244, 290`) — a **panic** at runtime for something the macro could check.
- Rename at bind time: `ServiceOptions::name` replaces `discovery.name` (`src/discovery.rs:51-53`), but the generated clients still carry the macro-time literal (`struct_generator.rs:319, 366-376`) ⇒ in-process callers go to the old name. Two sources of truth.
- Duplicates: `svcs.insert(name, dispatcher)` **overwrites**, while `discovery_services.push(discovery)` **appends** (`src/endpoint/builder.rs:378-379`) — a duplicate bind yields two manifest entries and one dispatcher. No error. Two handlers with the same `name=` in one impl are not
  rejected by the macro either (no uniqueness check in `StructService::from_impl`, :466-489; second `match` arm becomes unreachable).

## 3. Parameters
- Exactly **zero or one** input after the context: "Restate handlers support at most one input argument" (`struct_ast.rs:611-629`). This is the opposite choice to Temporal (0..6) and avoids `MultiArgs`/overload explosions.
- Schema from types via `PayloadMetadata` (`src/serde.rs:134-155`): `json_schema() -> Option<Value>`, `input_metadata()` (accept content type, required), `output_metadata()`. Primitives built-in; `Json<T>` uses `schemars` **only with a cargo feature**:
  ```rust
  #[cfg(not(feature = "schemars"))]
  impl<T> PayloadMetadata for Json<T> { fn json_schema() -> Option<Value> { Some(json!({})) } }          // src/serde.rs:466-479
  #[cfg(feature = "schemars")]
  impl<T: schemars::JsonSchema> PayloadMetadata for Json<T> { .. Some(schemars::schema_for!(T).to_value()) }
  ```
  Feature off ⇒ the manifest says `{}` — "accepts anything", indistinguishable from "unknown". Feature on ⇒ **every** `Json<T>` in the crate graph must be `JsonSchema` (non-additive feature).
- Doc comments become data: `///` on impl/method → `documentation` in the manifest (`struct_ast.rs:375-400`, :473).
- Free-form `metadata(team = "payments", "owner.email" = "..")`, `String → String`, duplicate keys rejected at compile time (:193-245). "shown on the Admin API" (`endpoint_manifest_schema.json`).
- No expressions, conditional visibility, dynamic options, widgets, defaults-in-UI: not found (`rg 'widget|visib|option' endpoint_manifest_schema.json` — only `ingressPrivate`).

## 4. Dependencies
- Struct fields through `&self`: "Store dependencies (e.g. clients, config) as fields on the `struct` … shared (behind an Arc) … use interior mutability" (`src/lib.rs` crate docs). Enforced by error text (`struct_ast.rs:579-596`).
- Generic components are supported: `impl<G: Greeting> BoundedObject<G>` binds and discovers (`tests/struct_service.rs:168-206`) — dependency behind a trait, mock in tests.
- The manifest has **no dependency field**. The server never learns what a handler needs. Two of a kind = two fields; conditional = `Option`.
- Component-to-component dependency is a typed client created from the context: `ctx.object_client::<CounterClient>(key).add(1)` (`src/context/mod.rs:640-702`) — not declared in the manifest either.

## 5. Long-lived resources
Owned by `main()`. No start/stop hooks (not found: `on_start|shutdown|lifecycle|health` as author API in `src/service.rs`, `src/endpoint/`). `Endpoint` is `Arc<EndpointInner>` (`builder.rs:399-406`), dropped with the process. Rotation of a credential inside a client: user problem.
Conversely, invocation-side holding *is* modelled: `preemptable = false` "keeps this invocation's resources held while it waits" (`src/endpoint/builder.rs:262-274`).

## 6. Credentials
None. Only endpoint identity (`identity_key`, `builder.rs:383-387`) and a preview `JournalValueCodec` to encrypt journal values — which "disables payload non-determinism checks" (`builder.rs:389-396`).
The KMS example is 340 lines of user code (`examples/kms_codec/{main,codec}.rs`).

## 7. Kinds of nodes
| Need | Expression | Extra contract |
|---|---|---|
| stateless | `#[service]` + `Context` | – |
| stateful / keyed / single-writer | `#[object]` + `ObjectContext` / `SharedObjectContext` | key; mode from ctx type; `lazy_state` |
| run-once + human interaction | `#[workflow]`: `run` + shared handlers; `ctx.promise("x")` / `resolve_promise` (`test-services/src/block_and_wait_workflow.rs`, 40 lines) | exactly one non-shared handler; `workflow_completion_retention` |
| wait for outside world | `let (id, fut) = ctx.awakeable::<T>()`; external `POST /restate/awakeables/{id}/resolve` (`src/context/mod.rs:740-803`) | none — any handler can suspend |
| addressed signal | `ctx.signal::<T>("approval").await` + `ctx.invocation_handle(id).signal("approval").resolve(..)` (`examples/signals.rs:12-42`) | none |
| durable side effect | `ctx.run(|| async {..}).name(..).retry_policy(..)` (`src/context/run.rs:7-40`) | closure output must be `Serialize+Deserialize`; ctx unusable inside |
| timer / poll | `ctx.sleep`; poll = object that re-schedules itself with `send_after` + a state flag (`examples/cron.rs`, 87 lines) | hand-written start/stop/run |
| fan-out | `DurableFuturesUnordered`, `select!`; "Don't use tokio::join!… the handler fails" (`mod.rs:983-987`) | – |
| streaming output, webhook trigger, agent/tools, paged source | **not found** in this SDK | – |

Suspension is a *context capability*, not a component kind: any handler may wait, and the wait type is a normal typed future. The contract gains no members.

## 8. Versioning and migration
- Handler signature change = new input type; old payload fails decoding as a **terminal 400** "Cannot decode input payload" (`src/endpoint/context.rs:405-415`) — fail-fast, contrast with Temporal's retry loop. No upgrade hook.
- No component version anywhere in the manifest; versioning is per *deployment* registration (server side; the test helper posts `{uri, force, dry_run}`, `testcontainers/src/lib.rs:12-19`). Compatibility check of schemas on re-registration: UNVERIFIED (server repo).
- What *is* versioned well is the **manifest protocol**: content-type negotiation v2/v3/v4/v6 (`src/endpoint/mod.rs:40-43, 394-413`), min/max protocol version, and per-field policy: fields older servers can't honour → hard error `FieldRequiresMinimumVersion` when semantics matter (:466-575),
  or strip + warn when harmless (`preemptable`, :420-440: "This is harmless: those servers never preempt invocations anyway").

## 9. Registry & catalog
- `/discover` returns the manifest without running any handler: `services[] { name, ty, documentation, metadata, handlers[] { name, ty, input{jsonSchema,contentType,required}, output{jsonSchema,..}, timeouts, retention, retryPolicy*, ingressPrivate, preemptable } }` (`endpoint_manifest_schema.json`; Rust types **generated from that schema** at build time, `build.rs`, `src/discovery.rs:3-9`).
- So: catalog-from-types does work in Rust, with zero extra author code beyond `#[derive(JsonSchema)]`.
- Runtime registry: `HashMap<String, BoxedService>` (`builder.rs:334`); a handler lookup is a string `match` in generated code.

**Missing for a visual engine**: display name/icon/group, field-level UI hints, dynamic options, credential/resource slots, component version & parameter migration, outputs as ports/branches, trigger kinds, error taxonomy, examples. `metadata` is `String→String` and could only carry these untyped.

## 10. Testing
- Handler methods are plain methods, but their context has no public constructor/mocks: `ContextInternal` comes from the VM; not found: any `MockContext|TestContext` in `src/`. Testing a handler means `testcontainers` with a real Restate server (`testcontainers/src/lib.rs`, docker) — contrast with Temporal's `ActivityEnvironment`.
- Manifest is unit-testable: `<T as Discoverable>::discover()` (`tests/struct_service.rs:195-201`), macro diagnostics by trybuild (13 files in `tests/ui/`).

## 11. Scars
1. **The big one: trait-based API deprecated for impl-based.** Old: `#[service] trait Greeter { async fn greet(name: String) -> HandlerResult<String>; }` + `struct GreeterImpl; impl Greeter for GreeterImpl { async fn greet(&self, ctx: Context<'_>, ..) }` + `.serve()`.
   The trait signature the author wrote (no `&self`, no ctx) was not the signature they had to implement — macro inserted them (`macros/src/generator.rs:60-100`). Compare both in `tests/struct_service.rs:12-44` for the same service: struct + impl (12 non-blank lines, every signature once) versus trait + empty struct + impl (16 lines, every signature twice).
   Cost of the change: two full macro implementations kept alive — `ast.rs`+`generator.rs` (764 lines) and `struct_ast.rs`+`struct_generator.rs` (1406 lines) — and parity tests "struct-API discovery must match the trait-API discovery".
2. Proc macros cannot attach `#[deprecated]`, so they emit a reference to a fake deprecated const (`generator.rs:44-58`).
3. `bind_with_options` deprecated for `.options(..)` on the definition (`builder.rs:355-365`); options now exist in **three** places (attribute args, `ServiceOptions`, per-handler `HandlerOptions`), merged by ~95 lines of `if let Some` copied twice (`src/discovery.rs:50-146`).
4. String-keyed handler options: `.expect("Invalid handler name provided in the options")` panics in library code (`src/discovery.rs:93-99`).
5. `awakeable()` returns the id `"invalid"` on error — "TODO NOW this is REALLY BAD" (`src/endpoint/context.rs:847-857`): a sync API returning `(id, future)` had no place for the failure.
6. **Three ways to wait**: awakeables (anonymous id), promises (named, workflow only), signals (named, any invocation, newer) — overlapping concepts, all still public (`mod.rs:804, 882, 1187`).
7. Reserved names leak from generated code: handler `from_client` is forbidden, handler `handle` on a workflow becomes `_handle` in the client only (`struct_ast.rs:563-568`, `struct_generator.rs:514-523`).
8. Dropped/paused `ctx.run` still counts as executing and blocks eager suspension: `TODO(release_run)` (`context.rs:1094-1105`); cancellation waits for the closure: `TODO(run cancellation)` (:1117-1119).
9. Every domain error is retryable by default forever: `impl<E: Into<Box<dyn Error>>> From<E> for HandlerError` ⇒ `Retryable` (`src/errors.rs:67-71`; "By default, Restate does infinite retries", :4). Convenient `?`, dangerous default.
10. Context types are recognised by the **last path segment string** (`struct_ast.rs:660-677`), so aliases/re-exports break.

## 12. Steal / do not copy
Steal
1. `ServiceDefinition { data manifest, erased dispatcher }` from one macro on an inherent impl; `bind(value)` (`src/service.rs:29-51`).
2. JSON-Schema-first manifest with generated Rust types, docs from `///`, protocol negotiation with a per-field "error vs strip+warn" policy.
3. One input struct per handler; terminal error on undecodable input.
4. Capability-typed contexts through sealed marker traits; mode inferred from the context type and cross-checked by the macro with span-accurate errors.
5. Waiting as a typed future available to any handler, rather than a component kind.

Do not copy
1. Asking authors to write a trait whose signature differs from the one implemented (they have deprecated it).
2. Feature-gated schema that silently degrades to `{}`.
3. Overwrite/append split on duplicates; panicking name validation; bind-time rename that desynchronises clients.
4. Options as string-keyed overrides in three layers.
5. A handler context that cannot be constructed in a unit test.
