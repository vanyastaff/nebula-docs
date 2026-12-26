# Competitor source findings for the Nebula component architecture

Collected 2026-12-25 by five parallel research agents in thread "Переоценить архитектуру Component".
Read from source (HEAD of default branches, 2026-12-25). How each agent got the code:

- n8n + Activepieces: raw.githubusercontent.com single files + `git ls-tree` on a sparse n8n clone. No Activepieces clone.
- Pipedream + Windmill: raw.githubusercontent.com single files (paths checked one by one). No clone.
- Temporal (sdk-core, sdk-go) + Restate (sdk-rust): shallow sparse clones in a cloud session's /tmp/comp (gone with that container). Restate server NOT read.
- Kestra (+ plugin-jdbc) + Dagster: raw.githubusercontent.com + `codeload … | tar tz` listings. No clone.
- Node-RED + Rust engines (Flow-Like, Windmill, Anything): shallow sparse clones in /tmp/comp (gone with that container).

Items marked UNVERIFIED were not confirmed in code. Paths are relative to each repo root.

---

## n8n (TS; component = class holding a big data descriptor)

- Contract: `packages/workflow/src/interfaces.ts` `INodeType { description: INodeTypeDescription; execute?; poll?; trigger?; webhook?; supplyData?; methods?{loadOptions,listSearch,credentialTest,resourceMapping}; webhookMethods? }`. One interface for every shape; which optional method exists decides the shape, checked only at runtime.
- Stored node: `INode { id, name, type, typeVersion: number, parameters, credentials?: INodeCredentials, webhookId?, retryOnFail, onError }`.
- Parameters: flat `properties: INodeProperties[]`, 23 `NodePropertyTypes`. Conditional fields `displayOptions.show/hide` on other params, `'@version'`, `'@tool'`. Dynamic options via named `methods.loadOptions`. Expressions are `={{…}}` strings; even `inputs` can be an expression (AgentV3). Declarative REST mode: `requestDefaults` + per-property `routing`. Runtime typing weak: `getNodeParameter(...)` returns `NodeParameterValueType | object`, casts everywhere; validation only with `validateType`.
- Credentials: `ICredentialType { name, extends?, properties, authenticate?, preAuthentication?, test?, supportedNodes?, restrictToSupportedNodes? }`. Node declares accepted types in `credentials: [{ name, required?, displayOptions? }]` — conditional on a parameter, e.g. `nodes-base/nodes/Slack/V2/SlackV2.node.ts` (`slackApi` when `authentication=accessToken`, `slackOAuth2Api` when `oAuth2`). Stored binding `node.credentials = { slackApi: { id, name } }` (separate from `parameters`, keyed by credential type). Runtime `this.getCredentials<T>(type)`; `core/.../node-execution-context.ts::_getCredentials` refuses a type the descriptor does not declare and evaluates its `displayOptions`. Result untyped. OAuth2 refresh in core `request-helpers/oauth.ts`.
- Resources: none first-class. Workaround `nodes-base/utils/connection-pool-manager.ts`: process-global singleton keyed by `sha1(JSON({credentials,nodeType,nodeVersion,…}))`, 5-min TTL. Used by `Postgres/transport/index.ts` (SSH tunnel inside). Comment: "Pools outlive the execution…".
- Dependencies between components: none. Postgres credential embeds SSH fields instead of referencing an SSH credential.
- Versioning: `workflow/src/versioned-node-type.ts` `nodeVersions: {[n: number]: INodeType}`; float keys (comment in `Postgres.node.ts`: "a `2.10` key is the number 2.1"). No parameter migration anywhere; behaviour forks with `if (nodeVersion >= 2.4)` inside node code; majors are separate V1/V2/V3 classes.
- Triggers: `poll()` + `polling: true` (`core/.../triggers-and-pollers.ts`), dedup in untyped `getWorkflowStaticData('node')`; `webhook()` + `webhookMethods.default.{checkExists,create,delete}` on activation; `trigger()` → `{ closeFunction, manualTriggerFunction }`.
- Long-running: `putExecutionToWait`, `executeWorkflow`, `EngineRequest`/`EngineResponse` continuation.
- AI sub-nodes: `NodeConnectionTypes` (`ai_languageModel`, `ai_tool`, `ai_memory`, …). Provider declares `outputs: [AiLanguageModel]` + `supplyData()`; consumer declares input ports `{type, required, maxConnections, filter}` and calls `getInputConnectionData(...)`: `Promise<unknown>` (`get-input-connection-data.ts`). `createNodeAsTool` wraps any node as a tool (`usableAsTool`).

## Activepieces (TS; component = value built by factories, piece = npm package)

- `packages/pieces/framework/src/lib/piece.ts` `createPiece({ displayName, auth, actions, triggers, minimumSupportedRelease, maximumSupportedRelease })`; name and version come from package.json. Actions/triggers via `createAction`/`createTrigger`, keyed by `name` within the piece. Control flow (LOOP, ROUTER, …) is an engine primitive, not a piece (`packages/core/execution/src/lib/flows/actions/action.ts`).
- Props: record of `Property.ShortText/Number/Dropdown/Json/DynamicProperties…`; `StaticPropsValue<Props>` types `ctx.propsValue` statically (`property/index.ts`). No `displayOptions`; conditional fields via `DynamicProperties({ refreshers, props: async … })`. Expressions `{{step_1.output.x}}` (`server/engine/src/lib/variables/props-resolver.ts`).
- Auth: ONE auth property per piece (`PieceAuth.SecretText|BasicAuth|CustomAuth|OAuth2|OIDC`, array of alternatives allowed). Action declares `auth: postgresAuth` for typing `ctx.auth`. Binding stored as template string `{{connections['<externalId>']}}` in `settings.input.auth` (`connection-token.ts`). Refresh server-side with a distributed lock (`app-connection-service.ts`). `ctx.connections.get(key)` untyped.
- Resources: none; `postgres/src/lib/actions/run-query.ts` opens and closes a client each run.
- Versioning: flow stores `pieceName` + `pieceVersion` (semver regex, `core/piece-types/src/lib/execution-contracts.ts`). Context API versions with adapters (`context/versioning.ts`). Stored data migrated CENTRALLY: `server/api/src/app/flows/flow-version/migrations/index.ts`, 28+ ordered `Migration { targetSchemaVersion, migrate(flowVersion) }`, several piece-specific (`migrate-v28-linkedin-piece-version.ts`). No per-piece prop migration hook.
- Triggers: `createTrigger({ type: POLLING|WEBHOOK|APP_WEBHOOK|MANUAL, onEnable, onDisable, run, test?, sampleData })` (`trigger/trigger.ts`); hook context typed per strategy; handshake strategies, `renewConfiguration` + `onRenew`; typed scoped store `ctx.store` (FLOW|PROJECT); `pollingHelper` with `DedupeStrategy.TIMEBASED|LAST_ITEM` (`pieces/common/src/lib/polling/index.ts`).
- Waits: `ActionContext` is BEGIN | RESUME union; `ctx.run.createWaitpoint`. AI: `aiMetadata {description, idempotent}`, `classification: READ|WRITE` per action.

## Pipedream (JS; component = module object; kinds app / action / source)

- `types/src/index.ts`: `key, version, type: "action"|"source", props, methods, hooks, additionalProps, run`; actions also `annotations {destructiveHint, idempotentHint, readOnlyHint, openWorldHint}`. Example `components/github/actions/create-issue/create-issue.mjs` (`key: "github-create-issue", version: "0.4.3"`). Key rules enforced only by CI (`scripts/findBadKeys.js`, `findDuplicateKeys.js`).
- Props: `UserProp.type` primitives + arrays, `options` (static or async with cursor paging, e.g. `github.app.mjs` `projectV2.options`), `secret`, `optional`. Reuse via app `propDefinitions` referenced as `propDefinition: [github, "repoFullname", (c) => ({…})]` (dependent dropdowns). `reloadProps` + `additionalProps()` for dynamic fields. No expressions in the component model. New `ai: "optimized"` static variants (`repoFullnameStatic`), separate `slack_v2` app.
- Auth: the app is a prop (`props: { github }`, `type: "app"`); code reads `this.$auth.*` (`slack_v2.app.mjs`). Auth definition, binding storage and refresh are not in the public repo (UNVERIFIED; platform-owned).
- Resources: none; clients rebuilt per call. `$.service.db` is a KV store.
- Dependencies: only code imports and `...common` spread mixins (`sources/common/common-webhook.mjs`, `common-polling.mjs`).
- Versioning: hand-bumped semver; no migrate hook in `types/src/index.ts`.
- Triggers: `$.interface.http` / `$.interface.timer`, `hooks { deploy, activate, deactivate }`, declarative `dedupe: "last"|"greatest"|"unique"` that by type requires `$emit(event, {id, summary, ts})`.
- Long-running: `$.flow.suspend/delay/rerun` returning resume/cancel URLs.

## Windmill (Rust backend; component = user script/flow, resources = typed JSON)

- Script identity: path + immutable content hash (`backend/windmill-types/src/scripts.rs` `ScriptHash(i64)`, `parent_hashes`, `ScriptKind`); flow step may pin `hash` (`FlowModuleValue::Script { path, hash: Option<ScriptHash>, input_transforms }`).
- Params inferred from function signature (`backend/parsers/windmill-parser/src/lib.rs` `enum Typ { …, Resource(String), DynSelect(String), … }`); a non-primitive type name becomes a resource type (py test `def main(resource: postgresql = "$res:g/all/resource")`). Frontend emits JSON Schema `format: "resource-<type>"` (`frontend/src/lib/infer.ts`). Step inputs `InputTransform { static | javascript | ai }` (`windmill-types/src/flows.rs`).
- Credentials = resources/variables; secret variables encrypted (Vault supported); OAuth via `account` row; refresh is lazy on read (`windmill-store/src/variables.rs` → `oauth_refresh_oss::_refresh_token`).
- Binding: argument value is the string `"$res:f/team/pg"`, substituted before execution (`windmill-worker/src/common.rs` `transform_json`). Resource values contain `$var:`, `$res:`, `$encrypted:` → recursive, bounded, cached, permission-checked resolution (`transform_json_value_tracked`, `MAX_RESOURCE_INTERPOLATION_DEPTH`, `refuse_self_reference`). Runtime-built references refused (`windmill-common/src/variables.rs:281-299`). Reference tracking: `missing_references`, linked vars, cascade delete, rename rewrite — found by SQL substring scans.
- Resources are typed JSON (`backend/windmill-store/src/resources.rs` `ResourceType {name, schema}`, `Resource {path, value, resource_type}`): no pool, no lifecycle. Value history append-only (`backend/tests/resource_versioning.rs`).
- No migration of stored arguments; renamed argument silently breaks flows.
- Triggers: generic `backend/windmill-trigger/src/handler.rs` `trait TriggerCrud { type Trigger; type TriggerConfig; const TABLE_NAME; SUPPORTS_SERVER_STATE; … }` + `listener.rs` `trait Listener: TriggerCrud { type Consumer; … consume() }`; DB lease with 15 s ping; http, websocket, kafka (EE), mqtt, nats, sqs, postgres (`PostgresConfig { postgres_resource_path, … }`), email; schedules `windmill-common/src/schedule.rs`.
- Steps: `FlowModule.suspend` (approval forms, timeouts), `sleep`, `retry`, `skip_if`, `cache_ttl`; `FlowModuleValue` = Script | Flow | Forloop | Whileloop | BranchOne | BranchAll | TryCatch | AIAgent.

## Temporal (Rust sdk-core + Go)

- Rust: `#[activities] impl MyActivities { #[activity] async fn echo(...) }` (`crates/sdk/src/activities.rs`); macro emits one marker struct per activity (`macros/src/activities_definitions.rs:343-364`). Identity trait `common-wasm/src/activity_definition.rs:13` `trait ActivityDefinition { type Input; type Output; fn name(&self) -> &str; }`; `ExecutableActivity { type Implementer; const REQUIRES_INSTANCE; }` (activities.rs:550). `#[activity_definitions]` declares external activities as typed stubs: contract separated from implementation. Workflows registered by type (`register_workflow::<W>()`, `sdk/src/lib.rs:526`).
- Go: reflection over struct methods (`internal/internal_worker.go:930`), names only; server never learns types.
- No JSON schema anywhere; `DataConverter { payload_converter, failure_converter, codec: PayloadCodec }` (`common-wasm/src/data_converters.rs:44,404`).
- Dependencies: fields of the struct the activities are methods on, registered as an instance (`register_activities(instance)` → `Arc`). No credential model at all.
- Versioning: workflow code `patched()`/`GetVersion` (`workflow_context.rs:2160`, `internal/workflow.go:2546`); deployments `WorkerDeploymentVersion{deployment_name, build_id}` + `VersioningBehavior {Pinned, AutoUpgrade}` (`common/src/worker.rs:15`). Activities have no versions.
- Options per call site: `ActivityOptions { timeouts, heartbeat_timeout, retry_policy, … }` (`workflow_context/options.rs:250`). Heartbeats with resume details. Interceptor chain around every activity (activities.rs:518).
- Kinds: separate traits + separate macros (Activity vs Workflow vs Nexus); local vs regular activity chosen at call site.

## Restate (Rust sdk-rust)

- `#[service]`/`#[object]`/`#[workflow]` on an impl block of a plain struct; all go to one `dispatch(ServiceType, ..)` (`macros/src/lib.rs`); name from struct ident or `name=` (`macros/src/struct_ast.rs:462`), docs from `///`.
- Catalog is data emitted by the macro: `trait Discoverable { fn discover() -> discovery::Service }`, `ServiceDefinition { discovery, dispatcher }` (`src/service.rs`); endpoint serves a manifest (`endpoint_manifest_schema.json`: services → handlers {name, ty, input, output, timeouts, retry, metadata map}). `ServiceOptions`/`HandlerOptions` override policy at bind time (`src/endpoint/builder.rs`).
- Schema from types: `trait PayloadMetadata { fn json_schema() }`, `impl<T: JsonSchema> PayloadMetadata for Json<T>` with `schemars` feature (`src/serde.rs:134,475`).
- Dependencies: struct fields (`struct RunExample(reqwest::Client)`, `examples/run.rs`), process lifetime. No credentials.
- Effects: `ctx.run(closure).name(..).retry_policy(..)` journaled (`src/context/run.rs`); idempotency key on request (`src/context/request.rs:107`); `TerminalError` = no retry.
- Kinds: handler kind inferred from the context parameter type; capabilities as sealed marker traits per context (`context/mod.rs:1319-1400`: `SealedCanReadState`, `SealedCanWriteState`, `SealedCanUsePromises`) + blanket impls. State untyped string keys (`ctx.get::<u64>("count")`).
- Versioning: by immutable deployment (server side, UNVERIFIED).

## Kestra (Java; component = class, identity = canonical class name)

- `model/src/main/java/io/kestra/core/models/Plugin.java` `getType() = getClass().getCanonicalName()`; `@Plugin(aliases[], beta, examples…)`; aliases keep renamed classes loadable (`core/.../plugins/DefaultPluginRegistry.java` ~239). Schema by reflection (`core/.../docs/JsonSchemaGenerator.java`: `$dynamic` for `Property<T>`, `$deprecated`, `$beta`).
- `core/.../models/property/Property.java`: raw Pebble expression or value, rendered lazily, cached; re-validated after each render (`RunContextProperty.as()` → `runContext.validate(task)`). Type errors in templates surface at run time.
- No credential object: `{{ secret('KEY') }}` (`core/.../runners/pebble/functions/SecretFunction.java`), namespace-scoped, masked via `SECRET_CONSUMER`.
- No resource concept: plugin-jdbc repeats url/user/password on every task and trigger via `JdbcConnectionInterface`; pooling removed, tombstone fields remain ("Deprecated, ignored. Connections are no longer pooled.", `AbstractJdbcBaseQuery.java` 47–63); URL param denylist in `PostgresConnectionInterface`.
- Versioning: `PluginVersioning` `version` field, but `isVersioningSupported()` returns false in OSS. No config migration: aliases + ignored `@Deprecated` fields forever.
- Kinds: shared abstract base per family (`Task`, `AbstractTrigger` with `when`, `stopAfter`, `allowConcurrent`) + capability interfaces (`RunnableTask<T>`, `FlowableTask`, `PollingTriggerInterface`, `RealtimeTriggerInterface` (Publisher stream), `Schedulable` with backfill, webhook `evaluate(WebhookContext)`); `PluginDeserializer(baseType)` rejects a type that is not of the expected base.

## Dagster (Python)

- No global type registry: `*Definition` objects collected in `Definitions(...)` (`_core/definitions/definitions_class.py`); resources keyed by string in `resources={...}`.
- `Config`/`ConfigurableResource` = Pydantic; schema inferred (`_config/pythonic_config/resource.py:221`).
- Secrets: `EnvVar(str)` stored as `{"env": name}` (`_config/field_utils.py:526,565`). No credential object, no refresh.
- Resources first-class with lifecycle `setup_for_execution` / `teardown_after_execution` / `yield_for_execution` (resource.py:448–470). Nested resources = resource-typed fields (`_is_annotated_as_resource_type`, line 835), split out by `separate_resource_params` and EXCLUDED from the config schema, resolved as a dependency graph; `configure_at_launch()` partials matched by object identity (line 1013).
- Ops/assets declare resources as function parameters typed as resources; binding key = parameter name (`op_decorator.py:104`).
- No config migration. Sensors: function + string cursor. Kinds: separate Definition classes, no shared base.

## Node-RED (JS)

- `runtime/lib/nodes/index.js:41` `registerType(nodeSet, type, constructor, opts)`; flat global map, duplicate type throws (`registry/lib/registry.js:435`). Versions only per npm module; no per-type version, no migration.
- Properties declared only in editor HTML `defaults` (e.g. `10-mqtt.html:842 broker: {type:"mqtt-broker", required:true}`); runtime never validates.
- Credentials per node instance, declared at registration (`10-mqtt.js:1265`), stored apart from the flow, encrypted aes-256-ctr (`runtime/lib/nodes/credentials.js:31,53`), never sent back to the editor (`'__PWRD__'` sentinel, line 445).
- Config nodes = shared connections: property typed `mqtt-broker` stores the config node id; `RED.nodes.getNode(n.broker)` (`10-mqtt.js:1278`); one instance shared, manual refcount `register`/`deregister` (lines 741, 754, 1437). Config node can reference config node (`tls: {type:"tls-config"}`, line 722). Start order by retry with "Circular config node dependency detected" after 100 tries (`flows/Flow.js:205-240`). Dependents found by scanning every property value for known ids (`flows/util.js:440, 650-680`).

## Rust engines

- Flow-Like (Rheosoph/flow-like, ~1k stars): one fat trait `core/runtime/src/flow/node.rs:933` `NodeLogic { get_node, run, drive, on_update, on_delete, inline }`; `Node` struct (`node.rs:173`) is both catalog definition and placed instance (`name`, `pins`, `effects`, `oauth_providers`, `required_oauth_scopes`, `version: Option<u32>`). Registration by `build.rs` text-scanning `#[register_node` (`catalog-build-helper/src/lib.rs:81-89`). Credentials are dataflow values: provider nodes output `GitHubProvider{access_token, base_url}` (`catalog/data/github/src/data/github/provider.rs`), consumers `ctx.evaluate_pin::<GitHubProvider>("provider")`; required OAuth scopes declared per node. Versioning = structural pin sync (`board/cleanup/sync_node_schema.rs`), not value migration. `NodeEffect`/`NodePermission` per node (`node.rs:38,97`).
- Anything (tryanything-ai/anything, 320 stars, counter-example): JSON schemas from files, string `match` dispatch (`processor/execute_task.rs:199-234`), accounts injected as global template context (`bundler/bundler.rs:224`), no declared dependencies.

---

## Cross-cutting observations (agents' conclusions, for the tournament to test)

1. No engine read has a per-component migration of stored parameters. n8n forks inside node code; Activepieces hand-writes central flow migrations; Kestra keeps tombstones; Windmill/Node-RED/Dagster have none. Nebula's `ActionUpgrade` (#1292) is already ahead.
2. No engine has an engine-managed long-lived Resource with credentials; n8n's global pool manager, Kestra's removed pooling and Node-RED's manual refcount show the need.
3. Dependencies stored as typed reference fields inside parameters: Node-RED (config node id), Windmill (`Typ::Resource` + `$res:`), Pipedream (app prop), Dagster (resource-typed fields, but split out of the config schema). Separate binding store: n8n (`node.credentials` keyed by type, conditional via `displayOptions`), Activepieces (one auth per piece, template string). Weaknesses on the field side: untyped ids found by value scanning (Node-RED), magic strings found by SQL scans (Windmill).
4. Kinds: shared base + capability interfaces (Kestra), one fat trait (n8n, Flow-Like; shape errors at runtime), separate traits (Temporal), kind inferred from context type with sealed capability traits (Restate).
5. Catalog as data emitted by macros next to the dispatcher (Restate `ServiceDefinition { discovery, dispatcher }`); contract type separate from implementation (Temporal `ActivityDefinition` stubs).
6. Trigger models: strategy discriminant with typed context per strategy (Activepieces), generic `TriggerCrud`/`Listener` traits with associated config types and DB lease (Windmill), declarative dedupe tied to mandatory emit id (Pipedream), polling/realtime/webhook/schedule interfaces (Kestra).
