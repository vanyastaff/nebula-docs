# Trigger.dev — evidence notes

Repo `github.com/triggerdotdev/trigger.dev`, commit `33ff850594f22d5bb0303c45cc9a5be500c6e039` (2026-12-16), sparse checkout
(packages/{core,trigger-sdk,cli-v3,schema-to-json,slack,linear,plugins,build}, docs, internal-packages/{database,run-engine}, apps/webapp/app/{v3,routes}).
Read-only; nothing built or run. Short paths: `[core]` = `packages/core/src/v3`, `[sdk]` = `packages/trigger-sdk/src/v3`, `[cli]` = `packages/cli-v3/src`.
Real units read: `packages/linear` (agent channel connector), `packages/slack` (same contract, larger), `[sdk]/webhooks.ts` + `webhookWaiters.ts` (triggers and waits), `[sdk]/buffer.ts` (batch window), `chat.agent` options in `[sdk]/ai.ts`.

## 0. Shape in one paragraph
A task is a plain options object with an `id` and an async `run`. Calling `task({...})` has a side effect: it splits the object into **serialisable metadata** and **functions**, and puts both in a process-global catalog. At deploy time the CLI imports every task file in a separate *index worker*, reads the metadata list, converts schemas to JSON Schema and posts the result to the server. The server stores one row per task per deployed version. At run time the same import happens and the run is dispatched by `id`. There is no node, no credential type, and no parameter form.

## 1. Unit of authoring
- Small: ~8 lines, `{id, schema, run}`; example in `[sdk]/buffer.ts:70-85`. `createTask` `[sdk]/shared.ts:339-477`; `createSchemaTask` `:515-…`.
- One options type holds everything: `CommonTaskOptions` `[core]/types/tasks.ts:190-458`: `id :197`, `retry :223`, `queue :242`, `concurrency :260`, `machine :278`, `sandbox :320`, `maxDuration :341`, `ttl :364`, `run :371`, then 12 lifecycle members `:378-445`, then `jsonSchema :451`.
- `run: (payload, {ctx, init, signal}) => Promise<TOutput>` (`:371`). Payload is one typed value; dependencies are **not** in the signature.
- Big: `packages/linear/src/index.ts` 1379 lines, `packages/slack/src/index.ts` 1884 lines — each is one connector factory (`linear()` `:394-494`) returning an object with ~20 function members.

## 2. Identity
- `id` string, chosen by the author. "must be unique inside your project" doc at `[core]/types/tasks.ts:190-197`. No namespace, no per-task version. Reserved prefix check exists only for endpoints (`wh_`, `[sdk]/webhooks.ts:380-383`).
- Rename = a different task. DB keeps `TaskIdentifier {slug, firstSeenAt, isInLatestDeployment}` (`internal-packages/database/prisma/schema.prisma:4038-4060`), so an old id is only marked absent. No alias field found (`grep -n alias` in the task types and schema.prisma TaskIdentifier/BackgroundWorkerTask: nothing).
- Duplicates: maps overwrite silently, so a collision list was added beside them, and the indexer refuses to deploy: `[core]/resource-catalog/standardResourceCatalog.ts:159-183`, `[cli]/indexing/reportTaskIdCollisions.ts:9-27`. Queues and limits defined twice instead **warn and keep the first** (`:75-128`). Three policies in one file.

## 3. Parameters
- Schema source: any validator library. Runtime parse is duck-typed (`getSchemaParseFn`, `[core]/types/schemas.ts`: function+`assert` → ArkType, function → valibot/custom, `parseAsync` → zod, …); JSON Schema conversion is a second duck-typing pass (`packages/schema-to-json/src/index.ts`; yup `:156-162`, effect `:168-174`).
- Failure is silent twice: converters `catch { return undefined }`, and the indexer `catch { return task }` (`[cli]/entryPoints/dev-index-worker.ts:268-285`). The author is not told that the catalog has no schema.
- UI use: the dashboard shows the schema as JSON text and offers "AI generate payload"; the payload itself is typed in a JSON editor (`apps/webapp/app/routes/_app…test.tasks.$taskParam/route.tsx:753, 1073-1081`, `SchemaTabContent.tsx:44`). **No generated form.** If there is no schema, one is *inferred from recent run payloads* (`SchemaTabContent.tsx:56-58`).
- Dynamic options, conditional visibility, dependent fields, expressions: not found (`grep -rn "loadOptions\|displayOptions\|visibleIf\|dependsOn"` in `[core]`, `[sdk]`: no hits for these concepts). All of that is TypeScript in `run`.
- The nearest thing to an expression language is the **typed webhook filter string**, checked at compile time against the event type, evaluated on the server (`[sdk]/webhooks.ts:434-441, 462-473`), and key templates `{event.x || header.y}` (`:512-535`, compiled by `normalizeKeyString` `:570+`).

## 4. Dependencies
- **Not declared.** Docs tell authors to use a module-level singleton: `export const pool = new Pool({connectionString: process.env.DATABASE_URL, max: 1})` (`docs/database-connections.mdx:9-30`). The engine does not know that a task needs Postgres.
- The other documented way is middleware + `locals`: a typed key and a dynamic store.
```ts
const DbLocal = locals.create<Db>("db");
tasks.middleware("db", async ({ ctx, payload, next, task }) => {
  const db = locals.set(DbLocal, { ... }); await db.connect();
  await next();
  await db.disconnect(); });                      // docs/tasks/overview.mdx:226-254
```
- `locals.getOrThrow(key)` throws at run time "Local with id … not found" (`[core]/locals-api.ts`). Key identity is `Symbol.for(id)` (`[core]/locals/manager.ts:25-31`), so two libraries that both choose `"db"` share one slot.
- `middleware` receives `payload: unknown` for global hooks and runs for **every** task (`[core]/workers/taskExecutor.ts:332-343, 379-431`). If a middleware never calls `next()`, `run` is skipped and this function returns `undefined` where a run result is expected, with no check here (`:387-431`; by reading, not by running).
- Only one place declares dependencies as data: the experimental `sandbox` option lists granted env vars, scopes and allowed hosts, and fails closed (`[core]/schemas/executionPolicy.ts:18-23, 36-45, 53-66, 69-80`).

## 5. Long-lived resources
- Lifecycle owner: the author. The two docs pages give **contradictory** advice: `database-connections.mdx:52` — "Don't create a client inside `run()` or a lifecycle hook, which opens a new pool on every run"; `docs/tasks/overview.mdx:238-267` — create and connect it in global middleware, disconnect in `onWait`, reconnect in `onResume`.
- Suspension makes this harder: a wait may checkpoint the process, so sockets die while memory survives. Authors must add `pool.on("error")` and idle timeouts (`database-connections.mdx` "Release connections at a wait", "How suspend affects connections"; crash described at `:202`).
- `init`/`cleanup` were the first answer and are now deprecated for middleware/locals (`[core]/types/tasks.ts:376-385`); the migration doc shows 9 lines becoming ~20 (`docs/snippets/migrate-v4-using-ai.mdx`).
- `chat.local` is a third store: run-scoped, *serialised into subtasks* (`docs/ai-chat/chat-local.mdx:7-13`), so a pool must not go there.
- Sharing between tenants, eviction, health check, rotation: not found (`grep -rniE "rotat|invalidat|evict"` in non-test `[sdk]`: hits are about session/transcript caches, none about user resources).

## 6. Credentials
- Env vars per environment; n8n "Credentials" maps to "Environment variable secret" (`docs/migration-n8n.mdx:29`). No type, no schema, no test, no OAuth refresh.
- Connector tokens are `string | (event) => string | Promise<string>` (`packages/linear/src/index.ts:143, 276`). One connector serves many workspaces, so the resolver is keyed by the **event**. Slack calls the resolver again once after an auth error — the only rotation logic (`packages/slack/src/index.ts:1843-1849`).
- **Webhook signing secret is separate and typed as data**: `secretProvisioning: "provider" | "integrator" | "either"` (`[core]/schemas/webhookConfig.ts:14`), plus a `setupPrompt` for an agent that registers the endpoint. The author code never sees the secret.

## 7. Kinds of nodes
| Kind | How | Extra contract |
|---|---|---|
| Cron | `schedules.task({cron})`, `[sdk]/schedules/index.ts:23-66` | `ScheduledTaskPayload`, timezone, `window`, environments; metadata in manifest |
| Polling trigger | not found; a cron task + own state | — |
| Webhook | endpoint **definition** (URL, verifier, secret) separate from **subscriber** (filter + `onEvent`) `[sdk]/webhooks.ts:376-399, 462-506` | verifier as data, filter, headers |
| Wait: time/human | `wait.for/until`, `wait.createToken({timeout})` → `wait.forToken` `[sdk]/wait.ts:80, 308, 393+` | none on the task |
| Wait: webhook | `webhooks.waiter.create(endpoint,{match,filter,timeout})` `[sdk]/webhookWaiters.ts:77-126` | none; waiter id **is** the waitpoint id (`:34`) |
| Subtask | `triggerAndWait`, `batchTriggerAndWait` | none |
| Batch window | `buffer.task({buffer:{maxItems,maxDelay}})`: schema is per item, `run` gets an array `[sdk]/buffer.ts:87-140` | `ttl` forbidden (`:97-101`) |
| Paged | not found; a loop in `run` | — |
| Streaming | `streams.*` side channel `[sdk]/streams.ts:971` | none on the task |
| AI tool | `ai.toolExecute(task)` in AI SDK `tool()` `[sdk]/ai.ts:1032-1064` | description, schema |
| AI agent | `chat.agent` — 38 own options on top of task options, `[sdk]/ai.ts:8961-9726` | 12 `on*` hooks, storage, compaction, events, channels |
| Chat surface | `ChannelConnector` `[sdk]/ai.ts:7536+` | 29 members, 6 required |

**One wait primitive.** Every suspension is a row `Waitpoint {type: RUN|DATETIME|MANUAL|BATCH, status, completedAfter, output, outputIsError, idempotencyKey}` (`schema.prisma:1921-2009`). Child run, sleep, human token, webhook waiter and batch all resolve it; for a MANUAL waitpoint `completedAfter` doubles as the timeout (`:1951-1953`). The hook sees the same thing as a union: `TaskWait = duration | token | task | batch` (`[core]/lifecycleHooks/types.ts:49-66`).

**Webhook verifier as data.** Provider = `{header, field, signingTemplate:"v0:{timestamp}:{body}", timestamp, toleranceSeconds, idempotencyField, formPayload}` (`[core]/webhooks/index.ts:215-300`); handshake and reply codes are data too (Discord ping `[sdk]/webhooks.ts:167-181`; WhatsApp GET challenge `:282-300`; Notion secret capture). The server verifies without running author code. The limit is stated: asymmetric or URL+param signing is excluded "until the verifier gains those", and Zoom is filtered out because it needs a computed response (`webhooks.ts:339-340`).

**Connector contract grows by optional hooks.** `ChannelConnector` (`ai.ts:7536+`): `inbound, bind, seed, outbound, ack, send, renderInteraction, onInteraction, finalizeInteraction, cancelInteraction, stream, endInterruptedStream, download, received, toAction, lifecycle, react, progress, surface, onControl…`. Most say "Best effort: a throw is logged". Optional members depend on each other only in prose (`stream` needs `delivery:"stream"`; `endInterruptedStream` needs `opened(ref)`).

## 8. Versioning
- Version = whole deployment `YYYYMMDD.n`, and a run is locked to it at start; retries keep it, replay uses the latest (`docs/versioning.mdx`). DB: `TaskRun.lockedToVersionId` (`schema.prisma:1565-1566`), `BackgroundWorkerTask @@unique([workerId, slug])` (`:1112`).
- `triggerAndWait` children are locked to the parent version; `trigger` children take the latest (table in the same doc). This is the only "signature compatibility" rule: both sides come from one bundle.
- Signature change: not checked. A queued or delayed payload is parsed with whatever schema is current when it starts. Payload migration: not found (`grep -rni "migrat"` in `[core]/types`, `[sdk]/shared.ts`: nothing about payloads).
- No version-ifs per task because old code stays deployed. Cost: every old image must stay runnable; long agents need special handover fields in the manifest (`AgentConfig.versionSkew`, `turnHandover`, `[core]/schemas/resources.ts:20-27`).

## 9. Registry and catalog
- Metadata/functions split at the registration call:
```ts
const { fns, schema, ...metadata } = task;      // standardResourceCatalog.ts:139
this._taskMetadata.set(task.id, metadata);      // :182
this._taskFunctions.set(task.id, fns);          // :183
listTaskManifests() // "all the tasks, without the functions" :218-240
```
- Manifest = `BackgroundWorkerMetadata {tasks, prompts, webhookEndpoints, webhookSubscribers, queues, concurrencyLimits, machines, …}` (`[core]/schemas/resources.ts:98-118`), a zod schema shared by CLI and server.
- **Author code does run to build the catalog**: the index worker imports all files (`[cli]/indexing/registerResources.ts:5-43`), so top-level side effects and missing env vars break the deploy. It is a child process, not the server. The server and dashboard then only read rows.
- Ambient context: `setCurrentFileContext` before each import; with no context, registration **returns silently** (`standardResourceCatalog.ts:134-137`), and a sentinel `"<no-context>"` handles dynamic imports (`:33, 146-157`).

## 10. Testing
- `runInMockTaskContext` replaces 6+ global managers (locals, lifecycle, runtime, metadata, input/output streams) (`[core]/test/mock-task-context.ts:205-260`).
- `task()` returns an object without the run function (`[sdk]/shared.ts:351-430`), so a test must import a setup file first that installs a fake catalog and file context, or "tasks silently fail to register" (`[sdk]/test/setup-catalog.ts:4-16`).
- `mockChatAgent` (1331 lines) and `recordingChannelConnector` (366 lines) are good purpose-built harnesses. `runTranscriptStorageTests` is a **contract test suite exported to implementers** (`[sdk]/test/transcript-storage-tests.ts`).

## 11. Scars
- 57 `@deprecated` in `[core]` + `[sdk]`; 97 `any` uses in non-test `[sdk]`. Few TODO comments (8 in core/sdk/cli).
- `init` → middleware+locals; `cleanup` → middleware; `handleError` → `catchError`; `onStart` → `onStartAttempt`; `toolTask` → `ai.tool()` → `ai.toolExecute()` (three generations, `ai.ts:1032, 1082-1098`); queue `concurrencyLimit` → `concurrency` (`[core]/types/tasks.ts:475-480`).
- `[sdk]/ai.ts` is one file of 19086 lines.
- `triggerSource?: string` and `agentConfig` are internal fields on the public options (`types/tasks.ts:454-457`); the DB overloads one JSON column: "Shape depends on triggerSource" (`schema.prisma:1102-1104`), filled as agentConfig or buffer (`createBackgroundWorker.server.ts:716-720`).
- `// P2 seam (TYPE only)`, `// Reserved for 2c` left in public API (`webhooks.ts:586`, `ai.ts` above `ResolveChannelToken`).

## 12. Steal / do not copy
**Steal**
1. Split metadata from functions at registration; publish only the metadata, typed by one shared schema (`standardResourceCatalog.ts:139-183`, `schemas/resources.ts:98-118`).
2. One durable wait row for child run, timer, human, webhook and batch (`schema.prisma:1921-2009`).
3. Webhook endpoint definition separate from subscriber, with verification, handshake, response and secret origin as data (`webhooks.ts:376-506`, `webhookConfig.ts:14-22`, `core/v3/webhooks/index.ts:215+`).
4. Create the waiter **before** the side effect that causes the event, with an idempotency key so that a retry gets the same waiter (`webhookWaiters.ts:54-76`).
5. Ship contract tests for pluggable parts (`transcript-storage-tests.ts`).

**Do not copy**
1. Undeclared dependencies and `Symbol.for(id)` locals; the engine cannot show, check or share them (`docs/database-connections.mdx:9-52`, `locals/manager.ts:25-31`).
2. Registration by import side effect with an ambient file context and silent return (`standardResourceCatalog.ts:134-157`).
3. Silent loss of schema (`dev-index-worker.ts:268-285`).
4. A connector interface that grows by optional hooks with rules only in comments (`ai.ts:7536+`).
5. Different duplicate policies for each kind of resource (`standardResourceCatalog.ts:75-183`).

## Missing for a visual engine
Node catalog metadata (icon, group, docs link; only `description` exists); output schema (only `payloadSchema` is stored, `schema.prisma:1110`); parameter form hints, dynamic options and conditions; credential types, ownership and test; declared resource needs; saved parameters separate from payload, with migration; per-unit version; ports/branches; polling state contract; tenant isolation inside one process (a run gets its own process instead).
