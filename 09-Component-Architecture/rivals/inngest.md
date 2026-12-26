# Inngest — evidence notes

Repo `github.com/inngest/inngest-js`, commit `7f6f22ea67918a406055fb770243802986783ae0` (2026-12-23), SDK version 4.28.1 (`packages/inngest/package.json:3`). Sparse checkout: `packages/*`, `examples`.
Read-only; nothing built or run. `[c]` = `packages/inngest/src/components`, `[s]` = `packages/inngest/src`.
The engine ("executor") is a separate Go repo and was **not** read; statements about it come from SDK comments and `.md` files in this repo.
AgentKit: **not in this repo** (`grep -rln "agent-kit|AgentKit"` over ts/md/package.json: 0 hits). A newer agent layer lives in `[s]/experimental/agents` (~23k non-test lines) and `[c]/sandbox`.
Real units read: `middleware-encryption` (454 lines), `middleware-sentry` (384), MCP-server-as-tools (`[c]/sandbox/mcp.ts`, `mcpClient.ts`), `examples/step-ai/anthropic-claude-pdf-processing`, DI use case test.

## 0. Shape in one paragraph
`client.createFunction(opts, handler)` makes an `InngestFunction{opts, fn}`. `serve({functions})` or `connect()` builds an id → entry map and sends each function's **config as data** to the server. The server owns queues, triggers, waits and state. It calls the app over HTTP/WebSocket; the handler is replayed, and each `step.*` call becomes an **op** (`{id, op, name, opts}`) that is either memoised, run locally, or handed to the server.

## 1. Unit of authoring
- Small: 4–6 lines, `createFunction({id, triggers:[{event}]}, async ({event, step}) => …)`; `examples/step-ai/anthropic-claude-pdf-processing/index.ts:9-46` is a whole AI function.
- Contract: `InngestFunction.Options` `[c]/InngestFunction.ts:442-806`: `triggers, id, name, description, metadata, concurrency, batchEvents, idempotency, rateLimit, throttle, debounce, priority, timeouts, singleton, cancelOn, retries, onFailure, middleware, checkpointing`. Flow control is declared as data, with CEL strings for keys.
- Steps have no definition of their own: a step is a call site with a string id.
- `metadata?: Record<string, unknown>` "stored with the function and returned wherever the function is listed" (`:470-474`): an open slot for UI data.

## 2. Identity
- `id` string; the doc says "should not change between deployments" (`InngestFunction.ts:449-457`). Global id = `<app id>-<fn id>` (`:109-120`). No namespaces beyond app, no per-function version. App has an optional `appVersion` in the sync body (`[c]/InngestCommHandler.ts:2456`).
- Derived ids: `onFailure` becomes a second function `<id>-failure` (`InngestFunction.ts:56, 248-275`), so a user function named `x-failure` can clash.
- Duplicates are a hard error at construction: `Duplicate function ID "${id}"…` (`InngestCommHandler.ts:545-551`). Functions supplied by middleware are instead silently skipped when the app already has that id (`:325-342`).
- Step identity = hash of the step id, plus an index when it repeats (`middleware.ts` `StepInfo.hashedId`). Renaming a step in a running function is only noticed as `StepNotFound`, "likely indicative that a step was renamed or removed" (`[s]/types.ts:276-283`).

## 3. Parameters
- Input = event `data`, typed by `eventType(name, {schema})` with any Standard Schema (`[c]/triggers/triggers.ts:118-215, 292-312`), or `invoke(schema)` for direct calls (`:342-349`).
- Transforms are rejected **at compile time** with a readable type error, because input and output types must match (`:259-277`). Good trick for "schema must be publishable".
- Validation runs at the start of a run (`[c]/execution/engine.ts:2033, 2157-2195`); a failure is non-retriable.
- **The schema never leaves the process.** `functionConfigSchema` has no schema field (`[s]/types.ts:1820-1935`); triggers are only `{event, expression}`. The server and its UI cannot draw a form. Search `json-?schema|toJSONSchema` in `[s]`: hits only in the experimental sandbox/agent code.
- Dynamic options, conditional visibility, dependent fields: not found (`loadOptions|displayOptions|visibleIf`: 0 hits).
- Expressions: CEL strings over `event` / `async`, untyped, checked by the server (`if`, `key`, `cancelOn.match` → `event.${match} == async.${match}`, `InngestFunction.ts:236-240`). Building CEL by string interpolation forced an id deny-list in deferred functions (`[c]/DeferredFunction.ts`, `idDenyRegex` `:27`, check at `:118`).

## 4. Dependencies
- One official way, a middleware that merges an object into `ctx`:
```ts
export const dependencyInjectionMiddleware = (ctx) => { class … {
    transformFunctionInput(arg) { return { ...arg, ctx: { ...arg.ctx, ...ctx } }; } } }
                                                // [s]/middleware/dependencyInjection.ts:8-33
new Inngest({ middleware: [dependencyInjectionMiddleware({ prisma })] })   // CHANGELOG.md:1590-1602
```
- Strength: `prisma` is then typed in every handler (test `[s]/test/integration/middleware/useCases/dependencyInjection.test.ts:63-72`), with no global lookup.
- Weakness: client-wide, so every function gets everything; it is an already-built value; the user object is spread last, so a key called `event` or `step` replaces the engine's own (`:23-24`). Order matters and only at run time: a middleware placed before DI sees `undefined` (same test, last lines).
- The registry and server do not know what a function uses. Not declared, not visible, not checked.

## 5. Long-lived resources
- Lifecycle: none in the contract. The value is created at module scope. No `init/close/health` hook on `BaseMiddleware` (`[c]/middleware/middleware.ts:304-582`; the hooks are run, step, request and send-event).
- One real pooled resource exists inside the SDK and shows what is needed — the MCP session cache:
  - `const sessions = new Map<string, Promise<Session>>()`, key = `sha256(url + sorted auth headers)` (`[c]/sandbox/mcpClient.ts:157, 433-435`), so two tenants never share a session, and a rotated token gives a new session automatically. No eviction of old entries was found in the file.
  - A failed connect is removed from the cache only if it is still the current one (`:528-533`).
  - A dropped session (404) is recreated once, "Nothing ran, so start a new one" (`:446-452`); 401 re-reads auth and resends once, "The server refused before running anything, so sending again is safe" (`:380-399`).

## 6. Credentials
- Core: env vars and constructor options. No types, no store, no test.
- `step.ai.infer` ships the provider key to the server inside the op: `auth_key: modelCopy.authKey` (`[c]/InngestStepTools.ts:1040-1052`; the key comes from `options.apiKey || process.env`, `packages/ai/src/models/anthropic.ts:15`). Durable op payload = secret in the engine.
- The newer code fixes exactly that with a **reference type**: `Secret` holds only a label; the source sits in a `WeakMap`; `toString`/`toJSON` give `[secret LABEL]`; `value()` must be called inside the step (`[c]/sandbox/secret.ts:16-56`). Results and errors are scanned and redacted, including the JSON-escaped form (`mcpClient.ts:400-417`).
- Per-user OAuth for a tool: the call throws `McpAuthorizationRequired`, and the run then waits for the person to sign in (`mcp.ts:588-590`).

## 7. Kinds of nodes
| Kind | How | Extra contract |
|---|---|---|
| Event / cron | `triggers: [{event, if}, {cron, jitter}]` | union type `InngestFunction.ts:423-431` |
| Poll trigger | not found; cron + own state (or `tick`, below) | — |
| Webhook | not an SDK concept here; server maps it to an event | — |
| Sleep / wait | ops `Sleep`, `WaitForEvent{event, if, timeout}`, `WaitForSignal{signal, timeout, conflict}` (`InngestStepTools.ts:789-815, 921-1000, 1088-1160`) | none; returns `null` on timeout |
| Human | `waitForEvent`/`waitForSignal`; agents: `thread.ask()` | — |
| Sub-workflow | `invoke(function | referenceFunction)` (`:1168-1265`) | typed reference `{appId, functionId, schemas}` without importing code (`[c]/InngestFunctionReference.ts:54-87`) |
| Batch | `batchEvents{maxSize, timeout, key, if}`; handler gets `events[]` | flag on options |
| Remote effect | ops `Gateway` (fetch) and `AIGateway`: the SDK returns the request **as data**, the engine performs it while no code runs (`:1016-1055, 1288-1325`) | adapter = `{url, headers, authKey, format, onCall}` `packages/ai/src/adapter.ts:16-73` |
| Stateful | `createObject` / `createFSM`, experimental | see below |
| Deferred work | `createDefer`, own schema, gets `parents` | handler kind `"defer"` |
| Streaming | `step.realtime.publish(topic)`, topic schema checked (`:825-875`) | — |
| AI tool | `tool({input, output, run, untrusted, group, waits})` | see below |

**Stateful object** (`[c]/execution/object.md`, `[c]/ObjectFunction.ts:45-150`). One state record per `key`, one input at a time.
- Handler signature: `({state, input, event, step, object}) => void`; `input.kind` is `event | tick | wake | subscription | expired`. Triggers, polling (`tick`) and waits all re-enter **one handler** with a tagged input.
- "**Block for calls, return for waits.** … A run that waits holds the key" (`object.md:72`). `sleep`/`waitForEvent` are removed from the type of `step` (`ObjectFunction.ts:256-266`) and also fail at run time.
- Commands (`wake`, `subscribe`, `end`) are collected and sent once with the new state in a single `ObjectReturn{state, version, wake, end, read}`; the server commits by compare-and-set on `version`; a throw commits nothing (`object.md:70, 123-131`).
- Incompatible options are rejected in the constructor: singleton, batching, debounce, `onFailure`, keyed concurrency (`ObjectFunction.ts:93-109`). Subclass + long `Omit<…>` lists on option and context types.

**Tool contract** (`[c]/sandbox/tools.ts:69-230`): `ctx.idempotencyKey` "stable across retries of the same call" (`:75-79`); `untrusted` marks output as outside text (`:218-223`); `tool.step` = one durable step, `tool.group` = body with own steps, `waits: true` needs `group: true` and is checked when defined (`:818-822`).

**Unknown outcome.** Errors are split by *what may have happened*: `McpUnavailableError` (did not reach the server's logic, safe to retry), `McpAuthError` (401/403, not retried), `McpProtocolError`, `McpOutcomeUnknownError` (sent, no answer). If unknown and the tool is not `readOnly`/`idempotent`, there is no retry; the caller is told "It may have taken effect: check before calling it again" (`mcpClient.ts:10-17, 29-60, 166-186, 562-580`; `mcp.ts:10-13, 567-596`).

## 8. Versioning
- One live version per id; new code meets old runs. Protection is memoisation by step id; a missing step gives `step-not-found` with the found steps listed (`engine.ts:1420-1433`).
- No payload migration found. `EventType.version` is only passed on as `v` (`triggers.ts:131, 182`).
- Protocol: execution version literals `-1|0|1|2`, v0 removed with a run-time error (`[s]/helpers/functions.ts:84-118`); `capabilities: {trust_probe, connect, object}` are announced at sync so the server can refuse a feature the SDK lacks (`InngestCommHandler.ts:2451-2455`, `object.md:111`), and the reverse check exists for inboxes (`[c]/inbox/middleware.ts`, `executorCapabilities`).
- Major API break in the SDK: 3.x `createFunction(opts, trigger, handler)` + `EventSchemas` + `InngestMiddleware` → 4.x triggers in options + `EventType` + class middleware. The run-time message for the old shape is at `[c]/Inngest.ts:1375-1379`. `EventSchemas` no longer exists in `[s]`.

## 9. Registry and catalog
- Registry: `Record<string, {fn, handlerKind: "main"|"failure"|"defer"}>` (`InngestCommHandler.ts:89, 536-565`). Erasure is by `any`: `InngestFunction.Any`, `Handler.Any` (`InngestFunction.ts:399-412`).
- Config is a **strict** zod object, but a validation failure only logs "Invalid function config" and the config is still sent (`:2393-2405`).
- Sync = the running app sends its functions, so author modules must have loaded. Handlers do not run.
- Real catalog, experimental and only for agents/tools: `AgentCard {kind, address, description{does,use,avoid}, input: JSON Schema, skills, tags, instructions, owner, effects: read|write|destructive, speed}` (`[s]/experimental/agents/discovery/discovery.ts:94, 111-191`). "A card says what an agent *is* … never a policy about who may see it"; visibility (`share`, `explicit`) is a separate type (`AnnouncedCard :204-216`) and is stripped before answering. `effects` defaults to `write` — the unsafe case (`:618`).
- Transport is odd: cards are announced as an `agents/registered` event on sync and every 6 hours, because readers look only at a 24-hour window (`:60-70`).
- A middleware can contribute functions: `static functions({client})` (`middleware.ts:371-381`) — the nearest thing to a plugin.

## 10. Testing
- `InngestTestEngine({function})`: `execute()`, `executeStep(id)`, mocks by step id `{id, handler}`, `transformCtx` to replace dependencies (`packages/test/src/InngestTestEngine.ts:24-135, 213-235`; `packages/test/README.md:52-64, 151-163, 303-310`). It runs the real execution engine on `inngest/internals`.
- `McpServerOptions.fetch` "for tests" — transport injection in the options (`mcp.ts:96-99`).

## 11. Scars
- 23 TODO comments and 13 `@deprecated` in non-test `[s]`; 108 lint waivers for `any`. `engine.ts` 3827 lines, `InngestCommHandler.ts` 3067, `Inngest.ts` 1807.
- Middleware needs near-duplicate hooks, each with a comment explaining why: `transformFunctionInput` exists because types cannot flow through `wrapFunctionHandler` (`middleware.ts:457-460`); `wrapStepHandler` exists because `wrapStep` ran twice under checkpointing (`:569-580`). 15 instance hooks and 2 static hooks in total (`:369-581`). The changelog has a series of "hook not called / skipped" fixes (`CHANGELOG.md:610, 642, 988, 1081, 2448, 3012`).
- `instanceof` fails when two SDK copies are loaded, so names are compared instead: "Replace this fragile inheritance + name check" (`engine.ts:2084-2110`); objects and defers carry a `markerKey` for the same reason (`ObjectFunction.ts:41-42, 55`).
- `experimentalCheckpointing` and `checkpointing` both on options (`InngestFunction.ts:785, 805`); `optimizeParallelism` deprecated, with a symbol so the SDK can use it without a warning (`:27-35, 89-99`).
- `@inngest/realtime` deprecated and moved into core (`packages/realtime/README.md:3`); `@inngest/middleware-validation` still targets 3.x (`package.json:43`, uses `InngestMiddleware` and `EventSchemas`, `src/middleware.ts:1-15`).
- `StepOpCode` keeps `Step` (deprecated), `StepRun`, `StepError`, `StepFailed`, `StepPlanned` (`types.ts:255-324`).

## 12. Steal / do not copy
**Steal**
1. State + tagged input + collected commands committed together with compare-and-set; "block for calls, return for waits" (`object.md:59-131`).
2. Error classes that say whether the effect may have happened, and retry only when the declared effect allows it (`mcpClient.ts:29-60`, `mcp.ts:567-596`).
3. `Secret` as a reference that cannot be serialised, plus redaction of results (`secret.ts:16-56`).
4. Pool key = endpoint + credential fingerprint; failed creation is not cached (`mcpClient.ts:433-435, 528-533`).
5. Public card separate from visibility policy; `effects` with the unsafe default; description split into does/use/avoid (`discovery.ts:94-216, 618`).

**Do not copy**
1. Input schemas that never reach the server (`types.ts:1820-1935`).
2. DI by object merge: global, undeclared, can replace engine fields (`dependencyInjection.ts:19-28`).
3. Secrets inside durable ops (`InngestStepTools.ts:1046`).
4. A subclass per kind with `Omit<>` lists and run-time "mutually exclusive" throws (`ObjectFunction.ts:93-109, 176-184`).
5. Invalid config that is only logged (`InngestCommHandler.ts:2393-2405`).

## Missing for a visual engine
Everything about nodes: a step has no type, schema, icon or parameters before it runs. Also missing: published input/output schema for functions; credential types and connection UI; declared resources; saved parameters and their migration; dynamic options; version per unit; branches/ports in the config (the graph is found by running the code). The parts that do exist as data: triggers, flow control, `metadata`, and (experimental) agent cards.
