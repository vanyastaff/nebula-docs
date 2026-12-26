# Activepieces — component contract, evidence notes

- Repo: github.com/activepieces/activepieces, commit **bc534072119205be7a4a61a66070d3e4855515d2** (2026-12-25), shallow sparse clone in `rival-sources/activepieces` (packages/{core,server,pieces,cli}, brain, docs/build-pieces, .agents).
- Read only. Nothing was installed, built or run. Counts are grep / regex counts over non-test source.
- Short names: `FW` = `packages/pieces/framework/src/lib`, `ENG` = `packages/server/engine/src/lib`, `MIG` = `packages/server/api/src/app/flows/flow-version/migrations`. All paths are repo-relative.
- `brain/knowledge/**` is the team's own decision and gotcha log, kept in the repo. It is quoted often: it is the vendor's own list of regrets.
- Pieces read: postgres, google-sheets, gmail, slack, hubspot (auth), ai; core http, webhook, delay, approval, subflows, manual-trigger, onfleet (smallest).

## 1. Unit of authoring

A **piece** = one npm package with `createPiece({ auth, actions: [...], triggers: [...] })`. An action or trigger = one `createAction({...})` / `createTrigger({...})` value in its own file. Plain functions and object literals; no classes to extend.

```ts
// packages/pieces/community/onfleet/src/lib/actions/get-admins.ts (whole file, 16 lines)
export const getAdmins = createAction({
  auth: onfleetAuth,
  name: 'get_admins',
  displayName: 'Get Administrators',
  description: 'Get many administrators',
  audience: 'both',
  aiMetadata: { description: 'Lists all administrators …', idempotent: true },
  props: {},
  async run(context) {
    return await common.getAdmins(context.auth.secret_text);
  },
});
```

- **Types flow from the declaration**: `context.propsValue.url` and `context.auth.props.host` are inferred from `props` and `auth` (FW/property/index.ts:60-69, FW/context/index.ts:29-64). No cast in normal cases.
- `createAction` fields: name, auth, displayName, description, props, propertyGroups, run, test, requireAuth (default true), errorHandlingOptions, outputSchema, audience, aiMetadata, classification (FW/action/action.ts:23-44, 71-100). `test` replaces `run` when a single step is tested (ENG/handler/piece-executor.ts:146-148).
- Price of the inference: every `Property.*` builder returns `{ …request, valueSchema: undefined } as unknown as …` (18 times in FW/property/input/index.ts:85-297). `ITrigger` has a constructor with 21 positional arguments (FW/trigger/trigger.ts:89-111).

| Example | Lines |
|---|---|
| Smallest action: packages/pieces/community/onfleet/src/lib/actions/get-admins.ts | 16 |
| packages/pieces/community/postgres/src/lib/actions/run-query.ts | 78 |
| packages/pieces/core/http/src/lib/actions/send-http-request-action.ts | 471 |
| postgres piece, all sources | 3009 |
| slack + gmail + google-sheets, all sources | 25916 |
| Largest single action: packages/pieces/community/chargekeep/src/lib/actions/add-or-update-contact-extended.ts | 1458 (sperse, linka and upgradechat ship near-copies of 1298 lines) |

Scale: 751 community + 28 core packages, 14,362 `createAction(`, 1,433 `createTrigger(`.

## 2. Identity

- A step stores `pieceName` (npm name), `pieceVersion`, `actionName` / `triggerName`, `input`, `propertySettings` (packages/core/execution/src/lib/flows/actions/action.ts:79-87). Steps have a machine `name` (`step_1`) used by expressions and a separate `displayName` (:26-32), so **renaming a step in the UI does not touch expressions**. Better than n8n.
- Action names are free strings with no convention: in one piece `new-row`, `run-query`, `postgres_find_rows`; elsewhere `delayFor`, `google-sheets-new-or-updated-row`.
- **Duplicate names overwrite silently**: `actions.forEach((action) => (this._actions[action.name] = action))` (FW/piece.ts:39-40). My regex over all pieces found no actual duplicate at this commit.
- Rename of an action = breaking; there is no alias. A renamed or moved action needs a core flow migration (example in section 8: `http.return_response` → `webhook.return_response`).

## 3. Parameters

- Schema source = typed builder calls in `props`: `Property.ShortText`, `Number`, `Dropdown`, `StaticDropdown`, `Array`, `Json`, `Object`, `DynamicProperties`, `File`, `Custom` …
- Dynamic options are **functions placed next to the field**, not names in a string:

```ts
// packages/pieces/community/postgres/src/lib/common.ts:84-91
Property.Dropdown<string, true, typeof postgresAuth>({
    auth: postgresAuth,
    refreshers: ['table'],
    options: async ({ auth, table }) => {
        if (!auth) return { disabled: true, options: [], placeholder: 'Please authenticate first' };
        if (!isPostgresTable(table)) return { … };
```

- But the dependents are stringly: `refreshers: string[]`, and the function receives `Record<string, unknown>` (FW/property/input/dynamic-prop.ts:37-55), so authors hand-write guards. 2,496 `refreshers` in 1,080 files. `auth` had to be repeated in each property as a "dummy property to define auth property value" (:39).
- **There is no conditional visibility.** `BasePropertySchema` has only displayName, description, advanced, width, icon, placeholder (FW/property/input/common.ts:7-14). "Show username only for Basic" is done with `Property.DynamicProperties`, a *server round-trip that returns a new sub-form*:

```ts
// packages/pieces/core/http/src/lib/actions/send-http-request-action.ts:68-74
authFields: Property.DynamicProperties({
  auth: PieceAuth.None(),
  refreshers: ['authType'],
  props: async ({ authType }): Promise<DynamicPropsValue> => {
    if (authType === AuthType.BASIC) { return { username: Property.ShortText({ … }), password: … } }
```

  332 uses in 275 files. Consequences, from their own log (brain/knowledge/pieces-engine/pieces.md):
  - `:43` "There is no static signal for whether a DynamicProperties resolver is pure, so caching its result is never safe by inspection."
  - `:42` the cost of opening a form grew with the sample data of the *whole flow*: 7.3 MB on a 25-step flow, three requests in parallel, to resolve "a trivial resolver like the HTTP piece's `authFields`".
  - `:40` the form clears the value before the new schema arrives, so values were lost.
  - Types are lost: `authFields['username']` is `any`.
  - The resolved schema is **saved in the flow document** (`propertySettings[key].schema: z.any()`, packages/core/execution/src/lib/flows/properties/property.ts:8-11) and used for validation at run time (ENG/variables/props-processor.ts:21-24, 49-63).
- `Property.Custom` ships UI code by `request.code.toString()` and runs it in the browser (FW/property/input/index.ts:271-290). 0 uses in pieces.
- **Expressions**: `{{step_1.body.id}}`, resolved by the engine for the whole input before `run()` (ENG/variables/props-resolver.ts:34-88); resolved twice, once with secrets and once censored for the log (:57-72). The action never sees an expression. One evaluation per step; no per-item evaluation, no lazy evaluation.
  - A field may contain an expression, so validation accepts a string for every type: `z.union([z.boolean(), z.string()])`, `DYNAMIC: z.record(z.string(), z.any())` (FW/property/util.ts:26-37, 97-99). A wrong value counts as valid until run time. Non-string values "can reach `run()` as a JSON string" (brain/knowledge/pieces-engine/building-pieces.md:22).
  - Any `{{…}}` in any field is evaluated, so a vendor's own `{{1}}` placeholder cannot be typed: "There is no escape a user can type" (building-pieces.md:48).
- `Property.Array` sub-schema is not in the inferred type (building-pieces.md:34); a dynamic dropdown is not allowed inside an array (:35).

## 4. Dependencies on credentials / connections

- One **auth slot per piece**, not per action: `createPiece({ auth })`, `createAction({ auth })`. 751 packages, one connection per step.
- Stored as an ordinary input value holding an expression: `input.auth = "{{connections['my-pg']}}"`. The server finds it back **with a regular expression**:

```ts
// packages/core/execution/src/lib/flows/util/flow-structure-util.ts:260
function extractConnectionIdsFromAuth(auth: string): string[] {
    const match = auth.match(/{{connections\['([^']*(?:'\s*,\s*'[^']*)*)'\]}}/)
```

  The result is indexed on the flow version (`connectionIds`, packages/server/api/src/app/flows/flow-version/flow-version.service.ts:126). So the engine knows the connection before the run, but only when the text has exactly this form. A connection used in any other field, or read with `context.connections.get(key)`, is not in the index.
- Save-time validation of the slot is `z.string().min(1)` (FW/property/util.ts:114-117). Type mismatch appears at run time.
- **Two of a kind on one action: not possible in the contract.** The only escape is `context.connections.get(name)` with a text field (one use: packages/pieces/core/connections/src/lib/actions/read-connection.ts:29).
- **Alternative auth types**: `auth: [oauth2, customAuth]`, 44 pieces export such an array. Restriction "Auth properties must be unique by type" (FW/piece.ts:81-88), because the variant is recovered from the *type of the stored value* (FW/property/authentication/index.ts:91-113), with a fallback to the first one. "`getAuthPropertyForValue` is not a login-type check" (pieces.md:78). Every action then branches: `auth.type === AppConnectionType.CUSTOM_AUTH ? auth.props.access_token : auth.access_token` (packages/pieces/community/hubspot/src/lib/auth.ts:98-99); 147 files mention `AppConnectionType.*`.
- **Auth chosen in the form (HTTP)**: not solved. The core HTTP action stores Basic password and bearer token as plain step fields; the field text says so: "Stored in the flow and visible in exports. Prefer HTTP (OAuth2)" (send-http-request-action.ts:83, 92). `http-oauth2` is a separate piece. To reuse a Slack or HubSpot connection in the HTTP action a user must type `{{connections[...].access_token}}` into a header by hand; there is no slot for it.
- **Secrets are ordinary expression values, so they leak through any field.** `{{connections['x']}}` in any input is replaced with the decrypted value (ENG/variables/props-resolver.ts:150-152). Results:
  - the agent step gets a decrypted credential where it wanted an id, and throws (packages/pieces/community/ai/src/lib/actions/agents/run-agent.ts:176-189);
  - a model could write `{{connections['prod-stripe']}}` into a message body "and have the engine splice in the decrypted secret"; now neutralised by a filter (brain/knowledge/decisions/000024-configuring-an-agent-step-tool-authorises-the-action-not-its-arguments.md:34-39);
  - a Slack connection can be given to a Sheets step; the check exists behind a flag that is **off by default**, and turning it on takes connection access away from code steps (ENG/piece-context/connection-resolver.ts:55-61; brain/knowledge/decisions/000025-connection-piece-binding-is-enforced-in-the-engine.md:45-49).

## 5. Long-lived resources

- **None.** Not found in the contract: no pool, client, or resource type (searched `pool`, `onDispose`, `lifecycle`, `singleton` in FW and ENG). Each `run()`, each dropdown and each poll opens and closes its own connection:

```ts
// packages/pieces/community/postgres/src/lib/actions/run-query.ts:63-77
async run(context) {
  const client = await pgClient(context.auth, …);
  try { … return result.rows; } finally { await client.end(); }
},
```

- The same `try/finally` is repeated in each action, dropdown (packages/pieces/community/postgres/src/lib/common.ts:65, 106, 142) and trigger hook (packages/pieces/community/postgres/src/lib/triggers/new-row.ts:52-77). It fits their sandbox (short-lived engine process), and it is simple and correct, but a loop of N steps makes N connects.
- State across runs: `context.store` with scopes PROJECT / FLOW; the enum keeps a historic value, `PROJECT = 'COLLECTION'` (FW/context/index.ts:319-322).

## 6. Credentials contract

- `PieceAuth.SecretText | OAuth2 | BasicAuth | CustomAuth | OIDC | None`. Usage: SecretText 626, CustomAuth 247, OAuth2 127, None 143, BasicAuth 13, OIDC 8.
- `CustomAuth({ props, validate, refresh })`. `validate` = test on save (packages/pieces/community/postgres/src/lib/auth.ts:56-73). `refresh.generate` returns `{ access_token, expires_in }` (FW/property/authentication/custom-auth-prop.ts:40-53); only 3 files use it.
- **Injection is code in each action.** No equivalent of n8n's `authenticate`; the action reads the secret and builds the header. `createCustomApiCallAction({ baseUrl, auth, authMapping })` (526 files) is a per-piece copy of "HTTP request with this credential".
- **Refresh is done by the server, not by the piece, under a distributed lock**, with a double check after the lock is taken: `lockAndRefreshConnection` → `distributedLock.runExclusive({ key: platformId_externalId, timeoutInSeconds: 60 })` → `needRefresh` → `refresh` → save encrypted; a failure sets connection status ERROR (packages/server/api/src/app/app-connection/app-connection-service/app-connection.handler.ts:118-167). OAuth2 needs no author code. Best refresh design of the two products.
- No inheritance. Google pieces repeat the OAuth2 block with their own scopes; a connection belongs to one piece (`pieceName`, `pieceVersion` columns), so a Gmail connection is not shared with Google Sheets.
- `validate` and outages: a `catch` in `validate()` "swallows engine failures as invalid connections" (building-pieces.md:29).

## 7. Kinds of nodes

- **Two authorable kinds: Action, Trigger.** Everything that changes control flow is **native to the engine**, a closed enum: `CODE, PIECE, LOOP_ON_ITEMS, PROCESS_IN_BATCHES, ROUTER, AI_ROUTER` (packages/core/execution/src/lib/flows/actions/action.ts:7-14), each with its own settings schema and executor (ENG/handler/flow-executor.ts:24-29). Structure (branches, batch size) is typed data, not an expression.
- **Triggers** = strategy enum + conditional type: `WEBHOOK` adds `onHandshake`, `renewConfiguration`, `onRenew` (FW/trigger/trigger.ts:64-83); `POLLING` context gets `setSchedule`; `APP_WEBHOOK` gets `app.createListeners` (FW/context/index.ts:65-120). All have `onEnable / onDisable / run / test`. Use: 855 webhook, 543 polling, 39 app-webhook, 1 manual.
  - `createTrigger` = a `switch` with four nearly equal arms and "TODO refactor and extract common logic" (FW/trigger/trigger.ts:121-224); a MANUAL trigger still has to write empty `onEnable`, `onDisable` (packages/pieces/core/manual-trigger/src/lib/triggers/manual-trigger.ts:26-31).
  - `APP_WEBHOOK`: one URL for the whole app; the piece supplies `events.parseAndReply` (find event + tenant id) and `events.verify` (FW/piece.ts:122-129; packages/pieces/community/slack/src/index.ts:109-184). The engine keeps a routing table `(app, event, identifier) → flow`.
  - `renewConfiguration: { strategy: CRON, cronExpression: '0 */12 * * *' }` + `onRenew`: expiring subscriptions are part of the contract (packages/pieces/community/google-sheets/src/lib/triggers/new-or-updated-row.trigger.ts:198-201, 316-326).
  - `context.isRepublish` had to be added, because publish runs `onDisable(old) → onEnable(new)` and reset cursors, losing events (brain/knowledge/flows-execution/triggers.md:25-26).
- **Polling**: a library, not the contract: `pollingHelper` with `TIMEBASED` / `LAST_ITEM` (packages/pieces/common/src/lib/polling/index.ts:5-41), used by 354 of 543 polling triggers.
  - The cursor is written **before** the items are handed to the engine (`await store.put('lastPoll', …)` then `return items`, :83-86; same at :113). A crash between them loses items.
  - One item without a date writes `NaN` to the cursor and "permanently kills" the trigger (triggers.md:27); a future date does the same (:28).
  - 306 of 403 `onEnable` calls pass a destructured context, so a newly added field (`isRepublish`) is silently missing (building-pieces.md:26).
- **Pause / resume**: `run()` is called again from the top with `executionType: RESUME` and `resumePayload`; the context is a discriminated union, so `resumePayload` is typed only in the RESUME arm (FW/context/index.ts:241-276).

```ts
// packages/pieces/core/approval/src/lib/actions/wait-for-approval.ts:29-44
async run(ctx) {
  if (ctx.executionType === ExecutionType.BEGIN) {
    const waitpoint = await ctx.run.createWaitpoint({ type: 'WEBHOOK' });
    ctx.run.waitForWaitpoint(waitpoint.id);
    return { approved: true };          // meaningless value: the step is paused
  } else {
    return { approved: ctx.resumePayload.queryParams['action'] === 'approve' };
  }
}
```

  - Good: the wait is split in two — `createWaitpoint` returns `resumeUrl` first, so the author can send it by email, then suspends (packages/pieces/community/gmail/src/lib/actions/request-approval-in-email.ts:145-254). The waitpoint is a stored row with a deadline (`resumeDateTime`) and a shorter deadline for test runs.
  - Bad: `waitForWaitpoint(_waitpointId)` **ignores its argument** and sets a flag (ENG/handler/piece-executor.ts:297-305). `stop`, `respond` and `waitForWaitpoint` write the same mutable `hookResponse.type`; the last call wins (:234-255, 299-303).
  - Actions with a wait cannot run as AI/MCP tools: "This action pauses the run (waitpoint) and can only run inside a flow" (:307-311). Found at run time; the declaration does not say it. An action with `audience: 'both'` needs a second synchronous path (pieces.md:45-48).
  - Waits inside a loop once shared one row, so iteration 2 skipped its pause; fixed with a path key (`loop_1:3/…`) (brain/knowledge/decisions/000015-fan-in-is-an-event-driven-waitpoint-barrier.md:74-79).
- **Sub-flow**: an ordinary action built on a waitpoint + callback URL (packages/pieces/core/subflows/src/lib/actions/call-flow.ts:95-135). A child that ends successfully without `Respond` leaves the parent paused until timeout (brain/knowledge/flows-execution/subflows.md:37).
- **Fan-in**: `waitpoint` of type BARRIER with one pre-created signal row per awaited thing; release is a predicate over committed rows, "never an incremented counter" (brain/knowledge/decisions/000015-fan-in-is-an-event-driven-waitpoint-barrier.md:8-20, 42).
- **AI agent**: `run_agent` posts a job to the server, then waits on a waitpoint (packages/pieces/community/ai/src/lib/actions/agents/run-agent.ts:115-154). Tools = existing piece actions. The same prop schema is turned into the model's input schema; **per field the author chooses** `AGENT_DECIDE`, `CHOOSE_YOURSELF` (pinned) or `LEAVE_EMPTY`; pinned values are applied after the model's answer (packages/server/api/src/app/ee/agent/tools/piece-input-plan.ts:26-42, 107; packages/core/piece-types/src/lib/agents.ts:14; 000024:40-41).
- **Streaming / paging**: `context.output.update({ data })` reports partial output of a running step (FW/context/index.ts:233-239, a no-op in single-action runs, ENG/handler/piece-executor.ts:75-79); no piece calls it at this commit (grep `output.update(`). No contract for a paged action was found: authors loop inside `run()` or expose `nextOffset` as output (packages/pieces/community/postgres/src/lib/actions/ai/rows/find-rows.ts:61-63).
- **AI metadata on each action**: `audience: human | ai | both`, `aiMetadata { description, idempotent }`, `classification: READ | SEARCH | WRITE | DESTRUCTIVE` (FW/piece-metadata.ts:52-67). Almost complete coverage: 13,715 `classification`, 14,236 `idempotent`.

## 8. Versioning and migration

- A piece = npm package with semver; a step pins an exact `pieceVersion`; the worker installs and `require`s that version (ENG/helper/piece-loader.ts:12-40, 143-160). So **old flows run old code**, and action code has almost no version `if`s. Big advantage over n8n.
- Rule on paper: removing or renaming a prop, action or output attribute = MAJOR (docs/build-pieces/piece-reference/piece-versioning.mdx). In practice **769 of 779 packages are 0.x**.
- `^` / `~` ranges were tried and removed: migrations v12 and v19 rewrite them into exact versions (MIG/migrate-v19-strip-piece-version-wildcards.ts:11-37; brain/knowledge/decisions/000005-freeze-piece-versions-in-the-flow-bundle-manifest.md).
- **The piece author has no migration hook.** Migrations of piece inputs live in the *server core* as a global linear chain: 29 steps applied to the whole flow document at read time (MIG/index.ts:45-85), with a backup of the old document (packages/server/api/src/app/flows/flow-version/flow-version-migration.service.ts:40-54). About 20 of the 29 are for one particular piece (agent, ai, http, tables, openai, linkedin, oracle). Real example:

```ts
// MIG/migrate-v5-http-to-webhook.ts:14-31 (abridged)
if (step.settings.pieceName === HTTP_PIECE_NAME && step.settings.actionName === HTTP_RETURN_RESPONSE_ACTION) {
    // Check the scehma for each action in the http piece
    const isGreaterThanOrEqual050 = semver.gte(pieceVersionWithoutTildaOrPlus, '0.5.0')
    if (httpInput['body'] && … && 'data' in httpInput['body'] && isGreaterThanOrEqual050) {
        fields['body'] = (httpInput['body'] as Record<string, unknown>)['data']
```

  Another one renames table field ids with `JSON.stringify(settings).replaceAll(...)` (MIG/migrate-v11-tables-to-v2.ts:79-90).
- **Pinning has its own failure**: "When a vendor retires an API version the piece hardcodes, every pinned piece version breaks at once, so moving saved flows is part of the fix" (pieces.md:70). LinkedIn: a core migration with a hand-written list of 42 broken versions (MIG/migrate-v28-linkedin-piece-version.ts:27-75). HTTP: the same with 10 versions (MIG/migrate-v25-http-piece-version.ts:24-36).
- **Upgrade register**: generated `packages/server/api/src/assets/piece-upgrade-register.json`: 730 pieces, 8,677 versions → `{ target, unsafeSteps[] }`; 1,536 versions have unsafe steps. A step is upgraded only if its action is not in the unsafe list (packages/server/api/src/app/flows/flow-version/piece-upgrade-register.ts:14-19). Decisions are audited and can be reverted. One bad target moved working Oracle steps to a build that failed every run (pieces.md:69).
- **Context (SDK) versioning**: a piece reports the context version it was compiled with; the engine adapts the context for old pieces (FW/context/versioning.ts:20-31). Weak points: a new version unknown to an old engine falls through the `switch` and calls `run(undefined)`, prevented by a release floor (:9-16); the legacy `pause` adapter calls `process.exit(1)` if the async part fails (:59-62); "Remove after 2026-10-12" is already past (:52, 68).

## 9. Registry / catalog

- Publish → server job `EXECUTE_EXTRACT_PIECE_INFORMATION` installs the package in a worker, loads it, calls `piece.metadata()` and stores JSON in table `piece_metadata`, unique on (name, version, platformId) (ENG/helper/piece-helper.ts:202-217; pieces.md:10). The UI reads only metadata.
- Functions do not survive serialization, so flags are derived for them: `hasConnectionIdentifier` "Derived by Piece.metadata(), not authored: functions cannot survive metadata serialization" (FW/property/authentication/common.ts:24-28).
- `outputSchema` is authored by hand per action (11,539 uses) for the data picker, untied from the type that `run()` returns (FW/output-schema.ts:14-44).
- "A piece silently vanishes from the list when its `minimumSupportedRelease` is ahead" (pieces.md:30). A too-low declared value is clamped silently; about 370 pieces declare a fictional one (building-pieces.md:40).

## 10. Testing

- `createMockActionContext({ propsValue, resumePayload, onCreateWaitpoint })` in the framework (FW/test/index.ts:13-108); used in 242 files. Actions are plain values, so a unit test is `delayForAction.test(context(...))` (packages/pieces/core/delay/test/delay-for-action.test.ts). The mock ends with `as unknown as ActionContext` and still contains removed members (`agent`, `pause`, `generateResumeUrl`).
- 1,174 test files in 269 of 779 packages. Engine tests load real built pieces (packages/server/engine/test/handler/flow-with-delay.test.ts:20-50).
- Trigger `test()` runs with a fresh in-memory store (ENG/helper/trigger-helper.ts:193-200); production `run` and `test` are two hand-written functions and can disagree.

## 11. Scars (most valuable)

1. **Two action sets for one service, one for people and one for models.** 7,559 actions are `audience: 'ai'`, 1,431 human, 5,348 both; 236 of 750 pieces have AI-only actions *next to* human ones for the same operation. Postgres: 7 human/both + 18 AI. Google Sheets: 26 human (`insert-row.action.ts`) + 34 AI (`sheets-add-row.ts`) (packages/pieces/community/google-sheets/src/index.ts:6-60). Reason visible in the code: human forms use dropdowns, dynamic sub-forms and markdown that a model cannot fill, so AI versions use flat text fields (packages/pieces/community/postgres/src/lib/actions/ai/rows/find-rows.ts:7-48).
2. **No conditional visibility** → 332 DynamicProperties for plain show/hide, with lost values, lost types, and a server call (section 3).
3. **Connection = text in an input field**, found by regex, spliced into any field, piece binding off by default (section 4).
4. **Suspend by flag + re-run from the top**; the returned value of the paused run is a dummy; `waitForWaitpoint` ignores its id (section 7).
5. **Piece migrations in the server core**, 42-version lists (section 8).
6. Reply to the webhook caller works only if the trigger comes from the same piece: `isSamePiece = constants.triggerPieceName === action.settings.pieceName`; otherwise it is dropped silently (ENG/handler/piece-executor.ts:151-167).
7. Weak types at the edges: values validated as "string or the real type"; 538 `as any`, 2,573 `: any`, 298 `as unknown as` in pieces.
8. `requireAuth` "if … not defined, we default to true, because at first all auth was required" (packages/server/api/src/app/flows/flow-version/flow-version-validator-util.ts:232-233): an action without auth inside a piece with auth must opt out.

## 12. For Nebula

**Steal**
1. One declaration → typed `propsValue` and `auth` with no cast; options function sits next to the field — FW/property/index.ts:60-69, postgres/common.ts. (Rust can do this without the `as unknown as`.)
2. Closed set of engine-native control-flow steps (loop, batch, router) + small authorable set (Action, Trigger) — packages/core/execution/src/lib/flows/actions/action.ts:7-14.
3. Two-step wait: `createWaitpoint` gives the URL before suspension; durable row with deadline and path key; BEGIN/RESUME as a sum type — FW/context/index.ts:195-276, decision 000015.
4. Connection refresh owned by the platform under a distributed lock, with double check and an ERROR status — app-connection.handler.ts:118-167.
5. Per-field control for agent tools (`AGENT_DECIDE / CHOOSE_YOURSELF / LEAVE_EMPTY`), pinned values win over the model — piece-input-plan.ts:26-42. And trigger renew as declared data — FW/trigger/trigger.ts:71-73.

**Must not copy**
1. Server round-trip as the only way to show or hide a field.
2. A connection as an expression string in `input`; secrets readable from any field.
3. Contract without a migration hook for the author → core migrations per piece, frozen version lists; for statically linked plugins there is no "old code" to pin to, so Nebula needs the hook more than Activepieces does.
4. A paused step returns a dummy value, and the wait is a flag; "can suspend" is not in the declaration, so tools fail at run time.
5. Forms that only a person can fill, which led to 7,559 duplicate AI actions. Also no resource kind: connect per call, in every action.
