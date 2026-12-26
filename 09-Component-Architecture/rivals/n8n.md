# n8n — component contract, evidence notes

- Repo: github.com/n8n-io/n8n, commit **06cd6372c4a502112bb95f6bad34e3853d2e1c6d** (2026-12-25), shallow sparse clone in `rival-sources/n8n` (packages/{workflow,nodes-base,core,@n8n,cli}).
- Read only. Nothing was installed, built or run. Counts are `grep` counts over non-test files unless said otherwise.
- Short names used below: `IF` = `packages/workflow/src/interfaces.ts` (5008 lines). All other paths are repo-relative.
- Integrations read: NoOp, Postgres (v1/v2 + trigger), HttpRequest V3, Google Sheets, Webhook, Wait, SplitInBatches V3, Github trigger, Google Drive trigger, Gmail V2 (sendAndWait), Metabase credential, Agent V3, ToolCalculator.

## 1. Unit of authoring

One JS class = one node. It implements `INodeType`, which is **one bag of optional methods for every kind of node**:

```ts
// IF:2777-2834 (abridged)
export interface INodeType {
	description: INodeTypeDescription;
	supplyData?(this: ISupplyDataFunctions, itemIndex: number): Promise<SupplyData>;
	execute?(this: IExecuteFunctions, response?: EngineResponse): Promise<NodeOutput>;
	onMessage?(...); poll?(this: IPollFunctions); trigger?(this: ITriggerFunctions);
	webhook?(this: IWebhookFunctions);
	methods?: { loadOptions?; listSearch?; credentialTest?; resourceMapping?; ... };
	webhookMethods?: {...};
	customOperations?: {...}; // "Should be either `execute` or `customOperations` ... but not both"
}
```

- "not both" is a comment (IF:2825), not a type. Nothing in the type says that a node must have at least one entry method.
- The descriptor is a plain data object: `INodeTypeDescription` IF:3392-3439 (version, inputs/outputs, credentials[], properties[], webhooks[], polling, requestDefaults, hints, features, annotations, sensitiveOutputFields) on top of IF:3094-3151 (name, group, deprecated, replacedByNodeType, usableAsTool, hidden).
- **Second base contract**: `abstract class Node` with `context` as an argument instead of `this` (IF:2927). Used by 6 files only (Webhook, Wait, Form, ChatTrigger, McpTrigger, Peekalink); every runner has to branch: `isNodeClassInstance(nodeType) ? nodeType.execute(context, response) : nodeType.execute.call(context, response)` (packages/@n8n/node-engine-compatibility/src/v1-step-executor.ts:323-325).
- **Declarative mode** = no `execute`, only `requestDefaults` + `routing` on each property (IF:3164). 52 files with `requestDefaults`, 132 files with `routing: {`. The type carries its own doubts: `operations?: … // Should be changed, does not sound right` (IF:3165), `paginate?: … // Where should this life?` (IF:3197).
- Newest attempt: `packages/@n8n/n8n-node-codegen` generates nodes from an OpenAPI spec plus an `overrides.ts`; `packages/@n8n/node-cli` scaffolds declarative nodes (packages/@n8n/node-cli/src/template/templates/declarative/custom/template/nodes/Example/Example.node.ts).

| Example | Lines |
|---|---|
| Smallest: packages/nodes-base/nodes/NoOp/NoOp.node.ts | 39 (and it already carries a hidden `emptyGroupAnchor` UI hack parameter) |
| packages/nodes-base/nodes/HttpRequest/V3/HttpRequestV3.node.ts + Description.ts | 1268 + 1361 |
| Postgres directory | 5962 |
| Google Sheets directory | 8843 |
| Largest single file: packages/nodes-base/nodes/Pipedrive/v1/PipedriveV1.node.ts | 5043 |

Scale: 675 `*.node.ts`; `execute` in 406 files, `webhook` 94, `webhookMethods` 74, `supplyData` 68, `poll` 20, `trigger` 18.

## 2. Identity

- Type key = `<packageName>.<description.name>`; a saved node stores `type`, numeric `typeVersion`, a UUID `id` **and** a display `name` (IF:1925-1957).
- **Connections and expressions refer to the display name, not the id.** Renaming a node therefore rewrites text inside every parameter, including JS code, by pattern: `renameNodeInParameterValue` / `renameNode` packages/workflow/src/workflow.ts:292-405, with a deny-list of names such as `__proto__`, `hasOwnProperty`.
- Renaming a *type* has no alias mechanism except `replacedByNodeType` / `deprecated` / `hidden` flags (IF:3094-3151).
- Duplicates:
  - same node name inside one package: silent overwrite, `this.nodeTypes[nodeType] = {…}` packages/core/src/nodes-loader/directory-loader.ts:229 (no check seen in that file);
  - same package twice: rejected (packages/cli/src/load-nodes-and-credentials.ts:658-664);
  - credential types have no namespace at all:

```ts
// packages/cli/src/load-nodes-and-credentials.ts:674
 * Credential types live in one flat namespace (unlike node types, which are
 * prefixed with the package name). A second definition replaces the first, so
 * reject the package that comes later, or log a warning when it must keep loading.
```

  It already happened: a core credential and a community package both chose `braveSearchApi`; fixed with a hard-coded override table that calls itself "a temporary fix" (same file :57-73).
- **The version is a JS number**, so `2.10 === 2.1`:

```ts
// packages/nodes-base/nodes/Postgres/Postgres.node.ts:19
// The keys are numbers, so a `2.10` key is the number 2.1 and would silently replace 2.1.
// The version after 2.9 must not be 2.10.
```

- Contract version for third-party packages: `n8n.n8nNodesApiVersion` in package.json; missing = legacy level 1, malformed = incompatible (packages/workflow/src/nodes-api-version.ts:37-53).

## 3. Parameters

- Schema = hand-written array `properties: INodeProperties[]` (IF:2355), 23 property types (IF:2131). It is **not** connected to the code that reads it: `this.getNodeParameter('operation', i) as string`. 11,872 `getNodeParameter(` calls, at least 6,487 of them cast by hand with `as X`.
- `INodePropertyTypeOptions` (IF:2191-2231) is a flat bag for all types; which option is valid for which type is written in comments ("Supported by: string") and the bag ends with `[key: string]: any`.
- **Conditional visibility**: `displayOptions: { show/hide: { otherParam: [values] } }` (IF:2320) with magic keys `@version`, `@tool`, `@feature` and `_cnd` operators (IF:2301-2313). 11,724 occurrences. Credentials have a separate, weaker copy of the type (IF:2338-2353).
  - Order of keys matters: packages/nodes-base/AGENTS.md:20 tells authors to put `@version` first in `displayOptions.show` because of "an expression-evaluation ordering bug".
- **Dynamic options**: by method *name* — `typeOptions.loadOptionsMethod: 'getTables'` (2,017 uses), `searchListMethod` (357), `resourceMapperMethod`; dependents by name with `loadOptionsDependsOn: [...]` (660). Because names are strings, a build script has to cross-check them: packages/nodes-base/scripts/validate-load-options-methods.js, fed by `__loadOptionsMethods` "only for validation during build" (IF:3423).
- `resourceLocator` (399 uses): value = `{mode: 'list'|'id'|'url', value, cachedResultName}`; solves "pick from list OR paste an id OR expression". `resourceMapper` (51 uses): the **external table schema is stored inside the workflow document** (`ResourceMapperValue` IF:4811), with documented problems about stale schema in its options (IF:2233-2280).
- Two nested types carry their own version because the node version was not enough: `FilterTypeOptions.version: 1 | 2 | 3 | {}; // required so nodes are pinned on a version` (IF:2287).
- **Expressions**: any string starting with `=`. Evaluated lazily, per item, on each `getNodeParameter(name, itemIndex)` call (packages/core/src/execution-engine/node-execution-context/node-execution-context.ts:528-603, which includes a special case for one node, Set, at :584-588). `noDataExpression: true` forbids an expression on a parameter; it is opt-in.
- Structure itself can be an expression. The Agent's *inputs* are a serialized function:

```ts
// packages/@n8n/nodes-langchain/nodes/agents/Agent/V3/AgentV3.node.ts:36
inputs: `={{ ((hasOutputParser, needsFallback) => {
	${getInputs.toString()};
	return getInputs(true, hasOutputParser, needsFallback);
})($parameter.hasOutputParser === undefined || …) }}`,
```

  Nothing else can read that, so the same fact is written a second time, as data, in `builderHint.inputs` directly below (:43-54). Same pattern for Webhook outputs; the engine keeps native copies of the templates (`WEBHOOK_RESOLVERS`, IF:3501-3524, with a removal TODO).
- The loader injects parameters nobody declared (poll times, CORS, request options): `applySpecialNodeParameters` packages/core/src/nodes-loader/directory-loader.ts:410.

## 4. Dependencies on credentials / connections

- **A separate slot list**, not a parameter: `description.credentials: [{ name: 'postgres', required: true, displayOptions, testedBy }]` (IF:2966). `name` is the credential *type*, there is no slot name.
- Stored as `node.credentials: { [credentialType]: { id, name } }` (IF:1905-1917). The key is the type, so **two credentials of the same type on one node cannot be expressed** (e.g. copy from Postgres A to Postgres B). The TODO is in the type: "Later also has to be possible to add multiple ones with the name name" (IF:2114).
- Conditional credential: an `authentication` option parameter + one slot per option with `displayOptions` (packages/nodes-base/nodes/Google/Drive/GoogleDriveTrigger.node.ts:33-73); about 100 node files use it.
- **HTTP Request (auth chosen in the form)** breaks the slot model. The credential type is the *value of a parameter*:
  - parameter type `credentialsSelect` with filters `extends:oAuth2Api`, `has:authenticate` (packages/nodes-base/nodes/HttpRequest/V3/Description.ts:167-240);
  - the engine must know these parameter names globally: `const CREDENTIAL_TYPE_PARAMETERS = ['nodeCredentialType', 'genericAuthType']` packages/workflow/src/node-helpers.ts:706;
  - "which credentials does this node use?" may have no answer: `getActiveCredentialTypes(...): Set<string> | null` — "or `null` when the active set cannot be determined statically" (packages/workflow/src/node-helpers.ts:612-629);
  - access control has a hard-coded exception: "Hardcode for now for security reasons that only a single node can access all credentials" (node-execution-context.ts:367-370; list of 4 in packages/core/src/constants.ts:18-23). The answer to that is an opt-in flag on the credential, `restrictToSupportedNodes` (IF:495);
  - execution = ten-branch if/else on the generic type (packages/nodes-base/nodes/HttpRequest/V3/HttpRequestV3.node.ts:132-245) plus a table of per-service OAuth quirks for about 20 credential types that lives in the HTTP node instead of on the credentials (packages/nodes-base/nodes/HttpRequest/GenericFunctions.ts:198-263).
- New by-alias read `getRuntimeCredential(alias)` (IF:1455) shows the need for named slots.

## 5. Long-lived resources

- **No concept in the contract.** A pool is a module-level singleton that a node may use: `ConnectionPoolManager` packages/nodes-base/utils/connection-pool-manager.ts:5-178. Constructed for Postgres (whose `configurePostgres` is shared by the PG nodes, PGVector and Postgres chat memory), Oracle, and the Oracle vector store.
- Key = sha1 of decrypted credentials + nodeType + nodeVersion + `poolKeyExtras` (:82-99). TTL 5 minutes, sweep each minute (:7-11).
- Defects visible in the code:
  - race: the map is filled only after `await options.fallBackHandler(...)` (:103-131), so two concurrent first calls create two pools and the second replaces the first;
  - the key is incomplete: `poolKeyExtras` holds only `largeNumbersOutput` (packages/nodes-base/nodes/Postgres/transport/index.ts:252), while `connectionTimeout` and `delayClosingIdleConnection` also shape the pool (:70-76), so the first caller decides for everybody;
  - closing is per branch: only the SSH branch registers an abort listener that calls `db.$pool.end()` (:232-242); the normal branch returns `{ db, pgp }` (:164-167) with no close hook. Whether idle sockets still close through driver idle timeouts: UNVERIFIED;
  - closures leak contexts: "Must stay at module scope. Pools outlive the execution in pg-promise's global registry, so an inline handler would pin the whole execution context via `this`" (:45-46);
  - rotation = new hash = new pool; the old one lives until TTL. No invalidation call.
- Everyone else connects per execution: MongoDb.node.ts:265/1026, Redis.node.ts:552-708, MicrosoftSql.node.ts:301, Snowflake.node.ts:251, Kafka producer connect/disconnect per run. SSH tunnels have **another** registry in core: packages/core/src/execution-engine/ssh-clients-manager.ts.
- Per-execution lifetime exists only for AI sub-nodes: `SupplyData { response: unknown; closeFunction? }` (IF:2764-2769).

## 6. Credentials contract

`ICredentialType` IF:448-506. Good part: **injection is data, not code**.

```ts
// packages/nodes-base/credentials/MetabaseApi.credentials.ts:52-81 (abridged)
async preAuthentication(this: IHttpRequestHelper, credentials) { /* POST /api/session */ return { sessionToken: id }; }
authenticate: IAuthenticateGeneric = {
	type: 'generic',
	properties: { headers: { 'X-Metabase-Session': '={{$credentials.sessionToken}}' } },
};
test: ICredentialTestRequest = {
	request: { baseURL: '={{$credentials?.url}}', url: '/api/user/current' },
};
```

- ~200 credential files declare `authenticate` (35 as a function). This is what lets the HTTP node reuse any service credential.
- Refresh: the engine finds the cached field by scanning for a *hidden property with `typeOptions.expirable`* (packages/cli/src/credentials-helper.ts:212-214), calls `preAuthentication`, and saves the token only if the returned object contains that property name; otherwise it returns `undefined` with no error (:229-235). A second in-memory variant is at :265-285. OAuth2 refresh is separate, 401-driven, in core. No lock around refresh was seen in this method (UNVERIFIED elsewhere).
- Inheritance `extends = ['oAuth2Api']` merges property lists: 80 files extend oAuth2Api, 23 googleOAuth2Api, 12 microsoftOAuth2Api. A child overrides by re-declaring a hidden property with an expression default (packages/nodes-base/credentials/GoogleSheetsOAuth2Api.credentials.ts:56). The parent now contains an "inert" hidden anchor property only so children can order their fields (packages/nodes-base/credentials/OAuth2Api.credentials.ts:94-95: "Hidden ordering anchor … Inert here").
- Test is a request description (`test`) or a function on the *node* (`methods.credentialTest` + `testedBy`), two places.

## 7. Kinds of nodes

One interface, kinds are recognised by which optional method exists.

- **Webhook trigger** (Github): `webhooks[]` descriptor whose fields are all `string | expression` (IF:3526-3542) + `webhookMethods.default.{checkExists, create, delete}` + `webhook()`. External id is kept in an untyped bag: `const webhookData = this.getWorkflowStaticData('node')` … `delete webhookData.webhookId` (packages/nodes-base/nodes/Github/GithubTrigger.node.ts:639-790). `getWorkflowStaticData` is used in 109 files.
- **Polling** (Google Drive): `polling: true` + `poll()`; the author reads and writes the cursor in the same bag (GoogleDriveTrigger.node.ts:430-555). The engine later added a staged cursor so it commits together with the emitted run (packages/core/src/execution-engine/poll-cursor-hooks.ts:15) and drops results of a superseded registration (`isCurrent`, packages/core/src/execution-engine/poll-trigger-executor.ts:77-117).
- **Stream trigger** (Postgres LISTEN): `trigger()` returns `{ closeFunction, manualTriggerFunction }` (IF:2544); PostgresTrigger.node.ts:300-396 opens a connection, LISTENs, and must UNLISTEN/DROP in `closeFunction`.
- **Wait**: `class Wait extends Webhook`, 4 modes in one node; calls `await context.putExecutionToWait(waitTill, options); return [context.getInputData()]` (packages/nodes-base/nodes/Wait/Wait.node.ts:631-638). Suspension is a **side effect** and the function still has to return some output.
- **Human approval (sendAndWait)**: an *operation* added to ordinary integration nodes. 7 `*.node.ts` files import the shared description directly (Slack, EmailSend, WhatsApp, Telegram, Gmail, Google Chat, Chat); Teams, Outlook, Discord and GitHub also call `putExecutionToWait` from their operation files. Each host mixes in shared description and handler: `webhooks: sendAndWaitWebhooksDescription` and `webhook = sendAndWaitWebhook` (packages/nodes-base/nodes/Google/Gmail/v2/GmailV2.node.ts:82, 183, 207-209). The whole Gmail node becomes webhook-capable because of one operation. Shared code: packages/nodes-base/utils/sendAndWait (1193 lines).
- **Loop** (SplitInBatches): the node keeps *all items* in `this.getContext('node')` and is re-entered by a back edge (packages/nodes-base/nodes/SplitInBatches/v3/SplitInBatchesV3.node.ts:88-186).
- **Streaming / paging**: `sendChunk(type, itemIndex, content)` and `isStreaming()` sit on the general execute context (IF:1478-1479) and are used by 3 source files (RespondToWebhook, ToolsAgent V2, an agent helper). Paging of HTTP results exists as data in declarative routing (`pagination`, IF:757 and `paginate`, IF:3197) and as a helper in HttpRequest; no engine-level "page" step.
- **AI agent + tools**: sub-nodes are connected by typed edges (`ai_tool`, `ai_languageModel`, `ai_memory` … IF:3262-3276); a sub-node implements `supplyData()` and returns `{ response: unknown }`, a live object. Agent v3 changed to *return a request*: `EngineRequest { actions, metadata }`, and is called again with `EngineResponse` (IF:2836-2914; AgentV3.node.ts:144-149). So tool calls became visible steps.
- **`usableAsTool: true`** (281 files): a normal node becomes an agent tool with no extra code. Mechanics: the description is deep-copied and `item.description.name += 'Tool'` (packages/cli/src/tool-generation/ai-tools.ts:33). Workflows save `gmailTool`, a type with no implementation, resolved by **stripping the suffix**:

```ts
// packages/cli/src/node-types.ts:86
resolveBaseName(nodeTypeName: string) {
	const isSyntheticTool = nodeTypeName.endsWith('Tool') &&
		!this.loadNodesAndCredentials.recognizesNode(nodeTypeName) && …
```

  The tool's input schema is parsed out of `$fromAI('key', 'desc', 'type')` calls inside expression strings (packages/core/src/execution-engine/node-execution-context/utils/create-node-as-tool.ts:44-104).
- **Operation annotations** (new): `annotations?: { effect: 'read'|'write', destructive, idempotent }` on a node or on one *option of the operation parameter* (IF:2478-2485). Resolution is conservative: an operation chosen by an expression gets the strictest merge (packages/workflow/src/node-annotations.ts:34-50, 131-140). Engine v2 uses it to decide if a step may run again after a worker crash: "A node is not idempotent when its node type declares nothing, or when an expression selects the operation" (packages/@n8n/node-engine-compatibility/src/node-idempotency.ts:3-12). Only 17 files annotate so far.

## 8. Versioning and migration

- Light: `version: [2, 2.1, …]` and `if (nodeVersion >= 2.3)` inside the code. Full: `VersionedNodeType` with a class per major (64 files).
- Cost, measured: **341 runtime comparisons in 173 files**, plus **541 `'@version'` conditions in 147 files**. Google Sheets alone: 21 comparisons + 23 `@version` gates; class V2 serves typeVersion 3 … 4.7 (packages/nodes-base/nodes/Google/Sheet/GoogleSheets.node.ts:61-73). Longest lists: 13 versions (Agent), 10 (Postgres, ChainLlm).
- **No author hook to migrate saved parameters.** A saved node stays on its `typeVersion` for ever; the code of every version ships for ever.
- New generic helper: `carryOverNodeParameters` — "A value that the target version does not accept is set aside and not converted" (packages/workflow/src/node-helpers.ts:1822-1829) → `{ parameters, setAside, changedDefaults, issues, droppedCredentials }` (IF:3013-3054). Only consumer found: the AI builder, packages/@n8n/instance-ai/src/tools/workflows/node-version-changes.ts:220.
- **Defaults are not saved**, so a new default changes old workflows silently: "It does not store a value that is equal to the default. A change that alters one of these breaks the saved workflows" (packages/@n8n/n8n-node-codegen/README.md:231, table :247-258). The codegen has a CI command that compares two generated nodes and fails on such changes (`generate --check --base`).
- `features` / `@feature` (IF:2315, 3429) were added to replace version checks with named flags; 0 uses in nodes at this commit.

## 9. Registry / catalog

- Build step `packages/core/bin/generate-metadata` instantiates every class and dumps `dist/types/nodes.json`, `types/credentials.json`, `known/*.json`, `methods/{defined,referenced}.json`. Runtime (`LazyPackageDirectoryLoader`) reads JSON and `require`s a class on first use. The UI needs only the JSON.
- Class name must equal the file name (packages/core/src/nodes-loader/directory-loader.ts:152-156). Functions are lost in JSON, so anything the UI must evaluate has to be a string expression (cause of the `getInputs.toString()` trick).
- `usableAsTool` and HITL variants are fabricated in the registry (packages/cli/src/tool-generation/hitl-tools.ts:19-24, 170), not by authors.

## 10. Testing

- Standard: `NodeTestHarness` (packages/core/nodes-testing/node-test-harness.ts:47), used by 704 test files: a `workflow.json` + credentials map + `nock` HTTP mocks, compare node output with pinned data in the same JSON. The unit is a workflow, not a function.
- Trigger helpers `testTriggerNode`, `testWebhookTriggerNode`, `testPollingTriggerNode` (packages/nodes-base/test/nodes/TriggerHelpers.ts:77, 182, 286) build a fake context with a mock.
- Community authors get lint rules and a dev server from node-cli; no contract test-kit found.

## 11. Scars (most valuable)

1. **Suspension as a side effect.** Engine v2 is a rewrite whose step result is an exclusive union (`outputs | wait | subExecution | actions`, each arm sets the others to `never`): packages/@n8n/engine/src/dependencies/external-dependencies.ts:148-173. Its ADR lists ~15 node types that call `putExecutionToWait`, and records a remaining cost: "The graph does not mark a step as a wait. The engine learns about a wait only when the step runs. Therefore the engine cannot make start-time checks" (packages/@n8n/engine/docs/adr/ADR-20260902-steps-declare-waits.md:150-156). The package README says it is under development, not for production.
2. **What the old contract allows and the new engine must refuse.** packages/@n8n/workflow-engine-check has 49 reason codes (packages/@n8n/workflow-engine-check/src/types.ts:6-54). Permanent ones come from *structure chosen by an expression*: Merge mode, SplitInBatches options and batch size ("Engine v2 needs the mode before the workflow runs", packages/@n8n/workflow-engine-check/src/converter-rules.ts:68, 116, 137). Also refused: triggers that hold a broker message until the run ends (Kafka, RabbitMQ, AMQP, MQTT: packages/@n8n/workflow-engine-check/src/node-type-denylist.ts:45-48), about 36 AI nodes with live in-process objects, community nodes.
3. **Re-entry from the top.** `executeWorkflow()` from any node "runs again from the top when the sub-execution ends, which is safe only for a node whose work before the call has no side effect" → only one node type may call it (packages/@n8n/node-engine-compatibility/src/errors.ts:149-160).
4. **Suffix-named types** (`…Tool`, `…HitlTool`) leak into saved workflows and into logic: `nodeVersion >= 4.6 && type.endsWith('Tool')` in HttpRequestV3.node.ts:247.
5. **Numeric versions** (section 2) and **version `if`s** (section 8).
6. **Untyped seams**: interfaces.ts disables `no-explicit-any` on line 1; `getWorkflowStaticData`, `getContext`, `SupplyData.response: unknown`; the `index` key of an item "was added by accident" (IF:2087); contexts are god objects with admitted TODOs "Create later own type only for Config-Nodes" (IF:1426, 1483).
7. **Duplicate concepts**: two node base contracts, two versioning mechanisms, two credential test places, two connection registries, three ways to list options, four AI-tool forms (native tool node, `usableAsTool`, HITL tool, `supplyData` wrapper).
8. Missing-credential message for an optional slot is wrong: throws "Node does not require credentials" (node-execution-context.ts:435).

## 12. For Nebula

**Steal**
1. Step result as an exclusive sum type, including `wait` and `actions` (tool calls) as *returned values* — external-dependencies.ts:148-173, IF:2874.
2. Per-operation effect annotations with a safe default and "expression ⇒ strictest" — packages/workflow/src/node-annotations.ts:34-50, node-idempotency.ts:3-12.
3. Credential owns injection + test as data, so one HTTP node can use every credential — MetabaseApi.credentials.ts:67-81.
4. `resourceLocator` (list / id / url) as a first-class value — 399 uses; and `carryOver`'s report shape (`setAside`, `changedDefaults`, `droppedCredentials`) — IF:3013-3054.
5. CI check that diffs the old and new schema and fails on changes that break saved documents — n8n-node-codegen/README.md:231-258.

**Must not copy**
1. Credential slot keyed by credential *type* (IF:1905-1917): no two of a kind, no static answer for HTTP (`null`, packages/workflow/src/node-helpers.ts:612-629).
2. Module-singleton pools hidden from the engine (connection-pool-manager.ts:82-131).
3. Version checks spread in code and UI schema (341 + 541 places) with no migration function; defaults not stored.
4. Structure (ports, credentials, batch size, mode) that may be an expression (AgentV3.node.ts:36-41; converter-rules.ts:68-137).
5. Parameters declared as data and read by string name with a cast (6,487 `as` casts), and options/dependents linked by string names that need a separate validator script.
