# Pipedream — how a component is modelled (source study)

- Repo: `github.com/PipedreamHQ/pipedream`, SHA `0241cc942c3ae807a6383fe31b340bf2d46268e6` (2026-12-17). All `path:line` are relative to that repo root; `C/` = `components/`.
- The execution platform, the auth store and the workflow engine are **closed**. The repo holds components, the types package (`types/`), the shared runtime library (`platform/`), the Connect SDK (`packages/sdk`) and an open form engine (`packages/connect-react`). Anything about the server side is marked UNVERIFIED.
- Counts come from read-only scripts over `components/` (regex-based, so ±1%); method given where it matters.

**One-paragraph model.** A component is a plain JS object: `{ key, version, type, props, methods, hooks, run }`. *Everything it needs is a prop*: user fields, the account (`type: "app"`), the timer, the HTTP endpoint, the key-value store. An "app" file holds the API client and reusable field definitions. Dynamic forms are arbitrary async JS returning more props. It scaled to ~15k components by copy, spread and convention, with almost no static checking.

**Scale:** 3,399 app directories; 11,916 actions; 3,330 sources. Median action 53 lines, median source 36.

## 1. Unit of authoring

Smallest source (11 lines), `C/todoist/sources/new-or-modified-project/new-or-modified-project.mjs`:
```js
import common from "../common-project.mjs";
export default {
  ...common,
  key: "todoist-new-or-modified-project",
  name: "New or Modified Project",
  description: "Emit new event for each new or modified project. […]",
  version: "0.0.12",
  type: "source",
};
```
- Smallest action: 16 lines (`C/timetonic/actions/create-row`). Typical: `C/postgresql/actions/execute-custom-query` 33 lines, `insert-row` 73, `C/salesforce_rest_api/actions/create-record/create-record.mjs` 41.
- Largest action: `C/pdfcrowd/actions/html-to-pdf` 944 lines (623 of them `additionalProps`). Largest source: `C/gmail/sources/new-email-received/new-email-received.mjs` 746.
- Three kinds of file: *app* (`type: "app"`, client + `propDefinitions`), *action*, *source*. App methods are the shared client; 1,467 of 3,402 app files have a literally empty `propDefinitions: {}`.

**Reuse is object spread.** 5,881 component files import something from a `common` path; 3,520 spread a common/base object; 1,437 files spread `….props`. Typical chain: `C/postgresql/sources/common.mjs` (82 lines: props `postgresql`, `db`, `timer`; cursor helpers) → `new-row.mjs:3-12` `...common, props: { ...common.props, … }, methods: { ...common.methods, … }`.
- "Abstract methods" are functions that throw: `C/github/sources/common/common-webhook.mjs:29-34` (`throw new Error("getWebhookEvents is not implemented")`). 571 files contain "not implemented". A missing override is discovered at run time.
- Forgetting `...common.methods` drops the base silently, because spread is shallow (language semantics; nothing in the types prevents it).

## 2. Identity

- `key: "<app>-<slug>"` and `version: "x.y.z"` are string literals inside the object. Folder, file name and key must match; enforced in CI by a regex over the source text (`scripts/findBadKeys.js:8-11`, folder/file/key comparison at the end of `checkPathVsKey`), plus `scripts/findDuplicateKeys.js` (duplicates now: 0) and `scripts/checkComponentAppProp.js:9-17`, which imports the module and requires an app prop of its own directory.
- Even listing keys and versions is `grep 'version: ".*"' | sed` (`scripts/get_all_component_keys_and_versions.sh:11-25`).
- Rename = new component; no alias or redirect mechanism found (searched `alias`, `renamed`, `replacedBy`, `supersede`).
- A deleted component still holds a version floor in the registry (comment in `.github/workflows/component-registry-version-check.yaml`).

## 3. Parameters (props)

Schema = a hand-written data object per prop (`type: "string" | "integer" | "boolean" | "object" | "string[]" | "app" | "sql" | "dir" | "alert" | "$.interface.*" | "$.service.db"`), plus `label, description, optional, default, options, secret, hidden, disabled, static`. `alert` (223 files) is a *text block implemented as a prop*.

**Reusable fields with explicit dependency mapping** — the best idea in the repo, 26,413 uses. Definition (`C/postgresql/postgresql.app.mjs:21-28`):
```js
table: {
  type: "string", label: "Table", description: "Database table",
  async options({ schema }) {
    return this.getTables(this._getNormalizedSchema(schema));
  },
},
```
Use (`C/postgresql/sources/new-row/new-row.mjs:19-27`):
```js
table: {
  propDefinition: [ common.props.postgresql, "table", (c) => ({ schema: c.schema }) ],
},
```
The definition states what it needs (`{schema}`), the use site wires local names to it, and any attribute (`label`, `optional`, …) can be overridden locally. Guidelines make this mandatory for anything used twice (`.github/pipedream-component-guidelines.md:178-254`).

**Dynamic options.** `async options({ page, prevContext, …mapped })` — 4,363 occurrences in 1,582 files; returns strings, `{label, value}` pairs or `{ options, context }`. Paging is part of the contract (`page`, or `prevContext`, 344 files): `postgresql.app.mjs:50-60`. `withLabel: true` (104) stores the label next to the value, and the SDK carries a wrapper `__lv` for it (`packages/sdk/src/shared/component.ts:2-55`); components then need `this.db_type?.value || this.db_type` (`C/database/actions/query-sql-database/query-sql-database.mjs:93,126`).

**Conditional / dynamic forms: `reloadProps` + `additionalProps`.** `reloadProps: true` marks a prop whose change re-runs `async additionalProps(previousPropDefs)`, which returns more props and may mutate the existing ones.

| Measure | Value |
|---|---|
| Files with `reloadProps` | 455 (580 occurrences), ~3% of components |
| Files defining `additionalProps` | 422 (453 mention it) |
| — remote schema (awaits an API in the body) | 185 |
| — local conditional fields | 162 |
| — N repeated rows driven by a counter | 24 |
| — other (validation only, sync builders) | 51 |
| Also mutate `hidden`/`optional` of existing props | 57 |
| Body size | median 21 lines, max 623 |

(Classification is a heuristic on the function body; read it as proportions.)
- *Remote schema* — the legitimate case: `C/shopify/actions/create-metaobject`, `C/sendinblue/actions/add-or-update-contact`.
- *Local conditional* — pure data written as code: `C/openai/actions/create-image/create-image.mjs:54-92` (`if (this.model !== "dall-e-3") props.n = …; else props.quality = …`). 162 bodies express what a tagged union or a `show if` would.
- *Repeated rows* — there is no list-of-objects prop, so the form asks for a count and generates numbered flat fields (`C/quickbooks/actions/create-invoice/create-invoice.mjs:114-143`):
```js
props.numLineItems = { type: "integer", label: "Number of Line Items", reloadProps: true, … };
for (let i = 1; i <= this.numLineItems; i++) {
  props[`item_${i}`]   = { type: "string", label: `Line ${i} - Item ID`, options: async (…) => … };
  props[`amount_${i}`] = { type: "string", label: `Line ${i} - Amount` };
}
```
  and `run` reassembles them from `this["item_" + i]` (`:148-161`). A second branch offers the same data as a `string[]` of JSON objects (`:106-112`), so `run` handles both. JSON-in-a-string is common: 712 files use a `parseObject/parseJson` helper.

**Expressions.** Components receive evaluated values; the template engine is in the closed platform (UNVERIFIED).

## 4. Dependencies

- An account is a prop: `postgresql` (shorthand for the imported app object) or `{type: "app", app: "postgresql"}`. In `run` it becomes `this.postgresql` = app methods + `$auth`. Stored value is `{ authProvisionId }` (`packages/sdk/src/shared/component.ts`, PropValue mapping `:233-253`). The engine sees it by scanning `props` for `type: "app"`.
- The same slot mechanism supplies infrastructure: `db: "$.service.db"` (1,230), `timer: "$.interface.timer"` (904), `http: "$.interface.http"` (479), `$.interface.apphook` (54), `type: "dir"` (342), `type: "sql"` whose dialect comes from `auth: { app }`. One list of declared needs, visible before the run.
- Two accounts in one component: possible, nearly unused. Only **2 of ~15,246** components import more than one app: `C/database/actions/query-sql-database` and `C/gmail/actions/update-org-signature`.
- *Conditional* account: not in the contract. `query-sql-database.mjs:60-121` spreads six apps as hidden props and flips flags by hand:
```js
async additionalProps(prev) {
  const db_type = this.db_type?.value || this.db_type;
  prev.snowflake.hidden = db_type !== "snowflake";
  …                                       // ×6, then the same ×6 for .disabled
  prev.sql.auth.app = db_type;
```
  and `run` does `this[db_type].executeQuery(…)` (`:126-128`).

## 5. Long-lived resources

- **None in the contract.** Every query opens and closes a client: `postgresql.app.mjs:128-144, 197-211` (`new pg.Client(config)` → `connect` → `query` → `finally end`). Deploying one `new-row` source runs three of them (`new-row.mjs:44-57`: primary key lookup, uniqueness check, initial rows).
- `slack_v2.app.mjs:307-315` builds a new `WebClient` per call.
- Consequently no rotation or leak problem, and no way to express pool, transaction or prepared statement across calls. Whether the platform keeps a warm process between invocations: UNVERIFIED.
- "Optional interfaces" for SQL apps are stub methods spread from the platform library that throw `ConfigurationError("… not implemented")` (`platform/lib/sql-prop.ts:34-60`, `sql-proxy.ts`).

## 6. Credentials

- Open source side: a component reads untyped `this.$auth.<name>`. Names in app files: `api_key` 1,103, `oauth_access_token` 495, `api_token` 187, and a long tail. Schema, OAuth endpoints and refresh live in the closed platform; only 10 app files mention `client_secret`/`refresh_token`.
- No `test` or `refresh` member on an app. Injection is by hand: each app writes `_headers()` / `_makeRequest()` (pattern prescribed in `.github/pipedream-component-guidelines.md:380-455`).
- **One app = one auth method.** A second method means a second app and a copy of the components: 45 directories with suffixes such as `_oauth, _custom_app, _developer_app, _api_key, _sandbox, _service_account, _bot, _v2` (`airtable_oauth`, `notion_api_key`, `slack_bot`, `snowflake_oauth`, `quickbooks_sandbox`).
- To avoid literal copies, 253 files call `adjustPropDefinitions`, which rewrites the app inside `propDefinition` tuples (`C/shopify_developer_app/common/utils.mjs:1-40`):
```js
const [ , ...otherDefs ] = propDefinition;
return [ key, { propDefinition: [ app, ...otherDefs ], ...otherValues } ];
```
  Used by 22-line wrappers with their own `key` and `version` (`C/shopify_developer_app/actions/create-product/create-product.mjs`).
- Slack: one connection holds two tokens, chosen per call by a flag (`C/slack_v2/slack_v2.app.mjs:266-276`).
- Credential outside the system: Gmail's webhook mode asks the user to paste a service-account JSON into an ordinary string prop (`C/gmail/sources/new-email-received/new-email-received.mjs:51-57, 162-168`), not marked `secret` there.

## 7. Kinds of nodes

Two authored kinds; the difference is which *interface props* and `hooks` are present.

| Kind | Members beyond a plain action |
|---|---|
| Action | `run({ $, steps })`; `$.export("$summary", …)`; `annotations` |
| Poll source | `timer: $.interface.timer`, `db: $.service.db`, `dedupe`, `this.$emit(event, {id, summary, ts})` |
| Webhook source | `http: $.interface.http`, `hooks.activate/deactivate` create and remove the subscription, `db` holds its id; `customResponse: true` (204) to answer by hand |
| Vendor event bus | `$.interface.apphook` with event names (54, e.g. `C/discord/sources/new-message`) |
| First run / backfill | `hooks.deploy` emits historical events |
| Human wait | `$.flow.suspend/rerun/delay` typed at `types/src/index.ts:88-103`; **0 uses** in ~15k components |
| Streaming, batch/paged actions | not found (searched types and `components/`) |
| Loop, branch, sub-workflow, AI agent | not in this repo (closed engine) |

Webhook source skeleton — `C/github/sources/common/common-webhook.mjs:39-82` (quoted parts):
```js
async createWebhook() { … url: this.http.endpoint, events: this.getWebhookEvents() …
  this._setWebhookId(response.id); }
hooks: {
  async deploy()     { await this.requireAdminPermission(); await this.loadHistoricalEvents(); },
  async activate()   { await this.createWebhook(); },
  async deactivate() { await this.removeWebhook(); },
}
```
**Dedupe as data.** `dedupe: "unique" | "greatest" | "last"` (2,935 / 18 / 3; 374 sources without). The type of the source forces an `id` on emitted metadata when `dedupe` is set (`types/src/index.ts:353-369`: `DedupedSource` uses `IdEmitFunction`, `NonDedupedSource` has `dedupe?: never`). Rare case of real type safety here.

Cursor discipline is still manual: `C/postgresql/sources/common.mjs:68-74` emits each row without awaiting, then stores `lastResult`. GitHub keeps its own bounded id list, trimmed above 1,000 (`common-flex.mjs:57-62`).

**Trigger kind decided while rendering the form.** `C/github/sources/common/common-flex.mjs:18-49`: `additionalProps` calls the GitHub API and returns `http` if the user is a repo admin, otherwise `timer`. Permission changes later do not change the stored kind.

**AI tools.** Actions double as agent (MCP) tools (`.github/pipedream-component-guidelines.md:316-331`). Two additions to the contract: `ai: "optimized"` (2,623 files) and `annotations: { readOnlyHint, destructiveHint, idempotentHint, openWorldHint }` (`types/src/index.ts:379-401`), present in 11,888 files, applied in bulk from CSV by a script that also bumps every version (`scripts/tool-annotations/`).
- **Dynamic options do not survive the move to agents on their own**: **1,644 actions (14% of all)** are wrappers that expose one `options()` loader as a tool. `C/abyssale/actions/list-template-id-options/list-template-id-options.mjs:18`:
```js
const options = await abyssale.propDefinitions.templateId.options.call(this.abyssale);
```
- `reloadProps/additionalProps` do not fit agents: the guidelines prefer `async options()` "because it works across both the workflow UI and agent (MCP) contexts" (`pipedream-component-guidelines.md:301-312`).
- The salesforce rework shows the result: `create-record.mjs:20-31` takes `objectType` and free-form `fields: object`, and tells the model in prose "Use **Describe Object** to discover valid field names".

## 8. Versioning and migration

- One version per key in the repo; older ones exist only in the registry (closed). Distribution by major: `0.x` 14,616, `1.x` 526, `2.x` 85, `3.x` 5. For ~96% of components semver carries no compatibility signal, although the guidelines define major as "removed or renamed prop" (`pipedream-component-guidelines.md:73-87`).
- Migration of saved parameters: **not found** (searched `migrat`, `previousVersion`, `upgrade`). Version-ifs inside components: none found; a breaking change means a new version that users adopt by hand (UNVERIFIED how the UI offers it).
- A shared `common` change touches every dependent: CI diffs files and flags every dependent without a bump (`.github/workflows/components-pr.yaml:12-43`, custom action `git-diff-on-components`). The guidelines admit false positives, call the check "advisory" and say "a patch bump is always acceptable as a way to satisfy the workflow" (`:89-101`). Versions such as `0.0.17`, `1.0.16`, `3.0.8` therefore count edits.
- Dependencies are pinned in import specifiers (`got@13.0.0`), so local tooling needs a loader to strip them (`scripts/version-strip-loader.mjs`).

## 9. Registry and catalog

- Published schema type: `V1Component.configurable_props` (`packages/sdk/src/shared/component.ts`). Static props are extracted at publish (closed; UNVERIFIED how).
- Anything dynamic runs author code on the server on every interaction. The client keeps a server-side state id `dynamicPropsId`, puts only `reloadProps` props into the query key, and documents oscillation and races in comments (`packages/connect-react/src/hooks/form-context.tsx:198-281`).
- Vendor-specific prop types leaked into the core SDK: `$.airtable.baseId / tableId / viewId / fieldId`, `$.discord.channel[]` (`packages/sdk/src/shared/component.ts:178-206`).

## 10. Testing

- 2 test files in `components/` (`servicenow*/common/*.test.mjs`) for ~15k components.
- `test-event.mjs` (1,211) is a static sample event for the UI, not a test.
- The checks are ESLint rules for the presence of fields (109 components carry `eslint-disable pipedream/*`), the key regexes and human review with a 745-line guideline document.

## 11. Scars

1. **Everything is `any`.** `types/src/index.ts:330-332`:
```ts
type PropThis<Props> = {
  [Prop in keyof Props]: Props[Prop] extends App<Methods, AppPropDefinitions> ? any : any
};
```
   Both branches are `any`. Consequence in a flagship app: `postgresql.app.mjs` passes `errorMsg` *inside* the query object in five methods (`:337, 353, 374, 410, 436`), while `executeQuery(query, errorMsg = "")` (`:197`) expects a second argument. Callers such as `C/postgresql/actions/delete-rows/delete-rows.mjs:63-70` prepare "Row not deleted due to an error. " and it is never shown.
2. **Types lag the runtime.** `reloadProps`, `useQuery`, `withLabel` and the prop types `dir`, `sql`, `alert` do not occur anywhere in `types/src/index.ts` (`UserProp` is at `:229-240`; grep gives 0 hits), although all are in use. SDK comments: "XXX don't actually apply to all, fix", "XXX fix duplicating mapping" (`packages/sdk/src/shared/component.ts:2-55, 233-253`), "could be typed…" (`types/src/index.ts:147-156`).
3. **Form rendering with side effects.** Gmail's `additionalProps` (`new-email-received.mjs:135-364`) creates a Pub/Sub topic (`:277`), sets an IAM policy (`:300-309`), registers the mailbox watch (`:342`) and stores the result as hidden props (`:343-352`). For "new" topics the name is a fresh `uuidv4()` on every call (`:203-217`), so each form reload that reaches this point creates another topic (inference from the code).
4. **Validation smuggled into the form hook**: `common-webhook.mjs:18-21` defines `additionalProps` only to throw when the user is not an admin, and returns `{}`.
5. **Apps duplicated per auth method** (45 directories) with a tuple-rewriting helper (253 files).
6. **Abstract methods that throw** (571 files) and `ConfigurationError` thrown from `run` for requirements the schema cannot express (1,562 files), e.g. "Must provide lineItems, and customerRefValue parameters" (`create-invoice.mjs:165-167`), "Line Item DetailType must be …" (`:173-177`).
7. **Flow control by exception**: `$end()` throws (`platform/lib/index.ts:175-181`). Same file: XXX comments about loose validation of `$send` payloads (`:74, 158, 211`).
8. **Tool wrappers**: 1,644 near-identical actions to compensate for loaders that agents cannot call (§7).
9. Unused surface: `$.flow.suspend/rerun` typed and never used in components; `disabled` used 3 times.

## 12. For Nebula

**Worth stealing**
1. `propDefinition`: field definitions owned by the app, with an explicit mapping from the local parameters to what the loader needs (`postgresql.app.mjs:21-28`, `new-row.mjs:19-27`; 26,413 uses prove that authors accept it).
2. Paged option loaders in the contract from the start (`page`/`prevContext`, 344 files), and one loader serving both the form and an agent — by the engine, not by 1,644 wrappers.
3. A single declarative list of needs (account, timer, endpoint, store) readable before the run (§4).
4. Lifecycle of a webhook as `deploy / activate / deactivate`, and `dedupe` as declared data that makes an `id` mandatory in the type (`types/src/index.ts:275-279, 353-369`).
5. Effect hints on actions (`annotations`) as part of the contract; add them from day one, since Pipedream had to patch thousands of files from CSV.

**Must not copy**
1. Arbitrary author code as the way to build the form. 162 of 422 cases are plain conditions and 24 are repeated rows, which should be data (`create-image.mjs:54-92`, `create-invoice.mjs:114-143`); side effects follow (scar 3).
2. Untyped `this` (`types/src/index.ts:330-332`) and abstract methods that throw.
3. Auth method = separate app (45 directories, 253 rebinding files); no first-class conditional account (`query-sql-database.mjs:60-121`).
4. Connect-per-call as the only option (`postgresql.app.mjs:197-211`).
5. Identity and version as string literals checked by regex, and a CI check that asks for a version bump of every dependent on a shared edit (§2, §8).
