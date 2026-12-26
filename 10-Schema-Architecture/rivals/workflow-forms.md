# Workflow and integration engines: how they model a node's parameters

Read on 2026-12-26 from registry packages; nothing was installed, built or run. Paths are relative to `./src/`.
"By reading" marks a conclusion drawn from the code, not observed in a running system.

| Short | Package and version | Path |
|---|---|---|
| NH, IF | n8n-workflow 3.7.3 | `n8n-workflow/package/dist/esm/node-helpers.js`, `.../interfaces.d.ts` |
| NC | n8n-core 3.7.4 | `n8n-core/package/dist/execution-engine/node-execution-context/` |
| NB | n8n-nodes-base 3.7.5 | `n8n-nodes-base/package/dist/` |
| AF, AS | @activepieces/pieces-framework 0.32.0, shared 0.96.2 | `ap-pieces-framework/package/src/lib/`, `ap-shared/package/src/lib/automation/` |
| AP | @activepieces/piece-google-sheets 0.21.11 (one bundled file) | `ap-piece-google-sheets/package/src/index.js` |
| HA | homeassistant 2026.12.3 | `homeassistant/homeassistant-2026.12.3/homeassistant/` |
| PB | probatio 0.13.0 (replaced voluptuous 0.16.0) | `probatio/probatio-0.13.0/src/probatio/` |
| KC, KM | io.kestra:core and :model 2.1.2 sources jars | `kestra-core/io/kestra/core/`, `kestra-model/io/kestra/core/` |
| PT, PS | @pipedream/types 0.3.4, sdk 3.4.0 | `pd-types/package/dist/index.d.ts`, `pd-sdk/package/dist/esm/api/types/` |
| PG | @pipedream/google_sheets 2.0.0 | `pd-google-sheets/package/` |
| RE, RU, RR, RN | @node-red editor-client, util, runtime, nodes 5.0.12 | `nr-editor-client/package/public/red/red.js`, `nr-util/package/lib/util.js`, `nr-runtime/package/lib/`, `nr-nodes/package/core/` |

UNVERIFIED (not published): the Activepieces engine and server, the Pipedream backend, the Home Assistant frontend, the n8n editor.

---

## 1. n8n

**Q1.** The schema is a hand-written array of plain objects, `properties: INodeProperties[]` (IF:2591, type IF:1704-1735). Nothing ties it to the code that reads it: `this.getNodeParameter('mode', 0)` (NB `nodes/Set/v2/SetV2.node.js:322`).
The array is now also a *source* for generated files: one TypeScript type and one Zod schema per node, per version **and per discriminator value**, e.g. `mode_manual.schema.js`, "Discriminator: mode=manual"
(NB `node-definitions/nodes/n8n-nodes-base/set/v3/mode_manual.schema.js:1-12`). The flat list with conditions is turned back into the tagged union that it always was. `resolveSchema({ parameters, schema, displayOptions, defaults })` in that file re-implements visibility a second time.

**Q2.** One field (NB `nodes/Set/v2/SetV2.node.js:85-100`):

```js
{ displayName: 'Duplicate Item Count', name: 'duplicateCount', type: 'number', default: 0,
  typeOptions: { minValue: 0 }, isNodeSetting: true,
  displayOptions: { show: { duplicateItem: [true] } } }
```

Written twice: the name (again in `getNodeParameter`), the default (again as a fallback, same file :323), and `validateType` next to `type` (IF:1731).

**Q3. One model for everything; no border.** `type` mixes data (`number`), widgets (`color`, `icon`, `curlImport`) and pure text (`notice`, `callout`) in one enum (IF:1506); a `notice` has a `name` and a `default` (SetV2 :101-111).
`typeOptions` is one bag for all types and ends in `[key: string]: any` (IF:1528-1568).

- `minValue` is only presentation. At run time a value is checked only if the author also set `validateType`, and that check has no limits (NC `utils/validate-value-against-schema.js:125-129`).
- A missing `number` or `boolean` with `required` is never reported; the list of types starts with "TODO: Check what it really has when undefined" (NH:1531-1550).
- Stored data is "what differs from the default" (NH:756-765). So **a changed default silently changes saved nodes**; the new upgrade function has to report `changedDefaults` (NH:1351-1360).

**Q4. Conditions** are `displayOptions.show/hide: { otherField: [values] }` plus 12 `_cnd` operators (IF:1616-1689), evaluated by one function shared by editor and server (NH:344).

- Values of hidden fields are **dropped** when the workflow object is built: `getNodeParameters(..., returnDefaults=true, returnNoneDisplayed=false)` (`workflow.js:50`, NH:701-705). Then `getNodeParameter` on a hidden field throws "Could not get parameter" unless a fallback is passed (NC `node-execution-context.js:281-286`).
- If any controlling value is an expression, the field counts as displayed *at once*, before the other keys are checked: `return true` inside the loop (NH:353-357). So the order of keys in `show` changes the answer.
- One name may be declared many times with different conditions (`includeFields` twice in SetV2 :190-237); each reader must find "the displayed one" (NH:664-677, 709-713, 1568).
- The order of evaluation is a retry loop with a cap that ends in "Max iterations reached! Hint: ... remove the `displayOptions` from the child parameter" (NH:600-646).
- Two flavours of path: bare = same level, `/x` = root (NH:245). A missing dependency is skipped, not an error (NH:622-627).
- `filter` conditions keep a stale `rightValue` after the operator changed to one without operand; a separate pass removes it before evaluation (NC `utils/omit-hidden-filter-right-values.js:26-35`). Hidden data inside a composite value needs its own rule.

**Q5.** Option lists: `loadOptionsMethod` is a method *name*, dependents are path strings `loadOptionsDependsOn: ['sheetName.value']` (NB `nodes/Google/Sheet/v2/actions/sheet/append.operation.js:118-120`).
`resourceLocator` stores `{__rl: true, mode: 'list'|'id'|'url', value, cachedResultName}` (IF:1487-1494): the label is cached in data, so the form opens without a call.
`resourceMapper` stores the **fetched table schema inside the node's value** (`schema: ResourceMapperField[]`, IF:3810-3819), and the run is validated against that copy (NC `utils/validate-value-against-schema.js:32-66`); staleness became options `refreshStaleSchemaOnOpen`, `refreshIncompleteSchemaOnOpen` (IF:1589-1590). Mapping mode "auto" skips validation (NH:1480-1483).

**Q6.** An expression is a string that starts with `=` (`expressions/expression-helpers.js:18-22`); text that itself starts with `=` has no literal form. `noDataExpression` does not reject: it silently cuts the `=` (NH:766-773), and later code must look at the saved value again because of that (NH:1190-1196).
The type check is skipped with `!value?.toString().startsWith('=')` (NH:1514), which also exempts non-strings that print that way.

**Q7.** Credentials live in a separate store and are found by *credential type name* in `node.credentials`. Which slot is active depends on `displayOptions`, and the function returns `null` "when the active set cannot be determined statically" (NH:446-462).
Inside a node, `typeOptions.password` is a widget flag (IF:1547). Redaction elsewhere collects password fields **by bare name at any depth** (`collectPasswordNames`, NH:1371-1387).

**Q8.** Every saved node pins a numeric `typeVersion`; one description covers many versions with `'@version'` conditions (SetV2 :46, :120-124, :268-272), and `VersionedNodeType` maps numbers to classes (NB `nodes/Set/Set.node.js:18-27`). Old versions are never removed.
New in 3.x and worth stealing: `carryOverNodeParameters` moves a node to a new version **without converting**: a value that the target does not accept is *set aside* and reported with its label; result = `{parameters, setAside, changedDefaults, issues, droppedCredentials}` (NH:1297-1370). `getNodeVersionAdditions` diffs two versions into "new parameters / new choices" (NH:2201-2247).

**Q9.** Issues are `{parameters: {fieldName: string[]}}` (IF:2254-2269): no codes, only texts. The key is the bare name, so two items of a list share one entry (NH:1542-1548), although the full path is known (NH:1614). All issues at once.
By reading: children of a `collection` get a path without the collection's own name (NH:1718-1727), so they are looked up one level too high.

**Q10.** Third parties add nodes, never kinds of field. **Q11 regrets:** `filter` carries its own `version: 1|2|3|{}` because the node version was not enough (IF:1604) and the code already tests for 4 (`node-parameters/filter-parameter.js:178`); a weaker copy of the condition type for credentials (IF:1690-1703); a special case for one node by name in the resolver (NC `node-execution-context.js:298-301`); three expression engines behind one flag (`expression.d.ts:72`).

---

## 2. Activepieces

**Q1.** A value: `Property.ShortText({...})` returns the request plus `type` and `valueSchema: undefined`, a phantom that carries only the TypeScript type (AF `property/input/index.js:38-41`). From it come `propsValue` types, and, at run time, a Zod schema by `buildSchema` (AF `property/util.js:7-104`). One declaration drives both; this is the best derivation in the group.

**Q2.** Shortest real field (AP line 107): `T.Number({displayName:"Header Row",description:"The row that contains the column names.",required:!0,defaultValue:1})`. The name is the key of the `props` object, written once. In 0.32.0 there is no place for a limit or a condition (`BasePropertySchema` = displayName + description, AF `property/input/common.d.ts:4-7`).

**Q3.** The type given to code and the check of stored data disagree. `Property.Number` promises `number`, but the stored check is `string | number` (AF `property/util.js:30-35`), `Checkbox` is `boolean | string` (:24-29), a date is any string (:15-23), a dropdown value is anything not null (:36-39).
Reason: `{{...}}` text must pass everywhere, so every type is widened by `string` and all precision is lost. Conversion happens later in the engine (UNVERIFIED).

**Q4.** 0.32.0 has no conditions. Authors imitate them: a `Dropdown` answers `disabled: true, placeholder: "Not available for GET or HEAD requests"`, and a `DynamicProperties` returns `{}` (AP line 107, `body_type` and `body`). A constant rule thus costs a server round trip on each change.
The December bundle in AP contains a newer framework that adds `reveals: string[]` on a checkbox, `min/max/step` on a number, `advanced`, and `propertyGroups: [{key, display, label, icon, props: [names]}]` (AP line 107): conditions arrived at last, pointing from the controller to the dependents, by name.

**Q5.** `Dropdown({auth, refreshers: ["spreadsheetId"], options: async ({auth, spreadsheetId}, ctx) => ...})`. `refreshers` is `string[]` (AF `property/input/dropdown/dropdown-prop.d.ts:18-26`), while the function receives `Record<string, unknown>`: the list and the used names can differ, and authors test `(n??"").toString().length===0` by hand (AP line 107).
`DynamicProperties` returns a map of fields; only 5 kinds are allowed there (text, static dropdown, JSON, array, static multi-select: AF `property/input/dynamic-prop.js:11-17`), so a number column is not possible. The check of the value is `record(string, any)` (AF `property/util.js:86-88`).
The generated schema is saved beside the value: `propertySettings[name] = {type: MANUAL|DYNAMIC, schema?: any}` (AS `flows/properties/property.js:10-13`, `flows/actions/action.js:51`).

**Q6.** Steal the separation: "typed by hand or mapped" is a flag *beside* the value (`PropertyExecutionType`, same place), not a prefix in it. But the content is still text with `{{ }}`. A connection is the text `{{connections['id']}}` in `input.auth`, and the server finds the ids with a regular expression, comma lists included (AS `flows/util/flow-structure-util.js:173-206`).

**Q7.** Auth is a separate property family, not part of `props`; `CustomAuth` allows 5 kinds of field (AF `property/authentication/custom-auth-prop.js:12-18`). A secret in normal `props` is not possible.

**Q8.** Two clocks: a step pins `pieceVersion` (AS `flows/actions/action.js:51`), and the flow document has one global `LATEST_FLOW_SCHEMA_VERSION = '22'` (AS `flows/flow-version.js:9`). No compatibility check of props between piece versions was found.
The framework is copied into each piece bundle, so field kinds are versioned only by `minimumSupportedRelease` and a context version (AF `piece.js:20-39`).

**Q9.** The stored result of validation is one boolean, `valid`, per step (AS `flows/actions/action.js:28`). Only one custom message exists in `buildSchema` ("Value must not be null or undefined", :38).

**Q10.** `Property.Custom({code})` stores **the source text of a function**, `request.code.toString()`, to be run in the browser with `{containerId, value, onChange, isEmbeded, projectId}` (AF `property/input/index.js:92-95`, `custom-property.js:7-10`). Its value is `unknown`. Remote code as schema: avoid.

**Q11.** `auth` inside a dropdown is "a dummy property used to infer PieceAuth type" (AF `dropdown-prop.d.ts:19-22`); compatibility shims with an end date (AF `context/versioning.js:39-54`).

---

## 3. Home Assistant

**Q1.** Three sources: a validator schema (plain data plus callables), selectors (widget + check), and `strings.json` for labels. The form is *derived* from the validator by a serializer: `to_field_list(schema, custom_serializer=...)` (HA `helpers/data_entry_flow.py:53-60`). It is "output-only: the field list drops detail a schema cannot be rebuilt from" (PB `codecs/fields.py:8-10`).

**Q2.** HA `components/google_generative_ai_conversation/config_flow.py:437-442`:

```python
data_entry_flow.Optional(CONF_TEMPERATURE,
    description={"suggested_value": options.get(CONF_TEMPERATURE)},
    default=RECOMMENDED_TEMPERATURE,
    visible=not_recommended,
): NumberSelector(NumberSelectorConfig(min=0, max=2, step=0.05)),
```

The label is elsewhere, tied by the name: `strings.json:87` (label) and `:97` (description), repeated by reference for each form step (:45, :52). `default` and `suggested_value` are two different things: the second fills the form but is never applied by validation (HA `data_entry_flow.py:724-759`). Good distinction.

**Q3.** A `Selector` is one object for config of the widget, serialization, and check of the value (`__call__`) (HA `helpers/selector.py:60-88`). About 45 kinds in a registry; an unknown kind is an error (:42-43). The border leaks where the widget knows more than the check:
`TextSelector(type=email)` validates only `str`: "The "type" controls the input field in the browser, the resulting data can be any string so we don't validate it" (:2302-2303). So "email" is a promise to the eye only.
A bare validator often needs a second one behind the selector: `All(NumberSelector(...), Coerce(int))` (same config_flow.py:472-479).

**Q4. The best condition model in the group, and new.** `visible=` takes `{field, operator, value}` or a list (AND) with 6 operators (HA `helpers/field_visibility.py:11-64`). It is data: the same object goes to the client (HA `data_entry_flow.py:1106-1130`) and is evaluated by the server. Semantics are written down (`data_entry_flow.py:1036-1050`):

- a hidden field is optional, gets no default, and its value is removed;
- a hidden field "reads as absent to the conditions of the other fields", repeated until stable;
- conditions see the input **with defaults applied**, so an omitted field and a submitted default give the same answer.

Weak points: "Fields are hidden in order" (`field_visibility.py:106-124`); the set only grows, so it always ends, but `not_eq` is *true* for an absent value (:73-74), so hiding a controller can show its dependents, and the result with negative conditions depends on the order. Conditions reach only fields of the same level.
By reading: a hidden *Required* key keeps its old stored value, because the cleaner removes only `Optional` keys (HA `helpers/schema_config_entry_flow.py:206-225`).
Before `visible`, forms were re-sent with another schema; the whole idea of `show_advanced_options` is deprecated (`data_entry_flow.py:711-722`).

**Q5.** A form step is made by code at each request, so lists are simply filled in (`SelectSelectorConfig(options=models)`). Dependencies between selectors are **typed**: a selector declares `allowed_context_keys: {"filter_device_class": {"device_class"}}`, i.e. which context it can use and *which kinds of field may feed it* (HA `helpers/selector.py:66-72, 447-454`). Steal this.
`SelectSelector(custom_value=True)` states whether a value outside the list is valid (:1973, 2016-2018).

**Q6.** Templates: a `Template` selector and `cv.template`. `ChooseSelector` ("one of several selectors") accepts `{active_choice, <choice>: value}` but **stores only the bare value**; on the next read the server tries each choice in order and takes the first that fits (:643-666). The choice of the user is lost when two branches accept the same value. Nesting is forbidden (:584-591).

**Q7.** Secrecy is stated twice: `Required(Secret(CONF_PASSWORD)): PASSWORD_SELECTOR` (HA `components/mqtt/config_flow.py:3992`). `Secret` only redacts errors: "shows `<redacted>` instead of the offending value ... Redaction covers validation errors only" (PB `markers.py:336-351`).
"Not changed" is a magic text inside the value, `"__**password_not_changed**__"` (mqtt `config_flow.py:485, 4302`).

**Q8.** `VERSION`/`MINOR_VERSION` per integration. Rule: higher stored major = refuse; other minor without a handler = accept; other major = call `async_migrate_entry(hass, entry)` (HA `config_entries.py:1300-1334`). That is hand-written code which edits a dict and sets the version itself (HA `components/mqtt/__init__.py:287-311`); 199 of about 1,600 components have one (grep count).
Stored `data` is loaded into the entry **with no schema check** (`config_entries.py:2493-2511`), and the schema of an old version exists nowhere. So a wrong migration is found by a crash in the integration.

**Q9.** Server returns all errors, `{field: message}`, but "Nested schemas are not supported" (`data_entry_flow.py:196-216`); errors in a section fall into `"base"` as plain text (:414-420). The replacement validator adds `code`, `context`, `translation_key`, `placeholders` next to the old text (PB `error.py:9-21`).

**Q11 regret of the year.** `voluptuous` is gone: "Probatio replaces voluptuous as the validation engine", installed under the old name in `sys.modules` for custom integrations (HA `__init__.py:14-18`), and an import of the old one is a lint error (`../pyproject.toml:876`).
What the old library lacked, by the additions: errors with codes, secret keys, alias keys (PB `markers.py:198`), JSON Schema both ways (`codecs/jsonschema.py`), lazy building of schemas "many of which are never validated in a given run" (HA `__init__.py:20-23`).
The old serializer raised `ValueError` for any validator that it did not know and for each nested mapping (voluptuous-serialize 2.7.0, `voluptuous-serialize/voluptuous_serialize-2.7.0/voluptuous_serialize/__init__.py:59-62, 164`). **A schema made of callables cannot be a form; that is why selectors were invented.**
Also: filter options placed flat in the entity selector are frozen as legacy, and moved under `filter` (`helpers/selector.py:210-221`).

---

## 4. Kestra

**Q1.** A Java class: field types + Bean Validation + Swagger `@Schema` + `@PluginProperty(dynamic, group, language, secret, beta, index)` (KM `models/annotations/PluginProperty.java:13-60`). JSON Schema for the editor is generated by reflection (KC `docs/JsonSchemaGenerator.java`, 1,610 lines). Closest to a Rust derive.

**Q2.** KC `models/flows/input/SelectInput.java:39-45`:

```java
@Schema(title = "If the user can provide a custom value.", description = "...")
@NotNull @Builder.Default
Boolean allowCustomValue = false;
```

Default and requiredness are taken from the class (an instance is built to read defaults, `JsonSchemaGenerator.java:1514`). A condition between fields has no declaration: 33 files `validations/*Validation.java` do it by hand, invisible to the editor.

**Q3 + Q6. `Property<T>`: the type says that the value may be an expression.** Compile-time difference between `Integer` (literal only) and `Property<Integer>` (literal or template): steal. The body is a warning:

- It holds `String expression` (KC `models/property/Property.java:57`). Literals are turned into text too: a YAML number goes through `getValueAsString` (:408-420), a list through `writeValueAsString`. Equality compares the text (:344-349).
- Template or literal is decided by content: contains `{{` or `{%` (KC `utils/PebbleUtil.java:57-59`); but `ofExpression` accepts any text with one `{` (`Property.java:149`). No flag on the property says "this text is data".
- `asList` must guess: starts and ends with a block = one expression, otherwise parse as JSON and render each item (`Property.java:240-266`).
- Class is erased, so the author repeats it on read: `render(prop).as(Integer.class)` (`runners/RunContextProperty.java:74-80`); each read validates the *whole* task again (:42-44, 78).
- **Constraints on an expression are skipped at save**; the extractor just does not give a value. The same happens for a literal of the wrong type: `literalValue()` catches the error and returns null, so `retries: "abc"` gives no violation at save (KC `models/property/PropertyValueExtractor.java:18-31`, `Property.java:84-93`; by reading). *Unknown* and *wrong* collapse into *nothing*.

**The JSON Schema cannot express it either.** `Property<Integer>` becomes `anyOf [integer, string]`; the string branch has no pattern because "this was a good idea but their is too much cases where it didn't work" (:884-892). For `Property<List>` and `Property<Map>` only the container is exported (:803-806), although the runtime accepts an expression for the whole list (`Property.java:243`).
For enums a post-pass adds `{pattern: ".*(\{\{.*\}\}|...).*"}` (:122-132). Then a "hack" lifts `default`, `title`, `$group` out of the `anyOf` because the editor did not look inside (:552-598).

**Q4 for flow inputs.** `dependsOn: {inputs: [...], condition: "pebble"}` (KC `models/flows/DependsOn.java:15-18`), evaluated only by the server; the value of a disabled input is dropped, transitively (KC `runners/FlowInputOutput.java:626-645, 366`). `condition` needs the hand-made list `inputs` to know its dependencies.

**Q5.** `SelectInput.values | expression`; until the expression is rendered every value passes (`values == null` -> return, `SelectInput.java:72-76`).
**Q7.** The Javadoc of `secret()` says "Kestra will reject flows that supply a literal value" (KM `PluginProperty.java:50-54`), the code only adds a **warning** (KC `utils/SecretUtils.java:18-64`, `services/FlowService.java:790-798`), and finds the text with reflection on a private field (`SecretUtils.java:72-75`).
**Q8.** No version per plugin schema. Unknown fields: strict parser for authors, lenient parser for storage (KC `serializers/YamlParser.java:37-42`). Renamed types keep an alias map (KC `plugins/RegisteredPlugin.java:90-91`). A removed enum member becomes `UNKNOWN`, which "only lets a flow saved with a removed output type still load, it is never a type to write" and is cut from the exported schema (`JsonSchemaGenerator.java:935-945`). Good pattern.
**Q9.** New: collect up to 50 parse problems by removing the bad node and parsing again (`YamlParser.java:107-137`).
**Q10.** A plugin built against a newer core may name a role that this core does not know; the exception is swallowed per field (`JsonSchemaGenerator.java:854-862`).

---

## 5. Pipedream and Node-RED

### Pipedream

**Q1/Q2.** A plain object; the key is the name and code reads `this.name`. The type package gives up: `[Prop in keyof Props]: Props[Prop] extends App ? any : any` (PT:263-265).
**Reuse with a mapped context, steal:** an app declares a field once, an action refers to it and maps its own fields into the loader's arguments (PG `actions/add-single-row/add-single-row.mjs:43-50`):

```js
worksheetId: { propDefinition: [googleSheets, "worksheetIDs",
    (c) => ({ sheetId: c.sheetId?.value || c.sheetId })] }
```

The same three lines show two leaks. `?.value ||` is there because a value may be bare or wrapped as `{__lv: {label, value}}`: the *author* flag `withLabel` changes the stored shape (PS `ConfigurablePropBase.d.mts:21-28`). And the loader must test if its input is still an expression, with a home-made `startsWith("{{")` (PG `actions/common/worksheet.mjs:3-7`, add-single-row :52-55).

**Q4/Q5.** No conditions. `reloadProps: true` on a field + `additionalProps()` that returns more fields: a switch between two constant fields already needs it (`pd-github/package/actions/get-reviewers/get-reviewers.mjs:24-54`, @pipedream/github 3.1.4). So the full schema is never known without running code, even for a fixed choice.
Dynamic fields go into the same flat namespace as static ones, with external column names as keys (`pd-notion/package/actions/common/base-page-builder.mjs:59-72, 89-97`, @pipedream/notion 3.0.1); a column named like a static prop collides.
For embedded use the schema of the dynamic part is kept by the server under an id, and the client must send `dynamicPropsId` back with the run (PS `DynamicProps.d.mts:5-9`, `RunActionOpts.d.mts` in `../resources/actions/client/requests/`:18). A reference instead of n8n's copy in the document: smaller, but the document alone cannot be validated.
**Q10.** Kinds are vendor-specific in the core list: `ConfigurablePropAirtableBaseId`, `ConfigurablePropDiscordChannel` (PS directory). `disabled` = "this prop will be ignored" (`ConfigurablePropBase.d.mts:15-16`).
**Regret:** published types lack `reloadProps`, `withLabel`, `useQuery` (0 hits in the whole `index.d.ts`), while components use them.

### Node-RED

**Q1.** Two halves that never meet: `defaults: {url: {value: "", validate: fn}}` in the browser file and free reading of `config` in the server file (RN `network/21-httprequest.html:211-243`). Visibility is jQuery in `oneditprepare` (:260-299), and each author clears hidden values by hand (:270-273).
**Q3.** Validation exists **only in the editor**, and for a typed input it reads the DOM: `$("#node-input-"+property)... typedInput("validate")` (RE:40883-40895), so the check depends on an open form. The runtime checks only ids, against prototype pollution (`validateConfig`, RR `flows/util.js:285-304`); it never reads `defaults` of a node to check a value.
**Q6. TypedInput: the kind of value is stored next to the value**, `payload` + `payloadType: str|num|json|msg|flow|jsonata|env...`, and one function reads the pair (RU:664-729). No guess from the text, no escape needed: the cleanest storage of the five. Weak: the pair is two unrelated keys joined by a naming habit; `Number(value)` gives NaN without an error (RU:668-669).
Next to it stands the opposite: `${NAME}` in *any* string of *any* property is replaced from the environment, if such a variable exists (RR `flows/util.js:59-74`), and a **reference to a config node is any property whose value equals the id of a config node** (RR `flows/util.js:440-442`), though `defaults` declares `type: "tls-config"`. The server never sees that declaration.
**Q7.** Credentials are a separate map and file; the form gets `has_password: true`, not the value (RE:5943). "Unchanged" is the magic text `__PWRD__` (RR `nodes/credentials.js:384`), an empty text means delete (:387-390).
**Q8.** Unknown node type: all fields are kept in `_orig` and written back unchanged on export (RE:7170-7186, 5989-5994). Exemplary round trip. There are no versions; migration is `if` on old shapes in each constructor (RN `common/20-inject.js:28-45`).

---

## 6. Q12 for the group

**Steal**

1. Node-RED/Activepieces: the *kind* of a value (literal, expression, reference) is a stored field beside it, never a sign in the text. Kestra: the *type* of a field says whether an expression may stand there.
2. Home Assistant: conditions as small closed data, evaluated by the same rules on both sides, with the meaning of "hidden" written down (absent for other conditions, no default, not required, removed); selectors that declare which kinds of field may feed them.
3. n8n `carryOverNodeParameters`: an upgrade returns *what did not fit* and *which defaults changed*, instead of converting silently or refusing. With it: Node-RED `_orig` for unknown types and Kestra `UNKNOWN` (readable, never offered for writing).
4. Pipedream `propDefinition`: one declared field, reused with an explicit map from my fields to its loader's inputs.

**Avoid**

1. Storing "different from default" (n8n) or loading data without its schema version's shape (Home Assistant): both make old data change meaning in silence.
2. Widening every type with `string` so that expressions pass (Activepieces, Kestra JSON Schema), or treating "not known yet" as "valid" (Kestra extractor). *Unknown* needs its own answer.
3. A server call or author code for constant structure (Pipedream `additionalProps`, Activepieces `DynamicProperties`, Node-RED jQuery): the full shape is then unknown to tools. n8n now regenerates unions from flat conditions to repair this.
4. Presentation words that look like rules: `minValue`, `type: email`, `secret()` with only a warning.

**Open tension for a new architecture.** Run-time shapes (columns) are kept in the document (n8n, Activepieces) or under a server id (Pipedream). The first goes stale, the second makes the document incomplete. Nobody stores a *fingerprint* of the shape that the user saw next to a fresh lookup; that place is free.
