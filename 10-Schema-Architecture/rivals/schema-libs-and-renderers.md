# Schema libraries of TypeScript and Python, and the form renderers that eat a schema

All paths are relative to `./src/`. Only published packages were read; nothing was run.

| Rival | Version read | Short path used below |
|---|---|---|
| Zod | 4.6.7 (`latest`; the package also ships its v3) | `Z/` = `zod-4.6.7/src/v4/core/` |
| Effect Schema | 4.2.2 (`latest`, the finished rewrite) against 3.22.6 | `E4/` = `effect-4.2.2/src/`, `E3/` = `effect-3.22.6/src/` |
| Pydantic | 2.14.4, pydantic-core 2.50.5 | `P/` = `pydantic-2.14.4/pydantic/`, `PC/` = `pydantic_core-2.50.5/` |
| JSON Forms | @jsonforms/core 3.9.0 | `J/` = `jsonforms-core-3.9.0/src/` |
| RJSF | @rjsf/utils + core 6.11.1, and utils 7.0.0-beta.5 | `R6/`, `RC/`, `R7/` = their `src/` |
| Formily | json-schema + core 2.3.7 (built JS only) | `F/` = `formily-json-schema-2.3.7/esm/`, `FC/` = `formily-core-2.3.7/esm/` |
| Angular signal forms | @angular/forms 22.3.4 (built JS and types) | `A/` = `angular-forms-22.3.4/` |

"Inference" marks a conclusion of mine drawn from the cited code. Everything else is stated by the line itself.

## 0. What the rivals agree on

1. **A check belongs on the node, not around it.** Zod 3 wrapped a schema in `ZodEffects` (`zod-4.6.7/src/v3/types.ts:4307`); in v4 there is no such kind, checks are a list in `def` (`Z/schemas.ts:59-101`). Effect 3 had wrapper nodes `Refinement` (`E3/SchemaAST.ts:1813`) and `Transformation` (`E3/SchemaAST.ts:1935`); Effect 4 has neither (`E4/SchemaAST.ts:55-76`): each node carries `checks`, `encoding`, `context` (`E4/SchemaAST.ts:687-695`). Two teams found the same thing: a wrapper makes every walker unwrap before it can ask "is this a record?".
2. **Input shape and output shape are two answers.** Zod `io: "input" | "output"` (`Z/to-json-schema.ts:64`), Pydantic `'validation' | 'serialization'` (`P/json_schema.py:79`), Effect `toType` / `toEncoded` (`E4/SchemaAST.ts:4870`, `:4944`), and the shared standard has two functions, `jsonSchema.input()` and `jsonSchema.output()` (`Z/standard-schema.ts:109-114`).
3. **Guessing a variant from data does not work.** RJSF scores options, JSON Forms takes the first that has no "structural" error, both with long apologies in comments (sections 4 and 5). Zod and Pydantic both require a declared tag for the fast path.
4. **The renderers split on what "hidden" does to the value**, and each split is a silent contract (table in section 8).

## 1. Zod 4.6.7

**Q1 What it is.** A runtime value: `{ _zod: { def, traits, bag, run, parse, ... } }`. `def` is close to plain data: `type`, `checks`, children
(`Z/schemas.ts:59-101`). Types are inferred from the value. But it is not a document: checks may hold functions (`when`, `Z/checks.ts:17`).

**Q1b An abandoned document form.** `Z/zsf.ts` is a serialised "Zod Schema Format" with `$zsf: { version: number }`, `default`, `fallback`
(`Z/zsf.ts:5-12`), number formats (`:21`), objects as an *ordered list* of `{key, value, format: "literal" | "pattern", ordering}` (`:69-74`)
and an if/then/else node (`:112-117`). Every check type in it is commented out (`:123-323`) and no other file in the source mentions it. Inference: the team
drew the document, reached the checks, and stopped. What they ship instead is JSON Schema export, which loses transforms and custom checks.

**Q2 One field.** Shape and limit are chained; label goes through `.meta({ title })`; there is no condition between fields other than a function.
Nothing is written twice. A label does not live in the schema: `meta(data)` clones the schema and puts the data into a global registry
(`zod-4.6.7/src/v4/classic/schemas.ts:268-274`).

**Q3 The metadata border.** `$ZodRegistry` is a `WeakMap<Schema, Meta>` plus an id map (`Z/registries.ts:28-32`). Several registries can describe
one schema, each with its own typed `Meta`, and `Meta` may mention the schema's own output type through `$output` (`Z/registries.ts:4-26`), so
`examples: $output[]` is checked. That is the cleanest border in this group: **presentation is a side table, typed against the field, and
validation never sees it.** The price:
- The key is object identity, so a clone loses its label. Zod patches it with `parent`, "Only set during certain clone operations" (`Z/schemas.ts:177-178`), and `get()` merges the parent's data but must delete `id` (`Z/registries.ts:59-72`).
- Two copies of the package gave two registries, so it now lives on `globalThis` (`Z/registries.ts:94-105`).

**Q3b Both directions.** `ZodCodec` = `in`, `out`, `transform`, `reverseTransform` (`Z/schemas.ts:4497-4500`); parse runs forward or backward from
one definition (`Z/schemas.ts:4523-4546`). A one-way transform met while encoding throws `$ZodEncodeError` (`Z/core.ts:172-176`): the direction
is checked at run time, not at construction.

**Q4 Conditions.** Only `when: (payload) => boolean` on a check (`Z/checks.ts:16-17`). No hidden fields, no language, not exportable. **Q5, Q6, Q7:** not present.

**Q8 Evolution.** The instance carries the library version (`Z/schemas.ts:105-106`), not a schema version. No compatibility check. Internal walkers use
`kind satisfies never`, so a new built-in kind is a compile error, while "unknown user kinds fall through" (`Z/visit.ts:182-186`).

**Q9 Errors.** All at once. Path is an array of keys, code plus typed parameters (`too_small` has `origin`, `minimum`, `inclusive`, `exact`,
`Z/errors.ts:59-69`). **`input` is stripped from every issue unless the caller asks with `reportInput`** (`Z/util.ts:979-990`). A tagged union with a wrong tag reports
the discriminator and the list of allowed tags at the tag's own path (`Z/schemas.ts:2789-2799`).

**Q10 Extension.** Anyone can call `$constructor`; there is one flat list of kinds. For export an unknown kind throws by default; `unrepresentable`
may be a function that returns a replacement (`Z/to-json-schema.ts:25-39`, `:54`).

**Q11 Regrets and hard lessons.**
- **Absent is not one state.** `optin` has "three rungs": required; `"optional"` (may be omitted, nothing supplied); `"defaulted"` (may be omitted and a value is supplied) (`Z/schemas.ts:131-139`). Input and output have separate answers. The object parser needs all of it (`Z/schemas.ts:2003-2044`), and so does `required` in JSON Schema (`Z/json-schema-processors.ts:455`). Some declarations still type it with two values (`Z/schemas.ts:2084`, `:3256`).
- **A tag cannot be repaired at parse time.** An option without the discriminator fails when the union is *built*, "instead of on the first object parsed" (`Z/schemas.ts:2749-2755`). A codec on the tag breaks encoding, so encoding falls back to trying every option (`Z/schemas.ts:2780-2786`).
- **Two engines must agree.** `compile()` generates a fast validator, and "a schema the fast path can't model is returned unchanged", silently (`Z/compile.ts:116-139`); only `strict: true` shows the refusal. Extra flags record how far a "no" of the fast path can be trusted (`definite`, `islandable`, `Z/compile.ts:40`, `:60`).

**Q12** Steal: typed side registry for presentation; three-state presence; issues without input by default. Avoid: identity as the key of metadata;
closures inside checks; a second engine that falls back without telling.

## 2. Effect Schema 4.2.2 (rewrite of 3.22.6)

**Q1 What it is.** A value over an immutable AST. `AST` has 21 node kinds (`E4/SchemaAST.ts:55-76`). Every node has four slots
(`E4/SchemaAST.ts:687-695`):
- `annotations`: open key-value data;
- `checks`: a non-empty list or nothing (`:684`);
- `encoding`: a non-empty chain of `Link { to: AST, transformation }` (`:426-431`, `:477`);
- `context`: what is true of the *place*, not of the type: `isOptional`, `isMutable`, `constructorDefault`, key annotations (`:627-633`).

**Why this shape matters.** The node *is* the value given to code; the stored form hangs off it. A walker that wants the form for code ignores `encoding`;
one that wants the stored form calls `toEncoded = toType(flip(ast))` (`E4/SchemaAST.ts:4944`). In v3 a transformation was a node with `from` and `to`, so a
renderer had to choose a side at each level, and v3 needed a "surrogate" annotation to say what a class really looks like (`E3/SchemaAST.ts:294-300`,
read in seven places, for example `:2215`, `:2318`). Both are gone.

**`context` is the second quiet win.** Label, optionality and default of a *field* sit beside the type, so one type may be used in two fields with
two labels without a wrapper kind.

**Q2 Defaults are not one thing.** There are five functions, because three questions are independent: who applies it (constructor only, "not during decoding or
encoding", `E4/Schema.ts:5948-5949`; or the reader), which side the value is written in (stored form `:6050`, decoded form `:6101`), and whether an
explicit `undefined` counts as absent (`:6159`, `:6211`). An option `encodingStrategy: "omit"` drops the value again on write (`:6028-6030`, `:6058`).

**Q3 Persistence: the best answer in this group.** `SchemaRepresentation` is a separate, open document form of the AST:
- A custom type or check is stored as `{ id, payload }`, both JSON (`E4/SchemaRepresentation.ts:25-28`), plus the schemas it depends on (`:37-39`).
- To run it again the reader passes *revivers*: `{ id, payloadSchema, revive }` (`:617-677`). "Revivers are resolved locally by `id`; none are installed implicitly" (`:3086`).
- The payload is itself checked by a schema before `revive` runs (`E4/internal/schema/fromRepresentation.ts:108-110`); an unknown id is an error with its path
  (`:96-98`), a duplicate id is an error (`:44-45`).
- Weak spots: a `Document` is only `representation` + `references`, with no version (`:593-596`); "Generic annotations that are not JSON are omitted" without a report (`:2996`).

**Q3b Export that tells the truth.** A check compiles to a JSON Schema fragment, or to `[fragment, true]` when the fragment is "a safe, looser
approximation: it must accept every value accepted by the check" (`E4/SchemaRepresentation.ts:64-67`). The mark propagates through nesting, dependencies and recursion,
and `oneOf` with an approximate branch is exported as `anyOf` (`:70-72`), because a loose branch would make two branches match. No other
rival has this. The text is plain about authority: "the Effect decoder remains the final authority" (`:2693-2697`).

**Q7 Secrets.** `Redacted` is a type with a label. When the inner value fails, the inner issue is thrown away and replaced by a bare `InvalidValue`
(`E4/Schema.ts:16866-16878`). `disallowJsonEncode` makes writing it out an error, not a mask (`E4/Schema.ts:16898-16903`).

**Q4** Conditions between fields: only a check function on the record. **Q5, Q6:** not present.
**Q8 Evolution.** Unknown keys are dropped by default, `onExcessProperty: "error"` refuses (`E4/SchemaAST.ts:525-540`). No comparison of two schemas.

**Q9 Errors.** A tree of `InvalidType`, `MissingKey`, `UnexpectedKey`, `Pointer`, `Composite`... (`E4/SchemaIssue.ts:111-154`). Default is the *first* error (`E4/SchemaAST.ts:520`).
`reportInput` is off, with a warning that it "can retain or disclose secrets" (`E4/SchemaAST.ts:573-599`).

**Q10 Extension.** Typed annotations by declaration merging (`E4/Schema.ts:19098-19124`); new kinds only as `Declaration`, never a new tag.

**Q11 Regrets.**
- v3 left notes for itself: `TODO(4.0): remove HRTime union member` (`E3/Schema.ts:6472`), `replace readonly [P]` (`E3/Schema.ts:4586`).
- **Where does the label go?** `annotate()` writes to the *last check* if there is one (`E4/SchemaAST.ts:4483-4488`), and `resolve()` reads only that one
  (`E4/internal/schema/annotations.ts:6-8`). So a title set before a check is not the resolved title (inference). One slot for "about the type" and "about the check" is a trap.
- 13 hook keys had to be excluded from exported annotations by a hand-kept list (`E4/internal/schema/annotations.ts:61-75`). An open bag mixes data and behaviour.
- Import of foreign JSON Schema refuses `pattern` by default, since a foreign regex "may block for an unbounded amount of time" (`E4/SchemaRepresentation.ts:2466-2478`).

**Q12** Steal: four slots per node; `{id, payload}` + revivers; exact/approximate mark on export. Avoid: one open annotation bag; a persisted
document without a version; meaning that depends on call order.

## 3. Pydantic 2.14.4 and pydantic-core 2.50.5

**Q1 What it is.** The Python type is the source. It is lowered to a *core schema*: nested dicts with a `type` tag, one `TypedDict` per kind (69 classes ending in `Schema` in
`PC/python/pydantic_core/core_schema.py`; for example `:947` string, `:3212` tagged union). Rust builds a validator and a serializer from it; JSON Schema is generated from it too.
The language describes itself: `PC/src/self_schema.py:1-20` is a generated core schema of core schemas, with `extra_behavior: 'forbid'`. **An intermediate
language with a self-description is what lets one author front end feed three back ends.**

**Q1b Where it leaks.** It is data-shaped but not data. `default_factory` is a callable (`core_schema.py:3040`), a discriminator may be a callable (`:3215`), and
`metadata` holds *functions* for JSON Schema. The authors on that: "It's unfortunate how functionally oriented JSON schema generation is ... debugging related issues is quite difficult
when JSON schema information is disguised via dynamically defined functions" (`P/_internal/_core_metadata.py:32-35`).

**Q2 One field.** `f: Annotated[int, Gt(1), Field(description='desc', lt=2)]` (`P/fields.py:659`). Label, limit and default share one call, `Field()`. The same thing can be
said in two places (`Annotated` and the assignment), and merging them is the sorest spot of the library:
- "HACK 1: the order in which the metadata is merged is inconsistent ... Changing this is only possible in v3 (at least)" (`P/fields.py:602-604`).
- "HACK 2: FastAPI is subclassing `FieldInfo`" (`P/fields.py:610-612`).
- The merge must know which arguments were written by hand, since `alias=None` differs from no alias (`P/fields.py:269-272`, `:716-730`).
- A dict and a callable `json_schema_extra` cannot be combined; the callable is ignored with a warning (`P/fields.py:689-712`).

**Q3 One model or several.** Two views of one schema: `mode='validation'` and `'serialization'`, titled `Input` and `Output` (`P/json_schema.py:79`, `:89`). A validator function hides the input
shape, so the author must state it: `json_schema_input_schema` (`core_schema.py:2471`, used at `P/json_schema.py:1268`).

**Q4** Conditions between fields: only validator functions. **Q5, Q6:** not present (`Any` or a model built at run time with `create_model`).

**Q7 Secrets.** `SecretStr` prints `**********` in `repr`, `str` and JSON (`P/types.py:1819-1846`), so a dump cannot be loaded back; a round trip needs a custom serializer (`:1848-1859`).

**Q8 Evolution.** No schema version. Read aliases per field. Absent and null were one thing until a `MISSING` sentinel appeared as an experiment and became stable in 2.14 (`pydantic-2.14.4/HISTORY.md:236-239`).

**Q9 Errors.** All at once, `loc` path, `type` code. **The input value is shown by default**; hiding it is a switch, `hide_input_in_errors`, default `False` (`P/config.py:754-777`). Zod 4 and Effect 4
both chose the opposite default.

**Q11 More regrets.**
- Defaults are *not validated* unless asked (`core_schema.py:3043`), so a default may be of the wrong type, and the exporter cannot check it: "we can't perform such validation during JSON Schema
  generation" (`P/json_schema.py:1343-1347`); the default is then dropped from the export with a warning (`:1366-1372`).
- **A union variant can vanish from the export in silence**: a choice that has no JSON Schema is skipped (`P/json_schema.py:1492-1495`) and that one warning is muted by default (`:272`).
- Aliases: one switch became three, "`populate_by_name` usage is not recommended in v2.11+ and will be deprecated in v3" (`P/config.py:193`); writing by alias is off by default and "expected to change" (`:1161`).
- Tagging by inference: a class walks the schema with many state fields to find the tag, and its author says "Rather than trying to do the most powerful inference possible, I think we should eventually expose
  a way to more-manually control" it (`P/_internal/_discriminated_union.py:103-104`).
- The `pipeline` API (ordered steps `validate_as`, `transform`, `constrain` as frozen data, `P/experimental/pipeline.py:30-116`) makes order explicit, but is still experimental since 2.8.

**Q12** Steal: a small tagged intermediate language that validates itself; two views from one node; reading defaults with "written by hand" remembered. Avoid: functions in metadata; two places to declare
one fact; unchecked defaults.

## 4. JSON Forms 3.9.0

**Q1 What it is.** Two documents. JSON Schema is the shape; the UI schema is a separate tree of layouts and controls whose `scope` is a JSON Pointer *into the schema* (`J/models/uischema.ts:32-47`, `:299-305`).

**Q2** A control: `{ type: "Control", scope: "#/properties/name", label, rule }`. The name of the field is written twice, once in each document, and nothing checks that the pointer
resolves: a tester only returns `false` for an unknown scope (`J/testers/testers.ts:121-131`).

**Q3 Border.** Presentation is out of the schema. The border holds for layout and labels, but a rule sits in the UI schema, so "required only if shown" must be repeated in the data schema with other words.

**Q4 Rules.** `rule: { effect, condition }`, exactly one per element (`J/models/uischema.ts:79-90`, `:229`). Effects: HIDE, SHOW, ENABLE, DISABLE and now READONLY, WRITABLE (`:95-121`). A field that must be
hidden by one condition and disabled by another needs a wrapper layout (inference). The condition went through three designs, all still alive:
- `LEAF` with `expectedValue` (`:136-143`): only equality;
- `schema`: **a condition is a JSON Schema applied to the value at a scope** (`:145-160`), so no second language. But an absent value satisfies most schemas, hence the later patch `failWhenUndefined` (`:148-159`);
- `validate`: a function inside a document (`:163-170`), which ends its life as data.
An unknown condition returns `true` (`J/util/runtime.ts:104-107`): with SHOW the element appears, with HIDE it disappears. Evaluation is in the client only.
**Value of a hidden field:** kept. `isVisible` is used only by the prop mappers, never by the reducers.

**Q5, Q6, Q7, Q8:** not present.

**Q9 Errors.** The renderer has to undo the validator: `anyOf`, `oneOf`, `allOf` and `additionalProperties` errors are thrown away (`J/util/errors.ts:127-143`), and inside a combinator an error is matched
to a control by *deep equality of the parent schema* (`:98-117`). That is what happens when the validator does not know which variant the user chose.

**Q10 Extension.** Renderers register with a *ranked tester*: `(uischema, schema, context) => number`, `NOT_APPLICABLE = -1`, highest wins (`J/testers/testers.ts:53-71`, `:310-322`). Anyone can add a renderer
without touching the schema, and an old client falls to a lower rank. It is the best open widget registry in the group.

**Q11** Variant choice by guess: each option is compiled and the first one without a *structural* error wins; an option that cannot be compiled is skipped with `console.debug` (`J/mappers/renderer.ts:1169-1205`, own TODO at `:1184`).
New values are invented: number `0`, boolean `false`, date *now* (`J/mappers/renderer.ts:195-210`).

**Q12** Steal: ranked testers; condition = the constraint language you already have. Avoid: two documents joined by an unchecked pointer; one rule slot per element.

## 5. RJSF 6.11.1 and 7.0.0-beta.5

**Q1** One JSON Schema plus a `uiSchema` with the same tree shape and `ui:*` keys (`R6/types.ts:1244-1281`). No second pointer system: position is the link. Better than JSON Forms for renames, worse for layout.

**Q4 Conditions** are JSON Schema's own: `dependencies`, `if/then/else`, `oneOf`. The client resolves them against the data on every edit, so a field "appears" since the schema itself changed.

**Q11 The central lesson: `getDefaultFormState`.** JSON Schema's `default` says nothing about when it applies, so a renderer must invent it. The result is 958 lines and *seven* behaviour switches
(`R6/types.ts:97-167`): `arrayMinItems`, `emptyObjectFields` (4 values), `allOf`, `mergeDefaultsIntoFormData`, `constAsDefaults` (3 values), `nestedDefaultsPrecedence`, `requiredBooleanDefault`. The comment
of one of them, `allOf`, needs 20 lines to say which defaults of a branch count (`R6/types.ts:111-131`). The knot:
- Which `if` branch holds depends on the data; the data depends on defaults; defaults depend on the branch.
- With `oneOf` there is no tag, so the option is *guessed*: try each with a "junk option" beside it (`R6/schema/getClosestMatchingOption.ts:20-28`), then score properties by type, `default` and `const`,
  +1 or -1, "TODO eventually, deal with enums/arrays" (`:108-122`); if scores tie, keep the selected one (`:216-218`).
- When the user switches option, old defaults pose as user input. `RC/components/fields/formDataForNewOption.ts:58-104` is a 45-line comment for one function about telling "a value the old default put there"
  from "a value the user typed". **The form data has no provenance**, so it can only compare values, and the comment admits where that is wrong (`:92-96`).
- `requiredBooleanDefault: 'populateFalse'` is the default (`R6/types.ts:160-166`): a required yes/no answers itself.

**v7 beta is a rewrite to an intermediate form.** "A root schema parsed once into nodes, one per subschema. Nothing in it changes after the parse" (`R7/schema/graph/parseSchemaGraph.ts:109`): numeric
`NodeId`, resolved `$ref`s, and typed reasons for a bad one: `dangling`, `unknown-resource`, `circular-alias` (`:42-61`). There is a merge plan and a `provenance.ts` beside it. The schema folder grew from
4,045 to 24,260 lines. Other changes: branches are now chosen from "`formData` with the computed defaults filled in" (`R7/types.ts:148-154`); a list of const options is "a choice left unpicked, as an `enum` is" (`:189-195`); all settings travel in one `SchemaContext`,
"which keeps a `customMergeAllOf` ... from being dropped partway down a call chain" (`R7/types.ts:219-224`).

**Q5, Q6, Q7:** not present. **Q10:** an unknown widget name throws and takes the form down (`R6/getWidget.tsx:122`, `:131`).

**Q12** Steal: parse once into an immutable graph with node ids; `ui` options keyed by position; "a choice left unpicked". Avoid: raw JSON Schema as the working model of a form; `default` without a rule for when; guessing variants.

## 6. Formily 2.3.7

**Q1** One document for everything: JSON Schema keywords plus `x-component`, `x-decorator`, `x-component-props`, `x-reactions`, `x-index`, and a `void` type for nodes that exist only for layout (`F/types.d.ts:11`, `:68-123`).

**Q3 The border is given up on purpose**, and the type says so: `ISchema = Stringify<{...}>`, where every key may be its type *or a string* (`F/types.d.ts:63-68`), because any value may be `{{ code }}`.
`required?: string[] | boolean | string` (`:92`). So no tool can know the limit of a field without running code. Schema keys are then renamed into runtime state by a table with surprises: `default` becomes `initialValue`,
`enum` becomes `dataSource`, and `writeOnly` becomes *`editable`* (`F/shared.js:16-24`).

**Q4 Reactions.** `{ dependencies, when, target, effects, fulfill: { state, schema, run }, otherwise: {...} }` (`F/types.d.ts:16-37`). Two styles: a field that pulls (`dependencies`) and a field that pushes state into others (`target`). A reaction may
replace part of the *schema* of another field. Because pushing gives no graph, the author must name the events, or gets `onFieldInit` + `onFieldValueChange` (`F/transformer.js:33`, `:190`).

**Q6 Expressions.** `/^\s*\{\{([\s\S]*)\}\}\s*$/` on any string, then `new Function('$root', "with($root) { return (...) }")` (`F/compiler.js:4`, `:11`, `:16`). Text that looks like code *is* code, everywhere. The
only escape is a per-field list `x-compile-omitted` (`F/shared.js:107`). Any stored schema is a program with the user's rights. nebula's separate `expressions` table is the right cure; keep it.

**Q4b Three displays, the best vocabulary here.** `visible`, `hidden`, `none`:
- `hidden`: not drawn, **value stays** in the form.
- `none`: not drawn, **value is taken out** of the form and kept in a private cache; it returns when the field returns (`FC/models/Field.js:371-389`).
- Both clear the error and are not validated by default: `validateDisplay` is `['visible']` (`FC/models/Field.js:391-396`, `FC/shared/internals.js:799`). A child inherits the parent's display (`FC/models/BaseField.js:226-237`).

**Q8** The schema says `version: '2.0'` in code (`F/schema.js:11`) and old documents are converted by registered "polyfills" per version, for example `x-linkages` into `x-reactions` (`F/polyfills/SPECIFICATION_1_0.js:105`, `:150`), only if the host calls `enablePolyfills`.

**Q12** Steal: `hidden` against `none`; layout nodes that carry no data; per-version upgraders as functions. Avoid: code in any string; `with` + `new Function`; push reactions.

## 7. Angular signal forms 22.3.4

**Q1** The *data* is the source: a typed signal holds the model. The schema is a function that is run **once** against a proxy tree of paths and records rules: `compile()` makes a root path, calls `schemaFn(path.fieldPathProxy)` and
keeps the tree (`A/fesm2022/_validation_errors-chunk.mjs:516-530`). A path used outside its own schema is an error (`:555-558`).

**Q2** `required(p.name); disabled(p.email, {when: ({valueOf}) => valueOf(p.name) === ''});` (`A/types/_structure-chunk.d.ts:1634-1637`). References to other fields are typed paths, so a rename is a compile error (`:1738`). Nothing is written twice.

**Q4 Conditions.** `applyWhen(path, cond, schema)` applies a whole block of rules under one condition, and `applyWhenValue` with a type guard gives the block the *narrowed* type (`:2035`, `:2051`). `applyEach` for lists (`:1996`). This is the neatest way to say "when mode is S3, these fields and these rules".
**Hidden:** the value stays in the model; the field "does not contribute to the validation, touched/dirty, or other state of its parent" (`A/types/signals.d.ts:43-45`, `_validation_errors-chunk.mjs:778`), and hiding is inherited (`:1679`). The framework does not hide anything, it only *warns* if a hidden field is drawn (`A/fesm2022/signals.mjs:1389-1391`).

**Q3 Metadata with a merge rule: the find of this rival.** A `MetadataKey<Read, Write, Acc>` owns a *reducer*: `min`, `max`, `or`, `and`, `list`, `override` (`A/types/_structure-chunk.d.ts:43-70`, `:94-101`). Built-in limits use it:
`REQUIRED` = or, `MIN_NUMBER` = max of all minimums, `MAX_NUMBER` = min of all maximums, `PATTERN` = list (`_validation_errors-chunk.mjs:636-645`). So two rules on one field combine by a declared law, and the control reads the effective limit. Compare Pydantic's "HACK 1".

**Q11 What a function schema cannot do.** To offer a form as a tool for an AI agent, Angular needs its JSON Schema, and the rules are opaque closures. So it *infers the schema from the current value*: `typeof value`, first item of an array
(`A/fesm2022/signals.mjs:1655-1697`), and throws if the model contains "null, undefined, empty arrays, or unsupported types" (`:1622`). Limits, patterns, labels and conditions are lost; only `required` survives (`:1687`). **This is the bill for a schema that is code.**
Also: positional condition arguments were deprecated at once for `{ when }` in `hidden`, `disabled`, `readonly` (`A/types/signals.d.ts:38`, `:72`, `:98`); `required` counts `false` as empty (`A/types/signals.d.ts:293-300`).

**Q9** Errors have a `kind` and typed data (`_structure-chunk.d.ts:738-742`, `:827-835`); a validator may be async and reports `'pending'` (`:1131`). **Q5, Q6, Q7, Q8:** not present.

**Q12** Steal: reducers on metadata; a rule block under one condition with a narrowed type; typed paths. Avoid: closures as rules; hidden meaning "not validated" when a server also reads the data.

## 8. Side by side

| Question | Zod 4 | Effect 4 | Pydantic 2 | JSON Forms | RJSF | Formily | Angular |
|---|---|---|---|---|---|---|---|
| Source of truth | value | AST value | Python type to core schema | 2 documents | 1 schema + `uiSchema` | 1 document | typed data + function |
| Can be stored and run again | no | yes, with revivers | no (callables) | yes, unless `validate` | yes | yes, as code | no |
| Label lives in | side registry | node or key context | `Field` | UI document | schema or `ui:` | schema | template |
| Condition language | closure | closure | closure | JSON Schema at a pointer | JSON Schema | JS string | closure over typed paths |
| Value of a hidden field | - | - | - | kept, still validated | depends on branch and `omitExtraData` | `hidden` kept, `none` removed | kept, not validated |
| Variant chosen by | declared tag | literal tags found in the AST (`E4/SchemaAST.ts:3527`) | declared or inferred tag | first that fits | score | - | type guard |
| Input value in errors | off | off | **on** | Ajv | Ajv | - | - |
| Export says if it is exact | no, throws | **yes** | no, may drop | - | - | - | infers from value |

## 9. For nebula-schema

**Steal, in order of value**
1. **Slots instead of one bag** (Effect `context` + `checks` + `encoding`): facts of the *type*, of the *place*, of the *stored form* and of the *presentation* in four named slots. nebula's field structs hold them flat in one list today (`nebula/crates/schema/src/field.rs:92-104`: `label`, `description`, ... `visible`), and `docs/DESIGN.md:314` says "Full schema equality remains conservative and includes UI fields": with slots, equality and compatibility can ignore presentation by construction.
2. **Exact or approximate mark on every projection** (Effect): JSON Schema, form and client checks each say "accepts exactly" or "accepts more". It replaces a registry of `x-nebula-*` caveats with one propagated bit, and it tells the client which passes prove nothing.
3. **`{id, payload}` for each open thing, with an explicit reader table** (Effect revivers): formats, widgets, option sources, custom rules. Unknown id: keep and show, never run, which is nebula's present rule for unknown kinds, applied to rules too.
4. **A merge law per annotation** (Angular reducers): when `within(...)`, `flatten` or a newtype adds a limit, the law (tightest wins, or, list, last wins) is declared once per key.
5. **A rule block under one condition** (Angular `applyWhenValue`), as data: `when mode = "s3" { fields, rules }` in place of the same `visible_when` on each field.
6. **Names for hiding**: "not shown", "not shown and left out", "must be empty". nebula's policy v2 (hiding never waives checks) is stricter than Angular and Formily, whose client and server would disagree; keep it, but let an author say the second and third.
7. **Provenance of a value** (RJSF's missing piece): the stored document or the editor protocol should tell "default applied" from "typed by the user"; otherwise a change of default or of variant cannot be handled.

**Avoid**
1. Closures anywhere in the schema: each of Zod, Pydantic and Angular lost a projection to them.
2. Choosing a variant by trying: always a declared tag, checked when the schema is built.
3. A default without a stated law: who applies it, when, in which form, and is it validated. nebula keeps defaults as annotations; the law should be in the wire format, or each client will invent RJSF's seven switches.
4. Silent loss in a projection (Pydantic `skipped-choice`, Effect's dropped annotations, Zod's uncompiled fallback): report every loss.
5. One fact with two places to write it (Pydantic `Annotated` and assignment, JSON Forms scope and property).
6. A string that may be code anywhere (Formily).

**Not found in any of the seven:** options or shapes loaded at run time as part of the schema, references to a shared connection, expressions kept apart from look-alike text, a schema version with a compatibility check. nebula has no example to copy here; look at workflow engines and infrastructure tools for those.
