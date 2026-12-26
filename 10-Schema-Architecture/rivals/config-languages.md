# Config languages: when type, constraint, default and value are one thing (or are kept apart)

All claims were read in the source, nothing was run. Unpacked under `./src/`. Short names used below:

| Tag | Package and version | Root of the paths |
|---|---|---|
| CUE | `cuelang.org/go` v0.18.1 (Go proxy zip) | `cue/cuelang.org/go@v0.18.1/` |
| NCL | `nickel-lang-core` 0.20.0 (crates.io) | `nickel/nickel-lang-core-0.20.0/` |
| NCLP | `nickel-lang-parser` 0.5.0 (crates.io, holds the merge priority type) | `nickel-parser/nickel-lang-parser-0.5.0/` |
| PKL | `org.pkl-lang:pkl-core` 0.33.2, `.pkl` stdlib out of the main jar | `pkl-core-jar/org/pkl/core/stdlib/` |
| TSP | `@typespec/compiler` 1.19.0 | `typespec-compiler/package/` |
| TSPV | `@typespec/versioning` 0.89.0 | `typespec-versioning/package/` |
| TSPH | `@typespec/http` 1.19.0 | `typespec-http/package/` |
| TSPJ | `@typespec/json-schema` 1.19.0 | `typespec-json-schema/package/` |
| JS | `jsonschema` 0.67.0 (crates.io) | `jsonschema/jsonschema-0.67.0/` |
| AJV | `ajv` 8.20.0 | `ajv/package/lib/` |

UNVERIFIED: the Java evaluator and code generators of Pkl. Maven Central answered 429 for both `-sources.jar` files on every try;
only the stdlib and the message file were read. Nothing below rests on the Java code.

## The answer in one table

| | One thing or several? | What that costs |
|---|---|---|
| CUE | Type, limit, default and value are all *values* in one lattice | The default leaks into compatibility and export; field order is lost. Repairs are under way |
| Nickel | Value + metadata record; limit = lazy function ("contract") | `or` / `not` of limits is only approximate; merge law of metadata is written five times |
| Pkl | Class property = type(predicate) = default. Three slots, one line | The predicate is opaque: reflection cannot show it, errors are poor |
| TypeSpec | Type graph + side tables keyed by property. Lenses compute other types | Lenses are clean; but the lens is recursive and position-dependent, and history has holes |
| JSON Schema | Assertions + annotations in one object | Defaults, labels, secrets, order, expressions are outside what anything enforces |

---

## 1. CUE

**Q1 What is the schema.** A value. `int`, `>=1`, `20` and `{port: int}` live in one lattice and `&` combines them.
There is no separate schema type; `cue.Value` is both. Generated from it: JSON Schema, OpenAPI, Go code.

**Q2 One field.** From the test data (CUE `encoding/jsonschema/testdata/generate/defaults.txtar:13`):
```cue
bounded?: *20 | int & >=1 & <=100      // optional; default 20; limit 1..100. Label = the doc comment above
```
Nothing is written twice. Widget, group, order have no place; free `@attr(...)` text carries them (CUE `cue/attribute.go:112-125`).

**Q3 One model; the border does not hold for defaults.** This is the main lesson of this file. The default is a *mark on an arm of an
or-type*, so each consumer must dig it out again:
- JSON Schema export **drops every default**: "A default value is not part of a generated JSON Schema" (CUE `encoding/jsonschema/testdata/generate/defaults.txtar:1`).
- JSON Schema import drops it too. `constraintDefault` is an empty function: "TODO make the default value available in a separate template-like CUE value outside of the usual schema output" (CUE `encoding/jsonschema/constraints_generic.go:54-57`).
- The OpenAPI export finds it, unless the field also uses a reference (`disallowDefault`), and hides `[]` (CUE `encoding/openapi/build.go:347,423-431`).
- The authors want out: "This may change when we completely separate default values from values" (CUE `encoding/openapi/build.go:462-463`).
- Two different defaults that meet do not fail, they vanish: `(*"tcp"|"udp") & (*"udp"|"tcp")` gives `"tcp" | "udp" // default is _|_` (CUE `doc/ref/spec.md:881`).

**The default corrupts the compatibility answer.** `Value.Subsume` says it tests whether v is "a backwards compatible (newer) API version of w"
(CUE `cue/types.go:1825-1826`), but without the `Raw` option it first *replaces the old schema by its default* (`cue/types.go:1846-1848`,
`internal/core/subsume/value.go:36-42`). Their own test proves the hole: `<5` is reported compatible with `*3 | int`, although `int` admits 100
(CUE `cue/types_test.go:2562-2569`); with `Raw` the answer is `false` (`:2570-2579`). And with `Raw` a mere change of the default is a break in
both directions, because the rule is `⟨v2,d2⟩ ⊑ ⟨v1,d1⟩ if v2 ⊑ v1 and d2 ⊑ d1` (CUE `doc/ref/spec.md:839`; test `internal/core/subsume/value_test.go:392-395`). One relation cannot answer both
"does old data still pass" and "does an absent field now mean something else".

**Compatibility check, the good part.** Named profiles over one algorithm: `CUE`, `Final` (right side is data), `API` (ignore closedness)
(CUE `internal/core/subsume/subsume.go:25-73`). A failure may be marked `inexact`: "the result could be a false negative" (`subsume.go:97`,
`ErrInexact` `:124`). Patterns are only equal or unknown (`vertex.go:243-255,269-274`). Weak point: the mark is forgotten in places
("TODO: should this be marked as inexact?" `value.go:181,231`), so a plain "no" may also mean "do not know".
Inside evaluation they gave subsumption up: "NEW ALGORITHM NO LONGER VERIFIES SUBSUMPTION. SUBSUMPTION IS INHERENTLY IMPRECISE" (`internal/core/adt/disjunct.go:74-81`).

**Q4 Conditions.** Same language: `if` inside a struct adds fields. When the condition is not decided yet, the struct is *incomplete*, not wrong:
error codes separate `eval`, `user`, `structural_cycle`, `incomplete`, `cycle` (CUE `internal/core/adt/errors.go:50-75`), and `IsIncomplete()`
is what every caller asks (`:103-108`). There is no notion of a hidden field: a field that no branch adds is simply an unknown field and a closed struct rejects it.
On export an undecidable condition is dropped and the struct keeps only its fixed fields (`encoding/jsonschema/generate.go:840-848`).

**Q5** Only patterns `[string]: T`; no lists or shapes loaded at run time. **Q6** Expressions are native, so nothing tells an expression from text for a stored value: not present.
**Q7 Secrets** Not present in `cue/`, `internal/core/adt/`, `encoding/openapi/` (search for "secret" and "redact" gives nothing).

**Q8 Evolution.** The *language* evolves better than the schemas: each file carries a language version, each new rule is a struct tag
`experiment:"preview:v0.15.0,stable:v0.18.0"` with an optional `withdrawn` stage, and `cue fix` rewrites old files
(CUE `internal/cueexperiment/file.go:37-43,68-75`). The version decides what the same text means. Schemas have no version of their own.
Unknown fields: a definition is closed for typos, a plain struct is open. This needed 150 lines of rules about "evidence" (`internal/core/adt/typocheck.go:17-167`)
and is admitted to be arbitrary: "This choice is somewhat arbitrary. The main reason ... is to be compatible with V2" (`:58-60`).

**Q9 Errors.** All at once, with a list of positions. Codes describe the evaluator, not the rule. A custom text came late: `error("...")`, "Added: v0.14.0"
(CUE `internal/core/compile/builtin.go:39-41`). **Q10** Attributes are free text; a reader that does not know one ignores it.

**Q11 Regrets.**
- *Field order.* Unification has no order, so a whole package rebuilds one from source positions as a graph sort, and still falls back to
  "lexicographical sorting" when a middle node loses the information (CUE `internal/core/toposort/vertex.go:17-66`). A form cannot live with that.
- *Defaults need layers.* They now add a priority number to defaults, by file: "higher values taking precedence", plus an `isData` flag for
  "data defaults, which have different merging semantics from regular defaults" (CUE `cue/token/position.go:417-422`, `internal/core/adt/disjunct2.go:693-725`), with an open TODO on what a
  higher layer does to an inner default (`internal/core/layer/layer.go:19-30`). The same idea as Nickel's priorities, bolted on afterwards.
- *Embedding a closed struct opened it silently.* Fixed by a new operator and a file migration (`ExplicitOpen`, "Note: Requires cue fix when upgrading", `internal/cueexperiment/file.go:68-75`). Lists get the same repair now (`OpenLists`, `:111-119`).
- *Export "best effort" goes the wrong way*: what cannot be said is "rendered as permissively as possible rather than causing an error" (`encoding/jsonschema/generate.go:44-47`); an unknown validator becomes `true` (`:826-828`). No list of what was lost.
- The OpenAPI generator is being replaced by a second one (`encoding/openapi/openapi.go:109-110`).

---

## 2. Nickel

**Q1** A record field is a pair: optional value + `FieldMetadata { doc, annotation, opt, not_exported, priority }` (NCL `src/term/record.rs:124-134,285-294`).
Schema and data use the same record; `config | Schema` merges them. So the *value* and the *facts about the value* are two slots, unlike CUE.

**Q2** Real fragments (NCL `src/serialize/mod.rs:1126`, `stdlib/std.ncl:1487-1492`):
```nickel
{ a | default = 1, b | doc "doc" = 2+2, c = 3 }        # default and doc are marks before the value
message | String | optional,  notes | Array String | optional    # type/limit, then the mark
```
All facts hang on the name with `|`; nothing is written twice.
**Q3** The default is an ordinary value with the lowest priority: `Bottom < Neutral = 0 < Numeral(n) < Top` (NCLP `src/ast/mod.rs:170-187`).
So "schema default", "environment preset" and "the user's answer" are one mechanism with one order. Equal priorities merge, a higher one replaces
(NCL `src/eval/merge.rs:486-502`). Fields that depend on an overridden field are recomputed (`:355-363`).

**The merge law of metadata is written five times, in two versions.** For `optional`:
- two marks on *one declaration* add up: `opt: left.opt || right.opt` (NCL `src/term/record.rs:171`; NCLP `src/ast/combine.rs:30`, `src/utils.rs:272`);
- two *declarations of one field*: "optional iff both are": `opt: metadata1.opt && metadata2.opt` (NCL `src/eval/merge.rs:521-523`, `src/ast/compat.rs:1567`).

The code itself says that the shared function "produces subtly different behaviour from the runtime merging code ... we ... replicate the merging logic instead" (`src/ast/compat.rs:1562-1563`)
and "FIXME: We're duplicating a lot of the logic" (`:1504`). For docs nobody decided: "FIXME: how to merge documentation? Just concatenate?" (`src/eval/merge.rs:541`).
Any schema where a parent adds facts to a field of a child (nebula: `within(...)`, `flatten`) needs a stated law **per fact**, for each of the two situations.

**Q4** Conditions are plain code (functions of the record). No hidden-field notion. **Q5** Not present. **Q6** Native expressions; not present as stored data.
**Q7** Only `not_exported`: the field exists for code, is skipped on output (`src/term/record.rs:577-590`); it is sticky under merge (`:173`), which is the right law for a secret as well. No masking in errors.

**Limits as lazy functions: what it breaks.** A contract has an *immediate* part (returns `'Ok`/`'Error`) and a *delayed* part that fires when the inner field is read.
Because `any_of` may look only at the immediate part, `any_of [{ foo | String }, { foo | Number }]` always takes the first arm, and
`{foo = 1+1}` is rejected (NCL `stdlib/std.ncl:1916-1933`; the text itself mixes up which arm wins). `not (Array Number)` rejects `["a"]` (`:2003-2009`). The kinds had to be split later into predicate, validator, custom
(`:1500-1546`) and the first form, a naked function, is now deprecated (`:1784-1789`, warning in `src/error/warning.rs:33`).

**Q8** No versions, no compatibility check. Equality of two contracts is a bounded guess: follow at most 12 links, else "not equal" (`src/eval/contract_eq.rs:9-23,57-60`).
**Q9** Best errors of the group: a "blame label" with a polarity that says *which side* broke the promise, the value or its user (`src/label.rs:276-281,303-305`), plus message and notes. An extra field asks "Have you misspelled a field?" and shows how to open the record (`src/eval/merge.rs:307-317`).
A delayed error stops the run and "can't be caught in user-code" (`:327-330`), so the first one that fires ends the run.
**Q10** Anyone writes a contract; tools see only a function.
**Q11** Reading into Rust: "what to do about fields without definition is not totally clear" and optional-without-value fails today (`src/deserialize.rs:589-596`).
A merge of two values throws the static type away because it is "in general invalidated by the merge" (`src/eval/merge.rs:483-491`).

---

## 3. Pkl

**Q1** A class. The module is an object of the class; user files *amend* it. Renderers turn it into JSON, YAML, plist, properties (PKL `base.pkl:541-656`); code generators are separate packages (not read).
**Q2** Real example (PKL `Command.pkl:115-124`, `:203`; `EvaluatorSettings.pkl:74-82`, `:341-344`):
```pkl
/// Hide this command from CLI help.
hide: Boolean = false                                       // label, type, default on two lines
noOp: Boolean(implies(!subcommands.isEmpty)) = !subcommands.isEmpty   // rule over another field; computed default
address: Uri(startsWith("http://"))?                        // limit inside the type; optional
color: ("never" | "auto" | "always")?                       // choice; but labels only in prose above
completionCandidates: "paths" | *Listing<String>(isDistinct) // default arm marked with *
```
Shortest syntax of all. Weak: choices have no labels, so the doc comment lists them a second time (`EvaluatorSettings.pkl:76-82`).
**Q3** Type, limit and default are three slots of one line, so no CUE problem: a default is a value that is *checked by* the limit, not part of it.
Presentation sits in typed annotations next to the field: `@Flag { shortName; metavar; hide }`, `@BooleanFlag`, `@CountedFlag` (PKL `Command.pkl:65-85,135-171`).
So a CLI is a *projection* of an ordinary class, with one annotation class per presentation. Annotations are themselves classes with checked fields.
**Q4** A rule over several fields sits on the *use* of the type, not in the class: `evaluatorSettings: EvaluatorSettings((modulePath != null).implies(isFileBasedProject), ...)` (PKL `Project.pkl:201-207`). A parent narrows a child without touching it.
**Q5** Not present.

**Q6 The most relevant new idea of the five: typed references (`pkl:ref`, since 0.32).** Made for "CI pipelines, build graphs, workflow tools" (PKL `ref.pkl:19-29`).
`Reference<Domain, T>` is a value whose real content is unknown now:
- `outputs.file` on a `Reference<D, Outputs>` is checked against class `Outputs` and yields `Reference<D, String>`; the path is *recorded*, not read (`ref.pkl:72-94,176-191`).
- It is not text. It has domain, data and a path of `Access { property | key }` (`:59-68,205-223`); the domain alone decides how it is printed, e.g. `{{ outputs/file }}` (`:132-175`). No confusion with a string that looks the same.
- Assigning needs the type to say so (`myReference: Reference<MyDomain, Listing<String>>`, `:36`), so "may be an expression" is part of the field's type.
- **Limits are erased**: "Constrained types cannot be referent types ... Member access will return a new reference whose referent type has its constraints erased" (`:102-104`). They saw that a reference proves the *type* now and the *limit* only later. A clear two-phase border.
- `out Domain, out Type`: references are covariant (`:176`), so an `Int` reference fits a `Number` field.

**Q7 Secrets.** Not present. The settings class shows a token in plain text as its own example: `["Authorization"] = "Bearer abc123"` (PKL `EvaluatorSettings.pkl:280-282`).
**Q8** `@Since`, `@Deprecated { since; message; replaceWith }` where `replaceWith` is *code* "for tools to automatically replace usages" (PKL `base.pkl:151-184`), and `minPklVersion`, "enforced by the Pkl runtime" (`:247-254`), so an old reader refuses at once. No compatibility check between two versions of a class.
**Q9** The message of a broken limit is the source text of the predicate: "Type constraint `{0}` violated." (`pkl-core-jar/org/pkl/core/errorMessages.properties:364-365`). No code, no friendly text.
The stdlib authors avoid their own feature for this reason: "NB: not using isDistinctBy constraint because the command runtime can give better errors" (PKL `Command.pkl:129`).
**Q10** Anyone defines an annotation class; tools that do not know it ignore it.
**Q11 Regrets.** The predicate is **invisible to tools**: `reflect.DeclaredType` has only `referent` and `typeArguments` (PKL `reflect.pkl:384-396`; the word "constraint" does not occur in the file).
So docs, forms and exports can never show `>= 1`. Some rules stay in prose: "(not schematically enforced)" (`EvaluatorSettings.pkl:255-256`). `pkl:protobuf` is "scheduled for removal without replacement" (`protobuf.pkl:19-24`).

---

## 4. TypeSpec

**Q1** A type graph from `.tsp` source. A decorator is a JS function that writes into a *state map* keyed by the property (TSP `dist/src/core/visibility/core.js:28,72-73,92`). Emitters read graph + maps and produce OpenAPI, JSON Schema, clients.
**Q2**
```typespec
@minValue(18) scalar Age extends int32;    // limit on a named type or on a property (TSP lib/std/decorators.tsp:238-239)
region?: string = "westus",                // optional + default (TSPH lib/decorators.tsp:354)
```
Label (`@summary` or doc comment), limit, optional, default: four separate facts, nothing twice.

**Q3 One model, several lenses. This is the best answer of the group.** Each property carries a *set* of life-cycle marks; a view is a filter:
```typespec
model Dog { @visibility(Lifecycle.Read) id: int32;                      // TSP lib/std/visibility.tsp:44-55
            @visibility(Lifecycle.Create, Lifecycle.Update) secretName: string;
            name: string; }                                             // no mark = visible in all five
model ReadDog is Read<Dog>;  model UpdateDog is Update<Dog>;            // :469, :507
```
- The classes are ordinary enums, so a library may add its own axis, e.g. "who sees it" (`dist/src/core/visibility/core.js:3-14`). `Lifecycle` = Create, Read, Update, Delete, Query (`lib/std/visibility.tsp:229-256`). A filter is `any` / `all` / `none` (`:267-285`).
- Marks can be *sealed*; a later change is an error (`core.js:16-18`, `:212-221`).
- **A lens is not a list of fields to drop.** `Update` turns the types of optional nested models into `CreateOrUpdate`, "so that nested models may be fully updated" (`lib/std/visibility.tsp:374-376`).
- **The patch lens is its own transformation** (TSPH `dist/src/merge-patch.js`): items of a list use the *Create/replace* rules (`:212-217`); records use create-or-update (`:218-224`); every field becomes optional except the tag of a union (`:166-167`, `:79-88`); a field may be `null` (= erase) only if it was optional **or has a default** (`:161-165`); defaults are removed (`:168`), our reading: else an absent field would look like "reset"; a source that itself contains `null` is refused, because `null` already means "erase" (`:26-35`).
- Identity is kept: a derived property remembers its source property (`:170-173`), and a lens that changes nothing returns the *same* type (TSP `dist/src/lib/visibility.js:424,433`), so no needless copies.

**The border fails open.** No mark means visible everywhere (`core.js:93-106`). `@secret` is a separate mark, "should be treated carefully" (TSP `lib/std/decorators.tsp:294-303`), and does not remove `Read`.
The JSON Schema emitter reads neither `@secret` nor visibility at all (no use in TSPJ `dist/src/json-schema-emitter.js`; imports on line 2). Forget one mark and a secret is in the response model.

**Q4** Conditions between fields: not present, only tagged unions. **Q5** Not present. **Q6** Not present. **Q7** See above: a hint only.

**Q8 Versions: one source, old shapes computed.** The author writes only the *newest* model plus history marks: `@added`, `@removed`, `@renamedFrom(v, "old")`, `@madeOptional`, `@madeRequired`, `@typeChangedFrom(v, oldType)` (TSPV `lib/decorators.tsp:74-203`).
`createVersionMutator` then makes the exact shape of any past version (TSPV `dist/src/mutator.js:50-130`). The compiler checks the history itself: a property cannot refer to a type that did not exist then (TSPV `dist/src/lib.js:47-59`), a mark must agree with the current model (`:69,75`), and an old name must be free in that version (`:81`).
Holes, all visible in the code:
- One `@madeOptional` and one `@madeRequired` per property (`dist/src/decorators.js:114-120`), and the first wins (`mutator.js:183-202`): optional, then required, then optional again cannot be said.
- No mark for a changed **default** or a changed **limit** (the list of decorators is complete above), although both change what stored data means.
- It describes shapes, never *how to convert a value*.

**Q9** Codes such as `visibility-sealed`, all at once, for authors only. **Q10** Any library adds decorators; a wrong emitter silently ignores them.
**Q11 Regrets.**
- *Implicit lens.* PATCH once made every body "deeply optional" by itself; now "`implicitOptionality` is deprecated and will be removed ... use an explicit patch model" (TSPH `lib/decorators.tsp:274-285`).
- *Lens as in-place decorator.* `@withVisibilityFilter`, `@withLifecycleUpdate` are deprecated in favour of type functions `Read<T>`, `Update<T>` (TSP `lib/std/visibility.tsp:316,403`). A lens must be `T -> T'`, not a mutation of T.
- Two parallel models of the same fact: enum members in the compiler, bit flags in HTTP with extra synthetic flags `Item` and `Patch` (TSPH `dist/src/metadata.d.ts:7-38`), which need conversion code (`metadata.js:78-168`).
- The engine under it is still `@experimental`. It hands out both source and clone; an edit of the source by mistake makes results "sensitive to the order in which the mutator was applied" (TSP `dist/src/experimental/mutators.d.ts:218-221`).

---

## 5. JSON Schema, read through two strict implementations

**Q1/Q3** One object mixes *assertions* (reject a value), *applicators* and *annotations* (say something). The whole annotation vocabulary is seven words: `title, description, default, deprecated, readOnly, writeOnly, examples` (AJV `vocabularies/metadata.ts:3-11`; JS `metaschemas/draft2020-12/meta/meta-data.json`).
`format` is an annotation, not a check, in the standard dialect (JS `metaschemas/draft2020-12/schema.json:10`).

**What it cannot say that a form needs** (none of these has a keyword in the vocabularies above):
label of one option, group, order of fields, placeholder, widget; "shown only when" apart from "allowed only when"; options or columns loaded at run time; "literal or expression";
"this is a secret" (nearest is `writeOnly`, a note); id of a shared connection; code or text of an error; read aliases; "keep / clear / write new".

**Defaults do nothing by themselves.** AJV fills them only with an option, by *changing the input*, and ignores them inside `anyOf`, `oneOf`, `not` and the test of `if`: "default is ignored for: ..." (AJV `compile/validate/defaults.ts:16-32`; `vocabularies/code.ts:151`, `applicator/oneOf.ts:58`). So the default of a field in a chosen variant is never applied without a real discriminator. With `useDefaults: "empty"` it also overwrites `""` and `null` (`:26-28`): "cleared by the user" is lost.
Coercion has the same illness: `null` becomes `""`, `0` or `false` before the check (AJV `compile/validate/dataType.ts:90-126`).

**Q4** `if/then/else` and `dependentRequired`; a hidden field has no meaning. Closing a record that has conditional parts needs `unevaluatedProperties`, which is run-time bookkeeping of what was seen (AJV `vocabularies/unevaluated/unevaluatedProperties.ts:33-44,71-73`), and `additionalProperties` cannot do it.
**Unions.** `oneOf` gives useless errors, so both libraries add OpenAPI's `discriminator`. AJV's list of refusals is a specification of a sound tagged union: tag required, each arm has `const` or `enum`, values unique strings, no `mapping` (AJV `vocabularies/discriminator/index.ts:28-34,76-107`).

**Q8a "Must understand" flags.** A dialect lists its vocabularies with `true` (reader must know it) or `false` (may ignore) (JS `metaschemas/draft2020-12/schema.json:4-12`). The Rust crate enforces it: "A meta-schema that requires an unknown vocabulary is rejected", unless the caller declares support (JS `src/options.rs:479-497`). AJV's strict mode does the same per word: `unknown keyword` is an error (AJV `compile/util.ts:21-28`). This is the missing piece for old clients and new schemas: not "ignore unknown" and not "refuse unknown", but the *author* says which.

**Q8b Compatibility as subtraction. The strongest single find for nebula.** The crate that nebula already has as a dev-dependency (`jsonschema`, pin 0.63.1, where `subtract` and `covers` exist too: `src/canonical/schema.rs:552,674` of that version) holds a `canonical` module of about 30,000 lines:
- `old.subtract(&new)` returns **a schema of exactly the values that stopped being accepted**: `string` minus `string, maxLength 50` = `string, minLength 51` (JS `src/canonical/mod.rs:63-89`). Not "incompatible at /name", but *which data breaks*.
- "The direction to check depends on who sends the value": requests check `old - new`, responses check `new - old` (`:91-97`). This is the same axis as TypeSpec's Create/Read lens.
- Three answers. `Unknown` carries its reason, e.g. `CounterexampleNotFound`, `DifferenceTooLarge` (JS `src/canonical/schema.rs:65-81,94-101`), and the docs say which way to read it: `covers` - test for `Yes`; `satisfiability` - test for `No` (`mod.rs:186-199`).
- An impossible schema (`minimum 10, maximum 5`) is found the same way: satisfiability `No` (`mod.rs:36-38`): a free lint "this form can never be filled in".
- A choice by a constant tag is split into one case per value, so many `if/then` do not explode (`src/canonical/parse.rs:3336-3356`).
- Limits: experimental API (`mod.rs:3-7`); patterns are compared as text (`:12-13`); annotations, so also defaults, are dropped (`:55`); an unmodelled keyword such as `dependencies` turns the **whole document** into `Raw` with the pointer of the culprit (`:47-49,150-162`, `parse.rs:2147`).

**Q9** AJV: `keyword`, `instancePath`, `schemaPath`, `params` (AJV `types/index.ts:86-99`); one error by default, `allErrors` for all; `verbose` puts the *data* into the error (`:95-98`). The Rust crate added `masked()` as an option: safe text is not the default (JS `src/error.rs:637-649`).
**Q10** Custom keywords and formats by name; the unknown format is an error in strict mode only (AJV `vocabularies/format/format.ts:82-91`). `$dynamicRef` lets a dialect extend a recursive schema from outside (AJV `vocabularies/dynamic/dynamicRef.ts:8-18`); no form needs it, a kind registry does the job plainly.
**Q11** AJV v8 made strict mode the default and removed `strictDefaults`, `strictKeywords`, `unknownFormats` (AJV `core.ts:170-208`): years of silently ignored schema mistakes.

---

## Q12 Steal

1. **Lenses as pure functions of one model** (TypeSpec, not its defaults): each field has a set of marks; `create`, `read back`, `edit`, `run` are computed schemas; the edit lens follows the merge-patch rules above. Nebula has `Patch<T>` and the input/output polarity as two separate ideas; they are two lenses of one mechanism.
2. **Compatibility = the set of lost values** (jsonschema): return a witness value, choose the direction by lens, keep `Unknown` with a reason. Nebula has Yes/No/Unknown already (`crates/schema/src/compat/mod.rs`); the witness and the direction per lens are new.
3. **Typed reference with erased limits** (Pkl): a stored expression that is a plain path (`node.output.file`) becomes data `{domain, source, path[]}`, checked for type at edit time; limits stay an explicit duty for run time.
4. **Order of priorities instead of "the" default** (Nickel, later CUE): schema default < preset < user answer < forced by policy, as one ordered list, kept *outside* the type.
5. **"Must understand" bit per extension** (JSON Schema vocabularies): the schema says whether an old editor may ignore a fact or must refuse the form.
6. **Newest shape + history marks, old shapes computed** (TypeSpec versioning), with the two holes closed: changed default, changed limit, and a converter for the value.

## Q12 Avoid

1. **A default inside the type** (CUE). It breaks compatibility, export and merge at once; CUE is taking it out again.
2. **Limits as opaque functions** (Pkl, Nickel lazy contracts). They cannot be shown, exported, compared or combined with `or`. A limit must be data; a function is allowed only as a named rule with a code.
3. **Lenses that act by themselves or fail open** (TypeSpec PATCH, `@secret` beside visibility). A secret must have no `Read` mark by construction, and a lens must be asked for by name.
4. **"Best effort, as permissive as possible" export without a report** (CUE). Export must return the schema *and* the list of rules it could not say.
5. **Field order from unification** (CUE). Order is a fact of the author; keep it as data.
6. **One merge function for metadata** (Nickel). State the law per fact: `secret` and `not_exported` = sticky OR; `optional` = AND between declarations; label = nearest wins; limits = both.
7. **Defaults or coercion that rewrite the input before the check** (AJV): "cleared" and "never set" become one thing.
