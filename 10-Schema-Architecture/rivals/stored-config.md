# Rivals: schemas of stored configuration that must live for years

Read from source, nothing run. Versions and path prefixes (all under `./src/`):

| Tag | Package, version | Prefix |
|---|---|---|
| TF | terraform-plugin-framework v1.19.0 | `tf-framework/github.com/hashicorp/terraform-plugin-framework@v1.19.0/` |
| TV | terraform-plugin-framework-validators v0.19.0 | `tf-validators/github.com/hashicorp/terraform-plugin-framework-validators@v0.19.0/` |
| TG | terraform-plugin-go v0.31.0 | `tf-go/github.com/hashicorp/terraform-plugin-go@v0.31.0/` |
| CTY | go-cty v1.20.1 | `go-cty/github.com/zclconf/go-cty@v1.20.1/` |
| KX | apiextensions-apiserver v0.38.0 | `k8s-apiext/k8s.io/apiextensions-apiserver@v0.38.0/` |
| KA | apiextensions-api v0.38.0 (types, now a separate module) | `k8s-apiext-api/k8s.io/apiextensions-api@v0.38.0/pkg/apis/apiextensions/v1/` |
| KM | apimachinery v0.38.0 | `k8s-apimachinery/k8s.io/apimachinery@v0.38.0/` |
| BUF | bufbuild/buf v1.76.0 | `buf/github.com/bufbuild/buf@v1.76.0/private/bufpkg/bufcheck/bufcheckserver/` |
| PV | protovalidate (proto) v1.2.2 | `protovalidate-proto/github.com/bufbuild/protovalidate@v1.2.2/proto/protovalidate/buf/validate/validate.proto` |
| PG | protovalidate-go v1.4.1 | `protovalidate-go/buf.build/go/protovalidate@v1.4.1/` |
| SM | smithy-model 1.75.1 | `smithy-model/software/amazon/smithy/model/` |
| SD | smithy-diff 1.75.1 | `smithy-diff/software/amazon/smithy/diff/` |
| AB | airbyte-cdk 7.53.0 | `airbyte-cdk/airbyte_cdk-7.53.0/airbyte_cdk/` |

Not read: structured-merge-diff (unpacked only), Terraform core itself (only the plugin side), the Kubernetes CEL cost library, the Airbyte platform and UI.
"Inference" marks my reading, not a statement of the source.

---

## 1. Terraform

**Q1 What is the schema.** A Go *value* built by a method; one struct per type and per concept (`StringAttribute` for resources, another for data sources, and so on). TF `resource/schema/schema.go:23` holds `Attributes`, `Blocks`, descriptions and `Version int64` (`:71`). It is lowered to a much smaller protobuf `Schema` (TG `tfprotov6/internal/tfplugin6/tfplugin6.proto:92-164`): name, type, required/optional/computed, sensitive, write_only, deprecated. **Validators, defaults and plan modifiers never cross the wire**; core has to call the plugin to run them.

**Q2 One field.** Shortest real example, TV `stringvalidator/also_requires_example_test.go:17-25`:
```go
"example_attr": schema.StringAttribute{
    Optional: true,
    Validators: []validator.String{ stringvalidator.AlsoRequires(path.Expressions{ path.MatchRoot("other_attr") }...) },
},
```
Written twice: the model struct that receives the value is separate from the schema; `Description` and `MarkdownDescription` are two fields for one text (TF `resource/schema/string_attribute.go:75,81`). There is no label or widget: the "form" is HCL text.

**Q3 Models.** Shape (`tftypes`), schema (`fwschema`) and value given to code (`basetypes`, always three-state: null / unknown / known) are three models. The border holds at the RPC, but every author pays for it with null and unknown checks.

**Q4 Rules between fields.** Go code plus path expressions with relative steps (`AtParent()`, `AtAnyListIndex()`; TF `path/expression.go:26-33`), so a rule can be reused inside a list item. Server side only. There is no "hidden field" idea.
Trap: every validator must remember to skip unknown by hand. TV `internal/schemavalidator/also_requires.go:60-64` does so, but at `:94-97` the first unknown target does `return`, which silently drops the checks for the *remaining* targets.

**Q5 Shapes known at run time.** `DynamicAttribute`: "Static types are always preferable over dynamic types … practitioners will receive less helpful configuration assistance" (TF `resource/schema/dynamic_attribute.go:30-33`). Once chosen, the concrete type "must remain consistent between plan and apply" (`:41-42`). On the wire the type travels next to the value (CTY `cty/msgpack/marshal.go:53-57`). No option lists.

**Q6 A value that is not known yet. The best idea here.**
- Unknown is a value *with a type*, not a marker string (CTY `cty/unknown.go:41-59`).
- Unknown can be **refined**: not null, string prefix, number range, collection length (CTY `cty/msgpack/unknown.go:36-41`). `Refine().NotNull().StringPrefix("https://")` lets a check answer *before* the value exists (CTY `docs/refinements.md:32-47`).
- Refinements only ever shrink the range, so an old reader may drop them and stay correct (CTY `docs/refinements.md:255-262`). The decoder ignores refinement keys it has not seen: "to allow for future expansion" (CTY `cty/msgpack/unknown.go:231-234`).
- Unknown has a *reason* at protocol level: `RESOURCE_CONFIG_UNKNOWN`, `PROVIDER_CONFIG_UNKNOWN`, `ABSENT_PREREQ` (TG `tfplugin6.proto:325-337`).

**Q7 Secrets: three generations.**
1. `Sensitive` hides CLI output only: "does not impact how values are stored … store their state as if the entire file is sensitive" (TF `resource/schema/string_attribute.go:64-69`).
2. `WriteOnly`: the value reaches the code but never plan or state (`:156-164`). It was guarded by a *client capability* so that an old client gets an error, not a leak (TG `tfplugin6.proto:317-319`). The framework nullifies such values on every response (TF `internal/fwserver/write_only_nullification.go:17-22`), but cannot look inside a dynamic value (`:46-50`): a secret in a free-form part is not covered.
3. Migration from 1 to 2 needs a *second attribute* and a warning validator, `PreferWriteOnlyAttribute`, that produces "persistent warnings … on every Terraform run" also for users who cannot act (TV `stringvalidator/prefer_write_only_attribute.go:25-26`).
Taint: cty *marks* travel through operations (CTY `cty/marks.go:14-23`) and **serialization refuses a marked value** (CTY `cty/msgpack/marshal.go:49-51`). v1.20.0 had to add "provenance marks", because a plain mark may be lost while an operand is unknown (CTY `docs/marks.md`, section "Provenance Marks"; CTY `CHANGELOG.md:5-11`).

**Q8 Evolution.**
- One integer `Version` per resource type. Stored: number plus raw JSON. "Core does not have access to the schema of prior_version" (TG `tfplugin6.proto:516-520`).
- The upgrade map is keyed by the *old* version, and each function goes **straight to the current one**, no chain (TF `resource/state_upgrader.go:11-15`). So the cost is N functions to rewrite at each bump. `PriorSchema` is a hand-kept copy of the old schema (`:16-24`).
- The upgrade receives an empty target, and "No prior state data is copied automatically" (TF `resource/upgrade_state.go:55-57`; the server comment at `internal/fwserver/server_upgraderesourcestate.go:199-202` admits that best-effort copying "could" be done).
- **Same version, removed field: the value is dropped silently** with `IgnoreUndefinedAttributes` (`server_upgraderesourcestate.go:59-66,84-91`). The changelog calls this the proper behaviour (TF `CHANGELOG.md:802`). Nothing checks that an author who changed a type also raised `Version`.
- Configuration is deliberately *not* passed to an upgrade (TG `tfplugin6.proto:504-509`).
- Identity of a resource has its own schema and its own version, "separate from the Schema version" (TG `tfplugin6.proto:193-200`).
- Very old formats do die: "flatmap states cannot be unmarshaled" (TG `tfprotov6/state.go:79`).

**Q9 Errors.** Diagnostics: severity, summary, detail, attribute path (TG `tfplugin6.proto:36-46`). All validators run (TF `resource/schema/string_attribute.go:119-121`). **No machine code**, only prose.

**Q10 Extension.** `CustomType` can replace a value type (`string_attribute.go:43-46`); it exists only inside the plugin, and the wire sees a plain string. An old client is therefore never confused, and a new one learns nothing.

**Q11 Regrets.**
- The first design had *one* `tfsdk.Attribute` for all kinds; 1.0 removed it, with untyped validators and plan modifiers, for typed structs per concept (TF `CHANGELOG.md:581-583,608`). Impossible combinations could be written before.
- Two nesting systems, blocks and nested attributes, live side by side for ever (TF `resource/schema/schema.go:23-39`). An unset block was "known, zero elements" and became null in a later minor (`CHANGELOG.md:538`).
- `UseStateForUnknown` changed its handling of null in a *patch* release; it broke plans and needed a twin `UseNonNullStateForUnknown` (`CHANGELOG.md:32-34,39`).
- `min_items`/`max_items` of nested objects "were never used in the protocol, and have no effect" (TG `tfplugin6.proto:151-154`).
- `legacy_type_system`: "DO NOT USE THIS", a flag that keeps an imprecise null/empty mapping alive (TG `tfplugin6.proto:615-626`).
- The framework cannot tell "unset" from "explicit null" (TF `string_attribute.go:106-110`).

---

## 2. Kubernetes CRD

**Q1.** The schema is a *document* (OpenAPI v3 subset) stored in the cluster. The parsed form is the finding: `Structural` (KX `pkg/apiserver/schema/structural.go:27-37`) **splits every node into two halves**: shape (`Items`, `Properties`, `Generic`, `Extensions`) and `ValueValidation` ("all schema fields not contributing to the structure", `:156-178`). Inside `allOf/anyOf/oneOf/not` only the value half is legal; the shape half is kept in fields literally named `ForbiddenGenerics` and `ForbiddenExtensions` (`:182-206`, enforced at `validation.go:308-330`). So pruning, defaulting and merging walk a plain tree and never have to evaluate logic.

**Q2.** No labels, widgets or groups. A rule sits beside the field: `x-kubernetes-validations: [{rule: "self.minReplicas <= self.replicas", message, reason, fieldPath}]` (shape at KA `types_jsonschema.go:203-323`).

**Q3.** One tree serves shape, validation, defaults and docs. The value given to code is untyped (`unstructured`). `x-kubernetes-*` also describes *merge identity* (`list-type: map` with keys, KX `structural.go:108-129`), which array validation, merging and old/new pairing all reuse.

**Q4 Rules.** CEL, evaluated only by the server.
- **Transition rules**: a rule that mentions `oldSelf` runs only when an old value exists; `optionalOldSelf` opts in to creation (KA `types_jsonschema.go:258-269,307-322`).
- **Cost is limited twice**: statically at schema registration (KX `pkg/apis/apiextensions/validation/validation.go:60-64`) and at run time with a budget (KX `pkg/apiserver/schema/cel/validation.go:417-426`). The cost estimate needs `maxLength`/`maxItems`, so limits become part of accepting a rule (inference from `validation.go:1283-1302`).
- Unknown preserved data "is not accessible in CEL expressions" (KA `types_jsonschema.go:228-234`): rules cannot depend on what the schema does not describe.
- CEL does not run while there are type, required, enum or size errors; one extra error says so (KX `pkg/registry/customresource/strategy.go:297-304,396-403`).

**Q5.** Not present for options. Open parts need an explicit `x-kubernetes-preserve-unknown-fields`, which "switches back to normal pruning" where properties are declared again (KX `structural.go:76-83`).

**Q6.** Not present, apart from `int-or-string`, a hard-coded union in the core (`structural.go:93-106`).

**Q7.** Not present in the schema. Worse: an error carries `BadValue` and prints it (KM `pkg/util/validation/field/errors.go:31-35,126-149`); hiding it depends on each caller passing the `omitValue` sentinel (`:109-125`).

**Q8 Evolution: the strongest design of the five.**
- Many versions served, **exactly one stored** (KA `types.go:176-178`). `status.storedVersions` lists "all versions … ever persisted", and a version cannot leave the schema while it is on that list (KA `types.go:376-384`; enforced at KX `validation.go:263-287`).
- Defaults must themselves survive pruning (`requirePrunedDefaults`, KX `validation.go:127-128`). The storage codec prunes and defaults on read too, so old bytes are seen through the current schema (KX `pkg/apiserver/customresource_handler.go:1273-1305`); `null` in a non-nullable field with a default becomes the default, without a default it is removed (KX `pkg/apiserver/schema/defaulting/algorithm.go:32-48`, `prunenulls.go:39-51`).
- **Unknown fields**: pruned, but the *paths are recorded*, so the caller chooses ignore, warn or strict (KX `pkg/apiserver/schema/pruning/algorithm.go:25-43,89-94`; `customresource_handler.go:1335-1339`).
- **Ratcheting**: on update, an error on a node whose value did not change becomes a *warning* (KX `pkg/apiserver/validation/ratcheting.go:149-154`). So a tighter schema does not lock users out of old objects. CEL rules follow the same policy, transition rules do not (`schema/cel/validation.go:228-241,460`). Old and new list items are paired by the declared list keys, not by index.
- **The same trick on the schema itself**: each new meta-rule is switched off if the *stored* schema already breaks it: "don't tighten validation on existing persisted data" (KX `validation.go:1750-1757`; the option list is `:112-153`, computed from the old object at `:232-248`).
- **Two expression environments**: a rule not seen before is compiled in the `NewExpressions` environment, one already in storage in `StoredExpressions` (KX `validation.go:155-172`). The purpose, rollback of the server, is my inference; the environment code is in another module.
- Conversion is a webhook or "None", which only rewrites `apiVersion` (KA `types.go:77-81`; KX `pkg/apiserver/conversion/nop_converter.go:25-41`). The server then checks identity fields only (`webhook_converter.go:390-406`), **not** that a round trip loses nothing.

**Q9 Errors.** Typed list with stable `Type`, `Field` path, `Detail` and a newer `Origin`, added so tests can compare "without relying on exact detail string matching" (KM `field/errors.go:37-52`). A CEL rule may set `reason` and `fieldPath`; unknown reasons must be read as `FieldValueInvalid` (KA `types_jsonschema.go:288-305`).

**Q10 Extension: how a new format is added.** Formats are tabled *by the version that introduced them*, and "are ignored when used in versions where they are not supported" (KX `pkg/apiserver/validation/formats.go:31-81`). An unknown format gives a warning at registration, and only a newly introduced one warns on update (`pkg/registry/customresourcedefinition/strategy.go:134-139,177-196`). No third-party kinds.

**Q11 Regrets.** v1beta1 kept unknown fields by default (KA `../v1beta1/defaults.go:72-73`). `preserveUnknownFields: true` is now forbidden for new objects but still tolerated for old ones "for compatibility with existing data" (KX `validation.go:1894-1906`), and defaults and webhook conversion are illegal with it (`:396,:497`). Eight or so `require…`/`allow…` flags are the long-term price of having shipped without the rules.

---

## 3. Protobuf: buf breaking rules and protovalidate

**Q1.** The `.proto` file is the source; code, JSON mapping and validation come from its descriptor. Rules are typed *options* on fields.

**Q2.** `string email = 1 [(buf.validate.field).string.email = true];` (PV `:425-427`). Nothing is written twice.

**Q3 and Q4.** Built-in rules are **data plus their own meaning in the same file**: `min_len` is a field of `StringRules` annotated with the CEL that implements it and a stable id `string.min_len` (PV `:3091-3094`). An outside author adds a rule the same way, with an extension that is then used like a built-in one (PV `:86-102`). A rule reads its parameter as `rule`, the value as `this`. No UI conditions. `(message).oneof` gives "exactly one of these fields" as a named rule (PV `:204-212`).

**Q8 How the categories are cut.** One flat list of small rules, each a member of several *categories*, and each category names **who breaks**, not how bad it is (BUF `internal/bufcheckserverbuild/bufcheckserverbuild.go:902-924`):
- `FILE` and `PACKAGE`: generated source code; `WIRE`: binary data; `WIRE_JSON`: binary or JSON data; `CSR` (new, v2 config only): Confluent Schema Registry.
- The same edit is judged per reader. Field deletion: forbidden in `FILE`, but under `WIRE_JSON` allowed if the **name** is reserved, under `WIRE` if the **number** is reserved (`:98-113`; membership at BUF `bufcheckserver.go:287-349`). Reserved entries may not be removed later (`RESERVED_MESSAGE_NO_DELETE`, `:510-511`).
- Type changes use *compatibility groups*, not equality: int32/int64/uint32/uint64/bool are one group (BUF `internal/bufcheckserverhandle/breaking_util.go:42-47`), and `string → bytes` passes while `bytes → string` does not, since the checker sees "definitions and not individual messages" (`:50-57`; `breaking.go:743-751`).
- `FIELD_SAME_DEFAULT` is in **every** category (`bufcheckserver.go:328`): a changed default changes the meaning of data already written.
- New rules are not switched on for existing `v1` configs (buf `CHANGELOG.md:618-620`); deprecated rules stay as no-ops with `ReplacementIDs` (`bufcheckserverbuild.go:131-143`).
- **Gap: a tightened validation rule is not a breaking change for buf.** `breaking.go` and `breaking_util.go` contain no reference to `buf.validate` (searched). Two teams, two models, and the hole is between them.

**Old reader, new rule.** Default is fail closed: `unknown rules in …` is a compilation error (PG `cache.go:68-70`), "to prevent silently-incorrect validation" (PG `option.go:71-78`, whose comment also states the opposite for `false`; the code is as said here).

**Q9 Errors.** The best shape of the five: `Violation` has a structured `field` path **and a path to the rule** inside the schema, plus `rule_id`, `message`, `for_key` (PV `:5009-5074`). Path elements carry number, name, type and a typed subscript, so a path can be drawn or resolved without the schema (`:5080-5136`).

**Q11 Regrets, readable in the reserved lists.**
- `reserved "field_path"` (PV `:5072-5073`): the first error path was a string.
- One question, "when may a rule be skipped", has had seven names that are now dead: `disabled` (`:214-215`), `skipped`, `ignore_empty` (`:384-385`), `IGNORE_EMPTY`, `IGNORE_DEFAULT`, `IGNORE_IF_DEFAULT_VALUE`, `IGNORE_IF_UNPOPULATED` (`:499-500`). The cause: proto3 cannot tell "unset" from "zero", so each rule needs an opinion (`:413-481`).
- `FIELD_SAME_TYPE` and `FIELD_SAME_LABEL` were too coarse and were each split in three (buf `CHANGELOG.md:1258` and `:598-603`).

---

## 4. Smithy

**Q1.** A model is a graph of *shapes*; everything else is a **trait**, an open annotation with a shape id. A trait is itself a shape, defined in the model language: the prelude defines `@trait` with `@trait` (SM `loader/prelude.smithy:64-95`). Trait values are therefore validated by the same machinery as data.

**Q2.** `@required @length(min: 1) name: String = "x"`. Constraints are traits (`range` `:964`, `length` `:952`, `pattern` `:988`), as are docs, title and secrets.

**Q3 A trait definition says four things about itself** (SM `prelude.smithy:82-95`): `selector` (where it may stand), `conflicts`, `structurallyExclusive` (one member only), and **`breakingChanges`**. Example, `pattern` (`:973-988`): add is `WARNING`, "should only be added if the string already had adhered to the pattern"; update is `NOTE`. `/conflicts` on `@trait` itself is judged too (`:75-79`).

**Q4.** Selectors are a query language over the graph. `@traitValidators` lets a trait attach lint to every shape it touches: `selector: "~> member :test(> document)"`, message, severity (SM `prelude.smithy:336-378`). No conditions between values of an instance.

**Q7.** `@sensitive` may **not** be put on a member, only on the shape (SM `prelude.smithy:826-829`, `selector: ":not(:test(service, operation, resource, member))"`). Secrecy belongs to the type, so a use of it cannot forget the flag.

**Q8 Evolution.**
- The diff engine is generic: `TraitBreakingChange` reads the rules from the trait definition and walks a JSON Pointer through both values (SD `evaluators/TraitBreakingChange.java:40-66,116-158`). A third-party trait gets a correct diff with no code. The pointer itself is linted (SM `validation/validators/TraitBreakingChangesValidator.java:33-52`).
- Older mechanism, deprecated: magic *tags* such as `diff.error.const` (SD `evaluators/ModifiedTrait.java:44-79`). It still lives on `enumValue` (SM `prelude.smithy:946-948`).
- **An unknown trait is warned about on any change** (SD `evaluators/ModifiedTrait.java:110-112`): the safe answer for what one cannot judge.
- `clientOptional` lets the owner reserve, on day one, the right to change `required` later (SM `prelude.smithy:524-528`; SD `evaluators/AddedRequiredMember.java:38-42`).
- `addedDefault` records *in the schema* that a default came later than the field (SM `:513-522`; SD `evaluators/ChangedDefault.java:65-72`). Changing a default is `DANGER`; crossing zero/non-zero is `ERROR` (`:106-140`).
- A lint says a default in a partial-update input is wrong: "It will be impossible to tell if the member was omitted or explicitly provided" (SM `validation/validators/DefaultValueInUpdateValidator.java:23-27,47-52`).
- `DiffEventDecorator` lowers severity by context: preview features may break, but nullability stays blocking (SD `PreviewFeatureDiffEventDecorator.java:27-37,73-83`).
- Enum order matters: a value inserted in the middle is `ERROR`, appended is `NOTE` (SD `evaluators/ChangedEnumTrait.java:103-135`).

**Holes found in the code.** (a) The rules of the *new* trait definition judge the change (`TraitBreakingChange.java:48-52`), so whoever loosens `breakingChanges` in the same release judges himself. (b) Constraints are uneven: narrowing `range` from 20 to 10 is `ERROR`, but **adding** `range(max: 10)` where there was none is only a `NOTE`, because the special evaluator needs the trait on both sides (SD `ChangedShape.java:140-145`; `evaluators/AbstractLengthAndRangeValidator.java:44-69`; default strategies at `evaluators/ModifiedTrait.java:86-89`). (c) The same class treats an absent `min` as 0 (`:48-49`), right for length, wrong for a range with negative numbers.

**Q9.** Every event has a dotted id with the trait name in it (`TraitBreakingChange.Remove.<trait id>`, `:183-188`), so suppression can be precise.

**Q10.** Unknown traits are errors when loading; `assembler.allowUnknownTraits` lowers them to warnings (SM `loader/LoaderTraitMap.java:136-163`; `loader/ModelAssembler.java:60-74`).

**Q11 Regrets.** IDL 1 had `@box` and implicit zero defaults; IDL 2 replaced them with explicit `@default` and keeps `box` in the prelude "Used only in Smithy 1.0" (SM `prelude.smithy:173-183`). `Primitive*` shapes remain for the same reason (`:36-55`). The `enum` *trait* became an enum *shape*: "replaced by the enum shape in Smithy 2.0" (`:904-913`), and the diff tool carries a synthetic trait to bridge both (SD `ChangedEnumTrait.java:52-57`). Lesson: a closed list of choices is a kind, not an annotation on a string.

---

## 5. Airbyte

**Q1.** The spec is a JSON Schema *document* (`connectionSpecification`) with invented keywords; low-code connectors write it in YAML, Python ones derive it from pydantic.

**Q2.** Real field, AB `sources/file_based/config/abstract_file_based_spec.py:96-105`: `title`, `discriminator`, `order`, `display_type="radio"`, `group`, `default`, `airbyte_hidden=True`, all in one flat bag. Written twice: a date is described by `format`, `pattern`, `pattern_descriptor` **and** a validator that accepts more than the pattern (`:60-88`), so form and server disagree.

**Q3 The border does not hold.** pydantic output must be rewritten because "allOfs are not supported by the UI … anyOfs are also not supported by the UI" (`:132-174`), with hard-coded paths into the tree. `$ref` is inlined and `discriminator` deleted (`:121-130`).

**Q4.** Conditions are `oneOf` with a `const`. The client draws, the server validates.

**Q7 Secrets: the best cautionary tale.** `airbyte_secret` is a loose keyword found by walking the schema and dropping the words `properties` and `oneOf` from the path (AB `utils/airbyte_secrets_utils.py:24-33`). Hence:
- Under `anyOf` or `allOf` the flag resolves to nothing and "the secret is never masked in logs" (AB `test/standard_tests/_spec_lint.py:76-84`). In pydantic v2 every `Optional[str]` is an `anyOf` (`:140`).
- `"airbyte_secret": "true"` (a string) is a secret to the platform (AB `_spec_compatibility.py:304-306`) but not to the CDK (`_spec_lint.py:278-281`): two readers, two meanings.
- A missing `airbyte_secret` is a silent leak, so a lint now *guesses from field names* (`_spec_lint.py:26-60`). An explicit `false` counts as "a reviewed decision" (`:287-289,327-330`).
- Masking is text replacement in logs, with a known bug (`airbyte_secrets_utils.py:79-86`).
- A migrated config is written back **in clear** to disk and printed on stdout as a control message (AB `sources/declarative/concurrent_declarative_source.py:406-414`).

**Q8 Compatibility check: the most directly useful file in this group.** `test/standard_tests/_spec_compatibility.py` (new, 2026) states the contract: "A connector's spec is the contract with every config that users have already saved" (`:4-7`).
- **Direction**: only "does a config that was valid stay valid" counts. A new optional property passes; removed property, narrower type, tighter bound, newly required fails (`:111-116`).
- **Every keyword is filed in one table**: constraint, structure, protocol key, secret, default, and *everything else is an annotation* (`:131-259`). Validation keywords not modelled (`if`, `not`, …) are listed as such, and any change to them is breaking (`:200-219,468-473`).
- A keyword at its default equals an absent keyword (`additionalProperties: true`, `minLength: 0`), by one table (`:163-181`).
- Secrecy has a direction: marking is compatible, **unmarking breaks**, as saved values already sit in the secret store (`:510-537`).
- Union branches are paired by discriminator, not by index (`:775-802`). A new `oneOf` branch passes only if it provably excludes the configs of all old ones (`:693-702`).
- Compared against the **published** version in the registry (`:937-989`); a break can be *declared* (major version and guide), and a waiver "expires when a newer version is published" (`:1059-1070`).
- Weak spot: a changed `default` is "compatible … changes behavior, not validity" (`:457-462`). buf and Smithy judge the same edit as breaking or dangerous.

**Config migration has no version number.** Transformations run on *every* start and "will attempt to be applied on an incoming unmigrated config" (AB `sources/declarative/declarative_component_schema.yaml:5013-5029`; `spec/spec.py:74-82`). They must be idempotent; `remap_field.py:64-65` maps a→b, and with a→b, b→c in one map a second start gives a different answer (inference from the code). By contrast the *manifest* language does have a registry with version ranges, order, and `should_migrate` / `migrate` / `validate` per step (AB `manifest_migrations/README.md:12-40`), yet all three current entries are registered for `"*"` and recognise old data by its shape (`manifest_migrations/migrations/registry.yaml`).

**Q9.** Secret-aware: the leak scan reports pointers, not values, but it skips `CONTROL` messages (`_spec_lint.py:598-604`), exactly the channel that carries the migrated config in clear. Q5, Q6 and Q10: not present in the spec itself.

---

## Q12 Across the five

| Question | Terraform | Kubernetes | buf / protovalidate | Smithy | Airbyte |
|---|---|---|---|---|---|
| Unknown stored field | dropped silently | pruned, path reported | not read | n/a | allowed unless `additionalProperties: false` |
| Changed default | not checked | not checked | breaking everywhere | danger / error | compatible |
| Tightened constraint | not checked | ratcheted per value | **not seen** | error, add = note | breaking |
| Unknown annotation or rule | n/a | unknown format: warn, ignore | fail closed | error or warning | annotation, ignored |
| Upgrade | old → current, by version | one storage version, webhook | none (additive only) | none | shape-sniffing, each start |

**Steal**
1. *Split each node into shape and value rules* (KX `structural.go:27-37`), rules may never add shape. Then prune, default, merge, redact and diff need no logic engine.
2. *An annotation declares its own compatibility rule* (SM `prelude.smithy:82-117`). For Nebula: every property attribute carries "add / remove / tighten → which reader breaks". Judge with the **stricter of old and new** definition, to close Smithy's hole (a).
3. *Ratchet* (KX `ratcheting.go:149-154`): on save, an error on an unchanged value is a warning; at run time it is an error. This decouples "plug-in got stricter" from "user cannot open his workflow".
4. *Name the reader in each compatibility verdict* (BUF `bufcheckserverbuild.go:902-924`). For Nebula: stored value, saved secret, upstream expression, form client, plug-in source code.
5. *Typed unknown with refinements* (CTY `docs/refinements.md:32-47,255-262`): an expression in a field can say "string, not null, starts with https://", so a rule can fail or pass before the run; an old reader may drop the hint safely.
6. *Record of stored versions* (KA `types.go:376-384`): a schema version cannot be deleted while a stored value still uses it.
7. *Error with two paths, to the value and to the rule* (PV `:5009-5074`), and an origin that tests can match.

**Avoid**
1. A free keyword for secrets that readers must find by walking (Airbyte). Secrecy belongs to the type (Smithy), survives operations (cty marks) and blocks serialization (cty).
2. A version number nobody checks (Terraform) and no version at all (Airbyte). The compatibility check must *demand* the bump and an upgrade step.
3. Silent dropping of unknown fields at an unchanged version (TF `server_upgraderesourcestate.go:59-66`). Report the paths, as Kubernetes does.
4. Validation and compatibility owned by different tools (buf and protovalidate): tightening a rule slips through.
5. Conflating unset, null, empty and default. All five paid for it: Terraform (blocks, `legacy_type_system`), proto3 (`IGNORE_*`), Smithy (`box`), Kubernetes (null pruning), Airbyte (default "compatible").
6. Shipping without a meta-rule and adding it later: each costs one grandfather flag for ever (KX `validation.go:112-153`).

**Contrast with Nebula today** (`nebula/crates/schema`): `src/compat/mod.rs:1-9` compares a *producer with a consumer* on an edge; "Metadata revision compatibility remains a separate contract", so old-revision against new-revision is the open question. `docs/DESIGN.md:314-315`: full equality "includes UI fields", so a changed label looks the same as a changed type; Airbyte's annotation / constraint table and buf's reader categories are the direct answers.
