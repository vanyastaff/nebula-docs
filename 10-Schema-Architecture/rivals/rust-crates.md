# What Rust itself offers for "one type is the schema"

Paths are relative to `./src/<crate>-<version>/` unless they start with `/`. `core:` means
`/root/.rustup/toolchains/1.101.0-x86_64-unknown-linux-gnu/lib/rustlib/src/rust/library/core/src/`.
A short file name repeats a file that was cited in full in the same section (for example `ty/field.rs` = `facet-core/src/types/ty/field.rs`).
Versions read: facet, facet-core, facet-macros-impl, facet-reflect, facet-json, facet-json-schema, facet-validate 0.50.0-rc.7 (last stable is 0.46.5;
facet-core compared with it); taxon 0.2.0-rc.5; phon 0.2.0-rc.7; phon-engine 0.2.0-rc.7; schemars + schemars_derive 1.2.3; garde + garde_derive 0.23.0;
validator 0.21.0; validator_derive 0.20.1; typify 0.11.0; bevy_reflect 0.20.1; serde-reflection 0.7.0; clap_builder 4.6.10; clap_derive 4.6.9; confique 0.5.0;
figment 0.10.19; utoipa 6.0.0; utoipa-gen 6.0.1; poem-openapi 5.1.16; salvo-oapi 1.3.0; inventory 0.3.29; rustc 1.101.0 library source.
UNVERIFIED: `vector-config*` is not on crates.io (index gives no such crate). `salvo-oapi` was read in its place.
"Measured" and "prototype" lines are my own small sources, not the crates: `./work-rust-crates/exp/` (`gen.py`, `run.sh`, `handles.rs`, `refl.rs`, `ext.rs`, `constck.rs`, `rec.rs`).

## 0. The map: six ways to turn a type into a schema

| Way | Who | Price seen in the source |
|---|---|---|
| const data, one `&'static` per type | facet, confique | recursion needs function pointers; the data is not portable by itself |
| builder function run at start | clap, utoipa, poem | wrong names are found at run time; big generated code |
| builder with erased inner functions + registry | bevy_reflect, schemars | must be registered / walked; ids are strings |
| validation code only, no data | garde, validator | a client can never see the rules |
| run the serde impl and watch it | serde-reflection | no labels, enums need extra calls, some recursion cannot end |
| compiler reflection (`type_info`) | rustc 1.101 library | unstable; names, types, offsets; no attributes, no docs |

### Measured: 1000 types x 8 fields (label, help, limits, required), rustc 1.101, best CPU time of 3
(4 cores, shared machine, so read the ratios and not the digits.)

| What the derive would emit | debug CPU | release CPU | release text + data |
|---|---|---|---|
| only the structs | 0.15 s | 0.19 s | 3 KB |
| const table (`&'static Shape`, struct literal) | 1.8 s | 2.0 s | 0.29 + 0.89 MB |
| const table made by a `const fn` chain | 2.1 s | 2.2 s | same bytes as above |
| run-time builder (`impl Into<String>`, `Vec`, `Arc`) | 3.1 s | **18.0 s** | **4.6 MB** |
| typed decode function per type (`dyn` source) | 4.1 s | 10.6 s | not usable (LLVM merged equal functions) |
| const table + typed decode | 5.5 s | 12.9 s | - |

So: (a) a table costs about 0.2 ms per field and does not grow in release; (b) a run-time builder is 9 times dearer in release and 4 times bigger;
(c) after the table is const, the *typed decode* is the real cost, so that is the part to keep small; (d) `const fn` chains cost only 10-20 % over literals,
so the derive can emit readable calls and still give data.

---
## 1. facet (0.50.0-rc.7): a `const SHAPE` per type

**Q1** The schema is a const value: `const SHAPE: &'static Shape` in an `unsafe trait` (`facet-core/src/lib.rs:51,58`). The derive writes it; JSON, pretty print, CLI and solver read it.
**Q2** One attribute namespace, facts written once (`facet-validate/src/lib.rs:14-24`):
```rust
#[derive(Facet)] pub struct Product {
    #[facet(validate::min_length = 1, validate::max_length = 100)] pub title: String,
    #[facet(validate::min = 0)] pub price: i64 }     // a default is `#[facet(default = expr)]`, facet/src/lib.rs `Default(make_t or ..)`
```
Label: only doc comments (`doc: &'static [&'static str]`, `facet-core/src/types/shape.rs:241`). Condition: not present.
**Q3** One `Shape` holds memory layout, vtable, names, docs, attributes together (`shape.rs:121-291`). Presentation has no place of its own. The border "Rust layout" versus "contract" did not hold, see Q11.
**Q4** Not present. `invariants = fn` is code (`ty/field.rs`, field `invariants`). **Q5** `Def::DynamicValue` for unknown data (`facet-core/src/types/def/dynamic_value.rs:4`); lists at run time not present. **Q6** Not present.
**Q7** `#[facet(sensitive)]` is one flag bit (`ty/field.rs:53-55`). In the crates I read only `facet-pretty` looks at it (`facet-pretty/src/printer.rs:1239,1332`); JSON output does not. A flag that each consumer must remember is not protection.
**Q8** `rename`, one `alias` (`ty/field.rs:98-101`, with "TODO: should probably be `&'static [&'static str]`"), `deny_unknown_fields`, `#[facet(other)]` variant for unknown names. Versions: see taxon and phon below.
**Q9** Validators run in the deserializer, so an error has a source position (`facet-validate/src/lib.rs:4-5`); `ValidationFailed` carries a text, no code (`facet-reflect/src/error.rs:128-129`), and the first failing rule stops the work (`?` in the loop, `partial/mod.rs:1927-1929`).

**Q10 How a stranger adds an attribute.** `define_attr_grammar! { ns "validate"; crate_path ::facet_validate; pub enum Attr { #[target(field)] Min(i64), ... } }` (`facet-validate/src/lib.rs:84-98`).
The derive does not know the names: it emits `::facet::__ext!(validate::min { field : Type | = 0 })` and the owner crate's macro parses it (`facet-macros-impl/src/extension.rs:82-95`). A wrong name gives "unknown attribute, did you mean" (`attr_grammar/attr_error.rs:98`). At run time: `{ ns, key, data }` with typed read (`facet-core/src/types/attr.rs:31-41`). There is also a way for others to add *generated code* to the same derive: `#[facet(derive(Error))]` calls `::facet_error::__facet_derive!`, all plugins chained, input parsed once (`plugin.rs:6-19`).

**But only the grammar is open, the meaning is closed.** The validators are run by a `match` in the core on the *string* `"validate"` and the keys (`facet-reflect/src/partial/typeplan.rs:1586-1660`):
- a rule on a wrong type is `.expect("validate::min requires numeric field type")` at run time (`:1601`), although rustc knew the type;
- an unknown rule is `_ => continue, // Unknown validator, skip` (`:1660`): a constraint that silently does nothing;
- `facet-json-schema` reads no attributes at all, so `min` never gets into JSON Schema (no `get_attr` or `attributes` in `facet-json-schema/src/lib.rs`).

**Costs admitted in the source**
- References between shapes became function pointers: "moves const evaluation overhead from compile time to runtime. This significantly improves compile times for large codebases" (`facet-core/src/types/ty/field.rs:19-30`). The forced static per type is "only emitted in release builds" (`facet-macros-impl/src/derive.rs:45`).
- "84 type implementations which increases compile time by ~100ms" (`facet-core/src/impls/core/simd.rs:7`): about 1.2 ms per impl.
- Lines with `unsafe` in `src` (plain count by grep): facet-core 2046, facet-reflect 632. "If you implement this wrong ... the entire ecosystem is unsafe" (`facet-core/src/lib.rs:47-48`).
- Orphan rule: the core itself implements `Facet` for 23 foreign crates (`facet-core/src/impls/crates/`: chrono, jiff, time, uuid, url, ...).

**Q11 Regrets (best part)**
1. *Name used as identity.* New note on `type_identifier`: "This is a display token - do not branch on it ... All three shipped" (`shape.rs:176-200`; not in 0.46.5). A wrong branch "fails quietly rather than loudly". In the same release `facet-json-schema` still finds cycles by `shape.type_identifier` (`facet-json-schema/src/lib.rs:226-229`), so two types called `Config` are one; and it returns `$ref: #/$defs/X` while nothing ever fills `defs` (`:212-229`, no insert), so for a recursive type the reference points to nothing (read, not run).
2. *`pub` fields + hand written `unsafe impl Sync`* gave "the same data race from 100% safe code"; the fix was private fields (`attr.rs:22-30`).
3. *The const shape was not enough as a schema.* 0.50 adds `taxon_bridge.rs`, a projection from `Shape` to a second, neutral model.

### 1b. taxon + phon: the second model that facet's author needed
- taxon: "layout-free type vocabulary", with "No `#[derive(Facet)]` here - this crate is reflection-free" (`taxon/src/lib.rs:3-12`). About 1500 lines. Owned, serialisable, no Rust layout, no vtable.
- Id = first 8 bytes of BLAKE3 over a canonical encoding (`lib.rs:26-28`). Recursive types: find strongly connected components, hash dependencies first, inside a cycle use back references by depth (`identity.rs:7-12`). During the walk ids are only "provisional dense keys" and must not leave the process (`taxon_bridge.rs:3-7,25-28`).
- **Open kind with a fallback**: `Semantic { name, args, representation: SchemaRef }` (`lib.rs:172-176`): a new kind is a *name over a known shape*, so a reader who does not know the name can still handle the shape. Beside it stands `External { kind, metadata }` (`:168`), a name with no shape: phon must answer `Unsupported("external")` (`phon-engine/src/plan.rs:360`). For `Semantic` phon really decodes by the representation (`phon-engine/src/compact.rs:1065`), but its compatibility plan has no case for it yet and falls to "schema kinds differ" (`plan.rs:363`), and skipping one is `Unsupported` (`typed.rs:1272`). The idea is right, the work is unfinished.
- **Compatibility = can we build the upgrade plan?** "The plan is built from the two schemas alone, before any payload is touched: if it cannot be built the schemas are incompatible and decoding never begins" (`phon-engine/src/plan.rs:5-10`). Fields by name; field only in the writer: skipped; only in the reader: default or fail (`:7-10`). The same plan then does the decoding, so check and upgrade cannot disagree. Defaults live only on the reader's side (`phon/src/derive.rs:2256`). Recursion in a plan is a `CallBlock(id)` back edge (`plan.rs:57,252`).

**Q12 Steal**: const table with function-pointer references; namespaced attributes parsed by their owner; neutral model with content hash and named-kind-over-representation. **Avoid**: display names as keys; an open grammar with a closed interpreter that skips unknown rules; layout + vtable + contract in one struct.

---
## 2. schemars 1.2.3 (JSON Schema by derive)

**Q1** A trait with functions: `schema_name()`, `schema_id()`, `json_schema(&mut SchemaGenerator)` (`schemars/src/lib.rs:134-177`). The product is a JSON `Value`, there is no typed model since 1.0: `Schema` wraps JSON, and `definitions` is `JsonMap<String, Value>` (`generate.rs:236`).
**Q2** It reads the attributes of others, so nothing is written twice: `attributes(schemars, serde, validate, garde)` (`schemars_derive/src/lib.rs:30`); `schemars(...)` wins over `serde(...)` by rewriting the input and giving it to serde's own parser (`attr/schemars_to_serde.rs:48-50`); garde and validator limits are read too (`attr/validation.rs:139-144`).
The limit of this idea: the list of serde words is copied by hand and has special cases that need long comments (`schemars_to_serde.rs:13-44`), and nothing proves that the rule *runs*.
**Q3** Input shape and output shape are two contracts from one type: `Contract::{Deserialize, Serialize}` (`generate.rs:197`), and the id of a definition is `(schema_id, contract)` (`:217`). Regret: two equal schemas are not joined, "TODO: If we've already added a schema for T with the opposite contract" (`:387`).
**Q4-Q7** Conditions, run-time lists, expressions, secrets: not present. **Q8** Not present (output is a document, no compare). **Q9** Not present.
**Q10** `extend("x-foo" = ...)` puts any JSON in, `transform = fn` edits the made JSON (`schemars_derive/src/attr/mod.rs:124,140`); settings hold `Vec<Box<dyn GenTransform>>` (`generate.rs:45`). Dialects (draft-07, OpenAPI 3) are only lists of transforms (`:77-140`): one canonical output, downgrades as passes.
**Recursion**: put a dummy `false` in the definitions *before* calling the type (`:391-393`). Trait law in words only: for recursive types `inline_schema` "**must** return `false`" (`lib.rs:141`).
**Names**: equal names become `Config`, `Config2` in order of discovery (`generate.rs:335-346`). So a document changes when an unrelated type is added. Bad for a compatibility check by text.
**Compile time trick**: generic function = thin shell, body = "Non-generic inner function to improve compile times" (`:315`).
**Q11** Hidden trait methods "TODO document and bring into public API?" for `is_option` (`lib.rs:179-189`): the *required* question cannot be asked from the JSON of a type, so it needs a side door in the trait. `flatten` must patch finished JSON, with branches for `oneOf`, `anyOf`, unit variants (`_private/mod.rs:60-125`).
**Q12 Steal**: contract as an argument of the walk; downgrade passes; reading serde through serde's parser. **Avoid**: a JSON document as the internal model; numbered names; laws in doc comments.

## 3. garde 0.23.0 and validator 0.21.0 (rules as code)

**Q1** Only a function: `validate_into(&self, ctx, &mut dyn FnMut() -> Path, &mut Report)` (`garde/src/validate.rs:45-50`). No data, so no form, no JSON Schema (schemars has to read the same attribute text again).
**Q2** `#[garde(length(min = 1), url)] f: String`. A field without a rule is a compile error: "field has no validation, use `#[garde(skip)]` if this is intentional" (`garde_derive/src/check.rs:255-262`). Good idea for *secret* and *expression* policy: silence is not an answer.
**Q4** `if(cond = <Rust expr>, rules...)` with `self` and the context (`garde_derive/src/model.rs:103-108`). Condition is code: exact and typed, but a client can never see it.
**Context**: `type Context` (`validate.rs:16`); one context type for a whole tree, inner types take the same one unless `dive(expr)` maps it (`emit.rs:435-442`).
**Q9 garde**: all errors, flat list `(Path, Error)`; the path is a lazy closure, built only when an error happens (`validate.rs:49`); `Error` is only a `message` (`garde/src/error.rs:72-74`): no code, no parameters. validator: code + message + params (`validator/src/types.rs:9-13`), but a tree of maps with a self-named "bit of a hack" key `_tmp_validator` (`:76-79`) and `panic!` when a field has both kinds of errors (`:174,187`).
**Q7** validator puts the *rejected value* into the error, which is `Serialize`: `err.add_param("value", &field)` (`validator_derive/src/tokens/url.rs:19`, same in `length.rs:38`, `contains.rs:24`). A password that is too short goes to the client and the log. garde has only the message.
**Q5, Q6, Q8, Q10** not present. **Q11** validator: two traits because arguments came later ("This is the original trait ... forwarded to `ValidateArgs`", `validator/src/traits.rs:6-8`).
**Q12 Steal**: forced answer per field; lazy path; list of `(path, code, params)`. **Avoid**: value in the error; rules without data.

## 4. typify 0.11.0 (JSON Schema to Rust)

**Q1** The document is the truth, types are generated. Own words: JSON Schema "is not well-suited - and is often seemingly hostile - to translation into constructive type systems" with "an infinity of ways to articulate a given set of constraints" (`README.md:22-28`); `anyOf` is "one of the weaker areas" (`README.md:117`); 49 TODO/XXX in `typify-impl/src`, most of them in `merge.rs` (`:103` circular references, `:437` "how we handle not ... is tricky").
**Steal**: `x-rust-type: { crate, version, path }` (`README.md:153-158`): the exported schema keeps *who owns this type and since which version*, so the way back finds the real type. `version` is a semver promise: ">=0.1.0, <1.0.0" means "the author commits to schema compatibility until 1.0" (`README.md:210-213`).
**Avoid**: JSON Schema as the inner model or as the way back. It is an export. Q2-Q9 (labels, conditions, secrets, errors): not present.

---
## 5. bevy_reflect 0.20.1 (types known at run time)

**Q1** `TypeInfo` per type, built on first use, plus a `TypeRegistry` value: `TypeId -> { type_info, data: map TypeId -> Box<dyn TypeData> }` (`src/type_registry.rs`, `struct TypeRegistration`).
**Q2** Attributes are **Rust values, no parser**: `#[reflect(@RangeInclusive::<f32>::new(0.0, 1.0))]`, read back with `get_attribute::<RangeInclusive<f32>>()` (`src/attributes.rs:27-36`). Any crate can own an attribute, rustc checks it, nothing is registered. Limits: the key is the Rust type, so "there can only be one attribute per type" (`:17-18`), and an old client or a JSON consumer cannot know what the value means.
**Q3** Dynamic twins: `DynamicStruct`, `DynamicEnum`, ... are the untyped data; `FromReflect::from_reflect(&dyn PartialReflect) -> Option<Self>` turns it into the type (`src/from_reflect.rs:29-31`). It returns `Option`: no reason, no path. Border "data / typed value" is right, the error is lost.
**Q8** Identity that lives in saved files is a separate trait `TypePath`: with `type_name` a saved scene "would break ... if the component was moved"; `#[type_path = "my_crate::foo"]` fixes the id by hand (`src/type_path.rs:16-24`). A short name that two types share is an error on reading, not a guess (`src/serde/de/registrations.rs:48-53`). Migrations: not present.
**Q9 paths**: string paths `.value[2].0`, checked at run time only; `#0` (index) paths are "strongly discouraged" for saved data (`src/path/mod.rs:120-127`). No typed path from rustc.
**Q10** Ability per type is *data*: `CreateTypeData<T>` makes function pointers for trait X on type T (`src/type_data.rs:132`), so a third crate can add "how to edit / draw / migrate T" for a type it does not own, in the registry, with no orphan problem. Price: `panic!` "without registering `T` first" (`type_registry.rs:347,370`), and generic types "must be registered manually" even with auto registration (`src/lib.rs:530-532`). Auto registration is `inventory`, code that runs before `main` (`inventory/README.md:92-100`).
**Costs**: "reduces the compile time and binary costs" by writing code for `dyn Struct` and not for each `T` (`src/display.rs:18-22`); `#[inline(never)]` erased helpers in every info constructor (`src/structs.rs:129-132`, `src/attributes.rs:223-226`); "faster compile times and reduced code generation over directly deriving serde" (`src/lib.rs:387`, their claim, no numbers).
**Q11** `DynamicEnum::from` deprecated in 0.20 because it could panic; now `try_from` (`src/enums/dynamic_enum.rs:176-181`). Foreign types must be implemented inside this crate because of the orphan rule (`lib.rs:477-479`). `'static` only (`:456-460`). **Q4-Q7** conditions, lists at run time, expressions, secrets: not present.
**Q12 Steal**: attribute = Rust value; ability table filled from outside; stable id apart from the Rust name. **Avoid**: global registry that panics; path strings with no compile check; `Option` in place of an error.

### 5b. serde-reflection 0.7.0
Runs `Deserialize` with a fake deserializer and records the calls. No derive of its own. It needs one more call per enum (`src/lib.rs:25`), sample values for types that check something (`:91-93`), and for some recursive enums "re-order the variants" (`:111-113`); no `flatten`, no `tag` (`:107`). Lesson: serde cannot tell you the schema; only the derive can. Good idea: the format registry is a file under version control, "tested to prevent unintended modifications" (`:9-12`).

---
## 6. clap 4.6 (derive to run-time builder)

**Q1** A run-time value `Command` made by `CommandFactory::command()` (`clap_builder/src/derive.rs`); the derive writes builder calls and a decoder `FromArgMatches`.
**Q2** (example composed by me from real builder methods) `#[arg(long, value_parser = clap::value_parser!(u16).range(1..), conflicts_with = "spec_in", required_if_eq("mode","x"))] port: u16`. The best trick in this group: the derive knows only 26 "magic" names (`clap_derive/src/attr.rs:107-135`); **every other name is sent on as a method call** `.name(expr)` (`src/item.rs:849-864`, `:454-457`). New builder method = new attribute, with no change to the macro, and rustc checks the types.
**Q3** Presentation (`help_heading`, `hide`, `value_name`) and rules live in one `Arg`. **Q4** Rules are data by name: `requires`, `required_if_eq`, `conflicts_with`, groups. Evaluated in the parser.
**What it costs that names are strings**: a wrong id is found only by an `assert!` at run time: "specified in 'conflicts_with*' for '{}' does not exist" (`clap_builder/src/builder/debug_asserts.rs:228-240`), and same for `requires`, `required_if`, `overrides`, groups (`:155-330`). They are debug asserts, so the docs ask each user to write the test `cmd().debug_assert()` (`builder/command.rs:611-620`). The file has 832 lines; the reference checks (`does not exist`) are all questions that rustc could answer with typed handles.
**Q7** `hide_env_values` only for help (`builder/arg.rs:2667`). **Q5, Q6** not present. **Q8** not present, but the *attributes* have deprecations with a good message ("was allowed by mistake", `clap_derive/src/item.rs:305,327`).
**Q10** `Arg::add(T: ArgExt)`: typed extension data on an argument, one value per type, still behind `unstable-ext` (`builder/arg.rs:944-950`).
**Q11** "HACK: Validation isn't ready yet for nested arg groups, so just don't populate the group" (`clap_derive/src/derives/args.rs:410`): a flattened struct silently loses its group rule. Partial update needs a second copy of every function, `*_for_update` (`clap_builder/src/derive.rs`), because "what is required" was baked into the builder calls.
**Q12 Steal**: unknown attribute = method call; one checked place for all cross references. **Avoid**: names as strings; checks that run only if the author writes a test; two generated copies for create and update.

### 6b. confique 0.5.0 (closest in spirit: one struct gives META + partial type)
**Q1** `trait Config { type Layer: Layer; const META: meta::Meta; }` (`src/lib.rs:447-456`). `META` is pure const data (name, doc, env, default as a const `Expr` tree, `src/meta.rs:12-75`). Templates for TOML/YAML/JSON5 are printed from `META`.
**Q3** Two generated things with a clear job: `META` (describes) and `Layer` (all fields optional: file, env and defaults are merged, then `from_layer` gives the real type). That is the border "stored" / "given to code" as types.
**Q11** `TODO: having all these fields public make me uncomfortable ... before reaching 1.0 I need to figure out how to allow future additions without breaking` (`src/meta.rs:6-8`). 0.5.0 (2026-11): the layer type moved out of a hidden module and is now public API (`CHANGELOG.md:9`), because users always need to name the partial type; "`null` now always means not set" (`:14`), before that each field decided alone; `nested` + `parse_env` was silently ignored, now a compile error (`:16`).
**Recursion**: `Nested { meta: &'static Meta }` (`meta.rs:35-37`) is a direct const reference. Prototype `rec.rs`: a self-containing type then gives rustc error E0391 "cycle detected"; the same with a `fn() -> &'static Meta` compiles (`rec2.rs`).
**Q4-Q7, Q10** not present. **Steal**: partial type as a first-class public type; default as data. **Avoid**: public struct literals as API.

### 6c. figment 0.10.19
Each value has a `Tag` that points to the `Metadata` of its source (`src/value/tag.rs:6-17`, `src/figment.rs:102`), and an error has `path`, `metadata`, `kind` (`src/error.rs:95-99`): "this wrong port came from that file". Good for values that come from a default, a form, an expression or a migration. "Magic" values are told apart by a secret struct *name* in the data (`src/value/magic.rs:12-18`): avoid.

## 7. OpenAPI derives

- **utoipa 6**: recursion is the author's job: "`no_recursion` attribute must be used to break from recurring into infinite loop" (`utoipa-gen/src/lib.rs:91-92`), and the filter drops the reference (`component/schema.rs:83`). Forgetting it is a hang or stack overflow, not a compile error. 6.0 had to "emit `vec![...]` instead of stack allocated array literals ... to avoid stack overflows for types with many fields" (`utoipa-gen/CHANGELOG.md:40`): generated *building code* breaks on big types, a const table does not. 6.0 also removed attribute expressions for `ignore` (`:30`).
- **poem-openapi 5.1.16**: recursion through a dummy entry ("Inserting a fake type before calling the function allows recursive types", `src/registry/mod.rs:711-713`); two types with one name is a `panic!` naming both Rust types (`:699-707`), better than schemars' silent `Config2`. "Discriminator member is not an object" became a compile error in 5.0 (`CHANGELOG.md`, 5.0.0) through a marker trait `IsObjectType` (`src/types/mod.rs:86`).
- **salvo-oapi 1.3.0** (in place of vector-config): type names live in a global `RwLock` map and a global `Namer` (`src/naming.rs:18-26`), and generic names are parsed back from the *text* of `type_name` (`resolve_generic_names`, same file). `ToSchema` had to be split into naming and composing (`src/lib.rs:137-195`). Avoid all three.

---
## 8. rustc 1.101.0 itself (read in the local toolchain, tried with my own files)

- **`core::mem::type_info`** "MVP for exposing compile-time information about types" (`core:mem/type_info.rs:1`), unstable `type_info`, issue 146922. `TypeId::info`, `fields`, `field(v, i)`, `variant(i)`, `generics`, `size`, `points_to` (`:39,485,552,576`). Field gives `type_id`, `name`, `offset` (`:744,766,788`) and nothing else: **no attributes, no doc comments, no visibility** (nothing in the file reads them). All are `#[rustc_comptime]`: only in const evaluation.
  Consequence: even when it is stable it can replace the *shape* part of a derive (names, types, variants), never labels, limits, conditions or secrets. A derive (or an attribute on fields) stays necessary. Do not build on it; keep the emitted table such that a later version can fill the shape part from the compiler.
- **`core::field::field_of!(Type, field)`** is a *type* per field: `FieldRepresentingType<T, VARIANT, FIELD>`, marked `#[fundamental]` (`core:field.rs:10,136`), with `trait Field { type Base; type Type; const OFFSET }` (`:158`). Unstable, issue 145383. Prototype `refl.rs`: `impl HasMeta for field_of!(Conf, port) { const LABEL = "Port"; }` compiles: facts can be attached to a field **as trait impls**, coherent, one per fact. This is the direction Rust goes; the library authors note that after stabilising "we can never add new trait impls" (`:131-135`).
- **`TypeId::trait_info_of::<dyn Trait>()`** (`core:any.rs:790`, unstable): ask in const whether a type implements a trait and get the vtable. `try_as_dyn` may give a false "no" and must not be used for correctness (`:974-979`).
- **Stable today: typed field handles.** Prototype `handles.rs`, no derive, no nightly:
  `field!(Conf, http.port)` expands to `const { Handle::<Conf, _>::new(&["http","port"], offset_of!(Conf, http.port), |s| &s.http.port) }`.
  rustc infers `Handle<Conf, u16>`; `field!(Conf, http.prt)` is E0609 "no field `prt`" with a help line; `.eq("x")` on a `u16` field is E0308 "expected `u16`, found `&str`". The handle is const *data* (path + offset), so `field!(Conf, http.port).eq(443)` can lower to a serialisable condition: **typed for the author, data for the client**. Limits: it cannot go through `Option`, `Vec` or an enum (`offset_of!` into enums is E0658, issue 120141); use the closure alone there or a second handle for the inner record. The Rust name in the path must be mapped to the wire name (serde rename) by the table.
- **Stable today: open typed attributes in const.** Prototype `ext.rs`: `static F: Field = Field { name: "volume", ext: &[Ext::of(&acme::Slider { min: 0.0, max: 11.0 })] }`, where `Slider` is a third-party struct with `trait Facet_ { const ID: &str; fn json(&self) -> String }`. This is bevy's "attribute = Rust value" + a stable string id + a JSON form, with no macro knowledge, no registry, no start-up code.
- **Stable today: checks at build of the user crate.** Prototype `constck.rs`: a `const fn check(self)` with `panic!` on a dangling field name gives E0080 at the static. Checks like clap's asserts can run here, without a test by the author.

---
## 9. Answers to the four special questions

1. **Compile time and size for 1000 types.** Emit a const table, not building code (18 s against 2 s in release, 4.6 MB against 1.2 MB). References as `fn() -> &'static Shape` (facet `ty/field.rs:19-30`). Never force the whole graph in debug (facet `derive.rs:45`). Everything after the table is one non-generic function (schemars `generate.rs:315`, bevy `display.rs:18-22`). Typed decode is what remains: about 10 s of the 13 s in the last row.
2. **Erase early.** Derive gives `(table, decode)`. The table goes into an owned, layout-free, hashed model once (taxon); form, validation, JSON Schema, compatibility and storage see only that model. facet got this second model only in the 0.50 pre-releases (not in facet-core 0.46.5); plan it from the start.
   And two inputs, one model: hand-written or loaded schemas (plugins, saved versions) make the same owned model without a Rust type.
3. **A third crate adds an attribute or kind.** Three mechanisms seen: owner's macro parses it (facet), unknown attribute = method call (clap), value of any Rust type (bevy). The value way is the cheapest and is checked by rustc. For *meaning* across versions a fact needs a string id + a JSON form + a "must understand" bit; none of the rivals has the last one: facet skips unknown validators (`typeplan.rs:1660`), bevy has no portable id. For a *kind*, taxon's `Semantic { name, args, representation }` is the only design here where an old reader still works (`compact.rs:1065`).
4. **Typed paths.** None of the crates has them: clap and utoipa use strings with run-time asserts, bevy parses strings, garde uses Rust expressions. Stable Rust can do it today (section 8).

## 10. Three to steal, three to avoid (whole group)
**Steal**
1. Const table + function-pointer references + one erased walk; the owned hashed model behind it (facet + taxon).
2. Compatibility check = building the upgrade plan, and the plan is what upgrades (phon-engine `plan.rs:5-10`).
3. Facts as typed Rust values with a stable id, and rules through typed field handles that lower to data (bevy + section 8).

**Avoid**
1. Strings as references inside the author's code (clap `debug_asserts.rs:155-330`), Rust names as identity (facet `shape.rs:176-200`, salvo `naming.rs`), numbered names (schemars `generate.rs:342`).
2. "Unknown means skip" for a rule, and "sensitive" as a flag for consumers to remember; a rejected value inside the error (validator `url.rs:19`).
3. A generated run-time builder for each type, and separate generated copies for create / update (clap `derive.rs`, utoipa `CHANGELOG.md:40`).

## 11. What nobody in this group has
Conditions between fields as portable data that rustc checks; the fate of a hidden value; lists or columns loaded at run time; an expression or reference in place of a literal; versions of a schema with upgrades of stored data beyond add / skip a field.
The Rust crates give the *mechanics* (table, handles, facts, plan); these five must be designed by nebula.
