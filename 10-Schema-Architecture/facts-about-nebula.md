# FACTS — nebula-schema today (main 967160a, 0.47.0). Checked in the code by the organiser.
Paths relative to nebula. Contract docs: crates/schema/{README.md,docs/DESIGN.md,docs/FORM_SCHEMA.md,CHANGELOG.md [Unreleased]}. Read what you rely on.

## Fixed constraints (whoever breaks one must say so and justify it)
K1 Rust plugins, statically linked, trusted. A plugin author depends on `nebula-sdk` only. `schema` is Core: it may use `validator` (rules), `expression`, `core`, `error`; nothing above it.
K2 One Rust type is the source of the form, the check, the stored shape and the value the code gets. Nothing is written twice (owner). Breaking changes are welcome, tech debt is not (owner).
K3 Proof tokens stay: only a check makes `ValidValues`/`ResolvedValues`; no flag skips it, no deserialization forges it.
K4 Data never becomes code or a reference to a component, whatever it looks like. Stored = plain `data` + a list `sources` by address (expression, template, reference, use):
   `{"data": {"db": null, "text": "select 1"}, "sources": [{"kind": "use", "path": "/db", "id": "main", "of": "postgres.database"}]}` (`crates/workflow/src/parameters.rs`).
K5 Secrets: zeroized, never in logs, errors, JSON, defaults, conditions (only "is it given"), stored definitions; revealed by explicit named calls only.
K6 The rules engine is `nebula-validator` (17k lines), evaluation is `nebula-expression`. The schema may demand changes there but not copy them.
K7 The catalog and the editor need the whole form of every component without creating an instance. The editor is a separate client (any language) and reads a JSON document.
K8 A form may also exist without a Rust type: built at run time (a human-approval form, columns of a table, an imported OpenAPI operation), stored, and answered later.
K9 The component layer above is under review (trait per role or one trait), but both designs need from the form: a need (`Use<..>`: a saved connection or login) at any depth, upgrades for *every*
   stored form (action, trigger, resource, credential), and names that stay stable. PR #1299 (merged) gave the form `Property::Use`.
K10 Durable bytes: `canonical_json_v1` is a persisted identity and does not change.

## Coverage list — what main can do. Every entrant must place EVERY row: same / better / lost (lost needs a reason)
C1  kinds: text, secret text, number (integer or not, bounds of the Rust type), boolean, select (one/many, closed or with custom values), object, list, mode (tagged union), code (language), file (name, type, ≤512 KiB inline or http(s) link; accept, max_size, magic bytes), any JSON, dynamic record, saved component, notice (text without a value), unknown kind kept losslessly
C2  root shapes: record, union (external/adjacent tagging), scalar, null, any
C3  presentation: label, description, placeholder, hint, group, widget per kind, hidden, order of fields; label/description of an option and of a variant
C4  presence: required, optional, required_when(C), visible_when(C); "visibility never waives validation"
C5  condition language: eq ne gt gte lt lte one_of is_true is_false set empty contains matches, all/any/not, named conditions; paths relative to the own record; `*` = the same list row; `within(..)`: an outer record sets conditions on fields of a nested struct
C6  rules between fields: at_least_one, exactly_one, at_most_one, before, ordered (typed order: instants, durations, decimals), rule(C, message); travel into fields, rows, payloads; reach the client
C7  value rules: non_empty, length, range, max_bytes, pattern, url, email, format (date time date_time duration decimal int64 uuid), items(min,max), unique, unique_by, each(..), one_of; chrono types bring their format
C8  `Patch<T>`: keep / clear / set as a field; flatten of shared records with compile-time key collision check; reserved("old_key") at compile time; aliases for reading; key-value lists
C9  options at run time: `OptionSource` (search, pages, find_chosen, depends_on, a credential as typed Access); `FieldSource` for columns; loaders get only declared dependencies, never secrets; registration checked at admission; budgets
C10 expressions: per field allowed/forbidden/required; a parent's prohibition covers the subtree; inside json/dynamic at any depth; three syntaxes kept; compiled at check, result re-checked as data; `validate_partial`, pending obligations with a reason; a rule waits only while the expression can change the answer
C11 value tree with phases Authored → Compiled → Resolved; RFC 6901 addresses for data; one `prepare` (aliases, transforms, integer normalisation, secret promotion)
C12 secrets: `SecretInput` types, promotion before a proof escapes, redacted errors incl. sources, rules over secrets without disclosure, keyed commitment, `disclose()` for edit forms with the list of withheld places
C13 projections: `form()` document v2 with client rules, JSON Schema 2020-12 with `x-nebula-*`, `to_wire_json`, typed value (`into_typed`)
C14 compatibility: producer output → consumer input per connection (Yes / No with findings / Unknown with a reason); `explain_successor_of` for outputs of a new build (`crates/plugin/src/succession.rs`)
C15 upgrades of action parameters: move_value, replace_value, set_missing, remove, over `*` rows, carrying sources along, checked against the new form at admission (`crates/action/src/upgrade.rs`, `crates/workflow/src/upgrade.rs`)
C16 schema mistakes: structural lint with codes (duplicate key, dangling reference, impossible value, reads outside the row, secret in a condition, unordered fields …), budgets for depth, nodes, text, rules
C17 errors: all at once, RFC 6901 path, stable code, severity, params, message with numbers, typed redacted cause
C18 forms by hand: `Schema::builder()`, typed closures DSL, stored definitions with old wire versions readable

## Pains (evidence for the tournament)
P1 **A kind lives everywhere.** `enum Property` has 15 variants; 26 non-test source files of the crate match on them (lint 98 mentions, validated/mod 76, json_schema 43, field_tree 41, field 40, compat 32, schema 27 …).
   Adding the kind `use` (#1299) changed 52 files, +1523 lines, 24 of them schema sources. Each projection is its own hand-written walk: form.rs 1207 lines, json_schema.rs 1017, compat 993, lint ~2430, validation 1013, preparation 474, embed 394, export_budget 476, context 387, disclosure 259.
P2 **One flat bag per field.** key, label, description, placeholder, default, visible, required, expression, group, aliases, emit_as, rules, transformers and the kind's own data stand side by side (`define_field!`, field.rs:92).
   Schema equality includes the label, so equality cannot tell a new label from a new type; the succession check says "an ordinary minor release changes the input form of an action, and only its author knows whether that matters" (succession.rs) and does not compare inputs at all.
P3 **A default is a hint and is written three times.** The server never fills it in. `http.request`: `const DEFAULT_ATTEMPTS: u32 = 3`, `input(default = 3)`, `Option<u32>` + `.unwrap_or(DEFAULT_ATTEMPTS)`, and "3 when absent" in the doc; `accept_rejections: Option<bool>` compared with `== Some(true)` (crates/plugin-http/src/input.rs).
P4 **A condition is not in the type.** "shown and required when X" = `Option<T>` + `visible_when(C)` + `required_when(C)`; the code then unwraps an Option that the check has already proved. Alternatives fit an enum, but a nested enum must carry `#[serde(tag = "mode", content = "value")]`.
P5 **Upgrades exist only for action parameters**, are texts of paths, and the old form is not in the build: "a wrong path there shows only when a node is moved" (upgrade.rs doc). Triggers are refused; stored resource configs and credentials have none. Nothing notices that a renamed Rust field renamed a stored key.
P6 **Many mistakes of the author appear at run time**: `HasSchema::schema()` returns a cached `Result`; impossible value, dangling reference, unsupported tagging, flattened secret, default mismatch, no order … are construction reports, seen when a test or the admission calls it. The derive (5.2k lines) knows types only through five side-channel consts (`IS_FILE`, `CHOICES`, `TAKES`, `KEYS`, …).
P7 **No description for**: a type that contains itself (filter groups), a dictionary with typed values, a list or an optional value as the whole input, `Vec<Vec<_>>`, a nested enum in another tagging, an enum in a newtype variant.
P8 **The client's half is prose.** FORM_SCHEMA.md has 9 client rules (hidden values, unknown results, `*`, defaults) with no shared test vectors; a wrong client is noticed by the user.
P9 **Closed sets**: widgets, hints, text formats, condition operators are Rust enums. A plugin cannot add a cron editor, a map picker or an IBAN check without a release of the core.
P10 **Seven version numbers**: SCHEMA_WIRE_VERSION 4, policy_version 2, FORM_SCHEMA_VERSION 2, authored wire 2, value canon 2, JSON canon 1, scalar wire 1.
P11 **Lists can use a credential, not a connection**, and cannot see a `use` field chosen in the same form (`SourceAccess` knows only `CREDENTIAL`). Loaded columns leave no trace: nobody can tell that the table changed since the form was filled in.
P12 **One language.** Labels, option texts and messages are single English texts.
P13 Cost: the derive writes ~220 formatted lines per struct of 8 fields; 200 such structs add ~2 s to a debug build on top of serde (~10 ms each); forms are built at run time on first use (~0.14 ms each, debug).

## Rivals: ./rivals/*.md (5 files, 30 products, path:line; sources unpacked in ./src). The strongest findings
- Kubernetes splits a schema into shape and value rules; rules may not add shape, so pruning, defaulting and merging never evaluate logic. "Ratcheting": on update an error on an *unchanged* value is only a warning.
- buf cuts compatibility by who breaks (source, wire, JSON); a Smithy trait carries its own `breakingChanges` rule, so a third-party annotation is diffed correctly without code. Airbyte files each keyword as constraint / structure / secret / default / annotation with a direction.
- cty: "unknown, but a string, not null, starts with https://": a value that is not known yet still has a type and hints. Pkl 0.32: typed references whose limits are erased and checked at run time.
- Effect 4 and Zod 4 both dropped wrapper nodes (refinement, transformation) for named slots on a node: annotations, checks, encoding, context (facts of the place). Checks are data `{id, payload}`; an unknown id is an error with a path; every export says exact or approximate.
- TypeSpec: one model with lenses (create/read/update/query); a lens is a recursive transformation, not a filter; an unmarked field is visible everywhere (their regret).
- CUE: a default inside the type breaks subsumption. Nickel: metadata need a stated merge law per key. Angular signal forms: a reducer per metadata key, `applyWhenValue` puts a block of rules under one condition with a narrowed type.
- Home Assistant: small closed conditions as data for client and server, and a written meaning of "hidden"; migrations by hand without a check. n8n: stores only what differs from the default, so a changed default changes old nodes; generated typed unions to undo its flat list; `carryOverNodeParameters` returns what was set aside.
- facet: const table instead of building code (measured for 1000 types: 2 s and 1.2 MB against 18 s and 4.6 MB), function pointers between types make recursion possible; branching on the type name was a shipped bug; extension attributes need an open *meaning*, not only an open syntax.
- phon: the compatibility check *is* the construction of the plan that moves the data. jsonschema 0.67: `old.subtract(new)` returns the values that stopped being accepted.
- No rival has: conditions between fields as portable data checked by the compiler; a fingerprint of the shape the user saw; upgrades beyond add/skip proven before they run. Field paths checked by rustc are possible on stable (`field!(Conf, http.port).eq(443)`, prototype in ./work-rust-crates/exp).
