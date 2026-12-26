# Vector (vectordotdev/vector) — component contract study

Commit `a95afb8c281820c77e3fb974d17041442ac321dd` (2026-12-23). Rust, one binary, all components compiled in.
Paths are relative to the Vector repo root. Closest rival to Nebula's packaging model (trusted, static, typed config).

Census (grep, comments excluded): `#[configurable_component(<kind>("name"))]` → 74 sink, 57 source, 22 transform,
6 secrets, 4 enrichment_table, 1 provider; 667 `#[configurable_component…]` types in total; ~490k lines of Rust in
`src`+`lib`; 1307 packages in `Cargo.lock`.

## 1. Unit of authoring

One component = one **serde config struct** (the author's parameters) + `impl <Kind>Config for ThatStruct` + a runtime
object returned from `build()`. Config struct *is* the component's identity; there is no separate descriptor object.

Smallest honest sink is `blackhole`: 119 lines of config (`src/sinks/blackhole/config.rs`) + 115 runtime + 36 mod.

```rust
#[configurable_component(sink("blackhole", "Send observability events nowhere, ..."))]   // config.rs:20
#[derive(Clone, Debug, Derivative)]
#[serde(deny_unknown_fields, default)]
pub struct BlackholeConfig { /* doc-commented fields */ }

#[async_trait::async_trait]
#[typetag::serde(name = "blackhole")]                                                     // config.rs:53
impl SinkConfig for BlackholeConfig { fn input(&self)..; fn acknowledgements(&self)..; }

#[async_trait::async_trait]
impl ValidatedSink for BlackholeConfig { type Validated = (); fn validate..; async fn build.. }  // :65

impl GenerateConfig for BlackholeConfig { fn generate_config() -> serde_json::Value {..} }
```

So: 1 struct + **4 impls/attributes**, the name `"blackhole"` typed twice, five derives/attrs. Realistic sizes
(whole directory, tests included): console 263, postgres 1248, amqp 1469, http 2675, kafka 1769 lines. Smallest transform
`trace_to_log`: 156 lines, ~70 non-test (`src/transforms/trace_to_log.rs`).

## 2. Identity

- Type key = bare snake_case string per kind (`sink "postgres"`). **No namespace, no version, no vendor.**
- It is written **twice**: once in `configurable_component(sink("x"))` (schema + `inventory` registry + `NAME` const) and once
  in `typetag::serde(name = "x")` (deserialisation). I scripted a comparison over all files: 0 mismatches between the
  literals where both sit in one file (for `windows_event_log` and `kubernetes_events` they live in different files), but
  nothing in the macro enforces it. The one real divergence is `memory`: schema name `enrichment_table("memory")`, typetag name
  `"memory_enrichment_table"` twice, for its sink and source roles (`src/enrichment_tables/memory/config.rs`). The loader therefore has a
  branch for "a component type without a schema" (`src/config/loading/ignored_fields.rs:59`).
- Instance id = user-chosen map key, `ComponentKey`. Uniqueness is checked **across kinds** because edges reference bare
  names: `check_shape` (`src/config/validation.rs:95-124`) "More than one component with name…". Dots are reserved for
  output ports (`check_names`, :73).
- Rename of a type: 16 `serde(alias)` in the tree, all on fields; a renamed *component* means a second registration (type
  aliases for whole components: not found by grepping `typetag::serde(name` for doubled structs; the only double is
  `memory`, for other reasons, see §11).

## 3. Parameters

- Schema source = the Rust type. `trait Configurable` (`lib/vector-config/src/configurable.rs:20-90`) has
  `referenceable_name / metadata / validate_metadata / generate_schema`; the derive reads **doc comments as descriptions** and
  serde attributes as shape. It uses `serde_derive_internals` and mirrors its enums: "This mirrors the type by the same name
  in `serde_derive_internal`" (`lib/vector-config-macros/src/ast/mod.rs:17,49`).
- Extra UI/doc data hangs on a stringly-typed `#[configurable(metadata(docs::… = …))]` channel. Usage counts: `docs::examples`
  852, `docs::human_name` 122, `docs::type_unit` 100, `docs::hidden` 85, `docs::enum_tag_description` 58,
  `docs::templateable` 16, `docs::advanced` 6, `docs::required_one_of` 3.
- Conditional fields = Rust enums. `Auth` is `#[serde(tag = "strategy")] enum { Basic{..}, Bearer{..}, Aws{ auth: AwsAuthentication,
  service }, Custom{..} }` (`src/http.rs:44-95`). The schema is a `oneOf`, no `displayOptions`-like rule language is needed.
- Dynamic options (list tables, list buckets): **not found** (grep `options`/`suggest`/`list_` in `src/config`, `lib/vector-config`).
  No runtime hook exists; there is no visual editor.
- Expressions: per-field *types*, not a global mechanism.
  - `Template` family (`src/template/mod.rs`): `UnconfinedTemplate` (:118), `Template` (:172), `ConfinedTemplate` (:145),
    `UriTemplate` (:189), `UnsignedIntTemplate` (:199). **`Template` "exposes no `render` method. To render it a sink must first
    call `Template::confine` in its `build()`"** (:160) — typestate that forces the injection check.
  - `ParameterValue { String(String), Typed { value, type: string|vrl } }` (`src/http.rs:473`), untagged "For backwards
    compatibility"; compiled at `build()` and held in a *separate* `CompiledParam { value, program: Option<Program> }`
    (`src/sources/http_client/client.rs:233-237`, compile helper ~:186-214).
  - Consequence: one config type and a hand-written "compiled twin" type per component that uses expressions.

## 4. Dependencies between components

- **Data edges**: `inputs: ["id", "glob*", "id.port"]` strings on the *outer* struct (`SinkOuter { inputs, buffer, healthcheck, proxy,
  inner: BoxedSink }`, `src/config/sink.rs:59-118`). Compile resolves `String → OutputId` as a **type change**:
  `ConfigBuilder(SinkOuter<String>)` → `Config(SinkOuter<OutputId>)` (`src/config/compiler.rs:91-98`). "Inputs are resolved from
  string into OutputIds … (the types require this)". Then `check_inputs`, `typecheck` (DataType of each edge),
  `check_for_cycles` (`compiler.rs:74-85`).
- **Enrichment tables** (closest to Nebula's resource): never declared by the consumer. The reference is a *string literal
  inside a VRL program*, resolved when the program compiles: `arguments.required_enum("table", &tables, state)`
  (`lib/vector-vrl/enrichment/src/get_enrichment_table_record.rs:152-165`). To validate without a real table, `vector validate`
  registers fake ones under the right names: `stub_enrichment_tables` (`src/validate.rs:274-298`). The engine cannot answer
  "which components use table X" without compiling all programs.
- **Exclusive resources**: `fn resources(&self) -> Vec<Resource>` with `enum Resource { Port, SystemFdOffset, Fd, DiskBuffer }`
  (`src/config/mod.rs:353-360`): a declarative *conflict* list computed from config, checked before start
  (`check_resources`, `validation.rs:171`) and reused to order a hot reload. Note the word: "resource" here = an exclusive claim,
  not a shared client.
- **Credentials / connections**: no references at all. Each component embeds a value: `auth: AwsAuthentication` in 29 files, `Option<Auth>`
  in 30 files. Ten S3 sinks = ten copies of the auth block in the document.

## 5. Long-lived resources

- Each component builds its own client in `build()`: `PgPoolOptions::new().max_connections(self.pool_size).connect_lazy_with(..)`
  (`src/sinks/postgres/config.rs:218-220`), `HttpClient::new(tls, cx.proxy())` (`src/sinks/http/config.rs:159-162`),
  `create_client::<SqsClientBuilder>(…)` (`src/sources/aws_sqs/config.rs`). Sharing across components: **not found**
  (grepped statics/`OnceLock` in `src/sinks`, `src/sources`; only descriptor caches). Two sinks to one DB = two pools.
- Lifecycle = the component's future. Shutdown via `SourceContext.shutdown` or end of input stream for sinks.
- Rotation: only inside each auth helper; `GcpAuthenticator::spawn_regenerate_token` starts a detached task and returns a
  `watch::Receiver` for subscribers that must reconnect (`src/gcp.rs:297-322`).
- **Pain, stated by the maintainers** (RFC `rfcs/2026-07-15-split-component-build-lifecycle.md:76-84`): "`build()` spawns background
  tokio tasks before a topology reload is committed. If the reload is rolled back, those tasks leak." Contract being
  introduced: *build may have side effects but must not spawn*; spawns belong to `run()`.

## 6. Credentials

- Values, not objects: enum variants per strategy; `SensitiveString` for redaction in Debug.
- Secrets come from a *separate kind* `SecretBackend { async fn retrieve(&mut self, keys: HashSet<String>, …) -> HashMap<String,String> }`
  (`src/config/secret.rs:10`), referenced by placeholder `SECRET[backend.key]` and substituted into the config text before typing
  (`src/config/loading/secret.rs:26-36`). Loaded at start or on SIGHUP only (`src/secrets/mod.rs:51`). Everything is a string.
- Refresh/revoke/test contract for auth: not found as an interface; test = the sink's `Healthcheck` future.
- Provider-specific custom auth duplicates: `GcpAuthConfig`, `AzureAuthentication`, `KafkaAuthConfig`, `DatabricksAuthentication`,
  `ElasticsearchAuthConfig`, `PrometheusRemoteWriteAuth`, `HttpServerAuthConfig`.

## 7. Kinds: one trait per kind (6+ traits)

| Kind | Trait | Dispatch | What it has that others do not |
|---|---|---|---|
| source | `SourceConfig` `src/config/source.rs:82` | `typetag` dyn | `outputs`, `resources`, `can_acknowledge`, `send_timeout`; `build → Source` = the run-loop future |
| transform | `TransformConfig` `transform.rs:218` | `typetag` dyn | `input`, `outputs(ctx, input_defs)`, `output_ports`, `validate_with_context`, `enable_concurrency`, `nestable(parents)` |
| sink | `SinkConfig` + `ValidatedSink` `sink.rs:282`, `sink_validated.rs:63` | `typetag` dyn + erased blanket | `input`, `acknowledgements`, `confinement_config`, `Healthcheck` |
| enrichment table | `EnrichmentTableConfig` `enrichment_table.rs:162` | `enum_dispatch` closed enum | `prev_state: Option<Box<dyn Any>>`, `sink_config()`, `source_config()` |
| secrets / provider | `SecretBackend`, `ProviderConfig` | `enum_dispatch` closed enum | — |

- Every trait is *config-side*; the runtime side is a small closed enum: `enum Transform { Synchronous(..), Task(..) }`
  (`lib/vector-core/src/transform/mod.rs:25`), `enum VectorSink { Sink(..), Stream(..) }` (`lib/vector-core/src/sink.rs:80`).
  One author trait, few runtime shapes.
- Poll vs webhook vs broker sources share the same `SourceConfig`; difference is only what `build` returns and `resources()`
  (HTTP server claims `Resource::tcp(self.address)`, `src/sources/http_server.rs:371`). `can_acknowledge` is a boolean promise
  with no type-level backing.
- Cross-cutting options live on `Outer` wrappers owned by the engine (proxy, buffer, healthcheck, graph position), flattened next
  to author fields; the author never declares them.
- **Cost of "exactly one role per component"**: see §11.1.

## 8. Versioning and migration

- No version field on components, no upgrade hook, no saved-state schema version. Policy document instead: deprecate for ≥2
  minor releases, then remove (`docs/DEPRECATION_POLICY.md`). Mechanisms seen:
  - `#[configurable(deprecated = "use X")]` (≈16 uses) + hand-written `warn!` in code;
  - two field layouts at once via untagged enum plus `From`: `OpenTelemetryConfigInput { Flat, Legacy }` with a hand-written
    `Deserialize` that sniffs `value.get("protocol").is_some_and(is_object)` (`src/sinks/opentelemetry/mod.rs:43-105`);
  - a version *parameter*: `LuaConfig` untagged enum of `LuaConfigV1 { version: Option<V1>, #[serde(flatten)] config }` / `V2`
    (`src/transforms/lua/mod.rs:12-66`); each trait method then `match`es on the version.
- `git grep` for `version >=`-style branching in components: not found. The absence is bought by breaking users.
- Reload "migration" of runtime state: `extract_state` / `wants_previous_state` + `Box<dyn Any>` for tables only
  (`src/topology/builder.rs:250-255`).

## 9. Registry & catalog

- `inventory::submit!{ SinkDescription::new::<Cfg>("name", label, logical_name, description) }` generated by the macro
  (`lib/vector-config-macros/src/configurable_component.rs:123-131`), eight `inventory::collect!`s
  (`lib/vector-config/src/component/mod.rs:24-31`). `ComponentDescription<T: ComponentMarker>` stores
  `example_value: fn() -> Value` and `config: ConfigurableRef` (a vtable of static fns) — schema lookup never instantiates a
  component. Kind is a zero-sized marker type, one generic description type for all kinds. This is the neatest part of the design.
- `vector generate-schema` dumps one root JSON Schema; docs are produced from it by `vdev` (3,043 lines of Rust in
  `vdev/src/commands/build/component_docs/` to turn schema into CUE).
- New use of the same schema (2026): load-time coercion of env/secret strings into declared types (`loading/schema_coercion.rs`)
  and unknown-field detection with paths (`loading/ignored_fields.rs:30-46`). The schema became load-bearing at runtime.
- Duplicate registration detection: not found in `ComponentDescription` (`types()` just pushes and sorts, `description.rs:79-86`).

## 10. Testing

- `crate::test_util::test_generate_config::<T>()` — round-trips the example through TOML/YAML/JSON (`src/test_util/mod.rs:103`); every
  component has this 3-line test.
- `validate()` is pure, so config errors get plain unit tests: 10 of them in `postgres/config.rs:240-427`, no DB needed.
- `ValidatableComponent` runner drives a component black-box from a YAML case (RFC 2022-11-04); only 8 uses of
  `register_validatable_component!` after four years.
- Contexts have a `new_test` (`source.rs:204`), constructed by hand with 12 fields.

## 11. Scars

1. **Kind = exactly one trait, then something needed three.** `src/config/enrichment_table.rs:59-71`: "Components are currently built in
   a way that they match exactly one of the roles… Due to specific requirements of the 'memory' enrichment table, it has to
   fulfill 2 of these roles… This is also not ideal… In the future … it would be good to … build up the components … with each
   having 'modules' for inputs (making them valid as sinks), for healthchecks, for providing outputs". Result: `sink_config()` /
   `source_config()` on every table, three derived diffs in `EnrichmentTableDiff` (`diff.rs:76-153`), and
   **live runtime state stored in the config struct**: `#[serde(skip)] memory: Arc<Mutex<Option<Box<Memory>>>>` ×3
   (`src/enrichment_tables/memory/config.rs:86-91`) because the three roles have no other place to meet.
2. **One `build()` for "parse", "check", "connect" and "spawn".** The whole 2026 lifecycle RFC is the repair: `validate_structure`
   (pure) / `validate_with_context` / `build` / `run`. The first try (`validate_env`) "added hundreds of lines of guard logic with
   no improvement to the trait contract" (RFC :179). They rejected a "validate_environment" phase because "the name would lie
   about its side effects" (:183).
3. **Trait-object equality.** Hot reload diff: "This is a hack around the issue of comparing two trait objects. Json is used…"
   (`src/config/diff.rs:182`, again :220). Hence every config must be `Serialize` as well as `Deserialize`.
4. **Validated state behind `dyn Any` with `expect`**: `SinkOuter.validated: Option<Arc<dyn Any + Send + Sync>>` and
   `.expect("validated state type mismatch")` (`sink.rs:117,143`, `sink_validated.rs:158`). Author code is clean (associated type), the
   engine pays with a panic path.
5. **Schema and serde are two truths.** Custom deserialisers must be described again by hand: `serde::untagged_discriminant`,
   `serde::ignored`, `serde::optional_tag` metadata (`ignored_fields.rs:27-28`, `src/common/http/server_auth.rs:90-145`). Aliases are
   still not in the schema: TODO in `lib/vector-config/src/lib.rs:54-61`, so unknown fields can only be a *warning*
   (RFC 2026-06-09, "Out of scope").
6. **62 untagged enums** → serde errors without a path; "no indication of where in the config the problem is"
   (RFC 2026-06-09:44-58). `AwsAuthentication` is untagged, so variant selection depends on which keys exist (`src/aws/auth.rs:69-73`).
7. `ExtraContext(Arc<HashMap<TypeId, Box<dyn Any>>>)` "for passing extra data … when Vector is used as a library"
   (`lib/vector-common/src/extra_context.rs`) — untyped escape hatch in every context struct.
8. Closed `enum_dispatch` kinds need a hand-written `NamedComponent` match: "enum_dispatch doesn't support it yet"
   (`src/enrichment_tables/mod.rs:67`, `src/secrets/mod.rs:78`).
9. ~95 lines of "High-level list of TODOS" at the top of `lib/vector-config/src/lib.rs`.

## 12. The Rust bill: compile time, macros, boilerplate

- **Own schema stack**: `vector-config` + `-common` + `-macros` = 8,981+ lines (derive alone: `configurable.rs` 1,449, `ast/*` 1,750),
  plus the 3,043-line docs generator. They maintain a parallel serde front-end for all 667 types.
- **Every config type monomorphises** `Serialize`, `Deserialize`, `Configurable`, then `typetag` + `inventory` ctor + `async_trait` boxes
  (370 `#[async_trait]` sites). 667 types × 3 derives through one crate: `vector` is a single `src/` crate with all components.
- **Feature flag per component is mandatory** ("it has to be put behind a feature flag", `docs/DEVELOPING.md:180-198`); 154
  `sources-/sinks-/transforms-/enrichment-` feature lines in `Cargo.toml`; tests for one sink with other components off are "around 4
  times faster". CI checks each feature separately: "Usually takes 2h" (`.github/workflows/component_features.yml:36`),
  weekly, not per PR.
- Release profile `lto = "fat"`, `codegen-units = 1` (`Cargo.toml:45-48`); native release job timeout 240 min
  (`publish.yml:165`). Actual build minutes were **not** measured here (UNVERIFIED).
- The per-component `#[cfg(feature)]` leaks into enums, matches and docs (`src/enrichment_tables/mod.rs:42-84`).

## 13. For Nebula

**Steal**
1. **Validate returns a value.** `trait ValidatedSink { type Validated; fn validate(&self) -> Result<Validated>; async fn build(&self, &Validated, cx) }`
   with a blanket erased `DynValidatedSink` (`sink_validated.rs:63-162`). 63 sinks migrated; 59 have a non-unit `Validated`.
   Author sees no `Any`; pure phase is unit-testable and is run in the editor.
2. **Typestate for templated params**: a field type without `render()` until bound (`src/template/mod.rs:134-189`).
3. **Marker-typed registry + static-fn vtable** for the catalog (`component/description.rs:22-32`): one `ComponentDescription<Kind>`,
   schema available with no instance.
4. **Raw → resolved as a type parameter** (`SinkOuter<String>` → `SinkOuter<OutputId>`): unresolved references cannot reach runtime.
5. **`resources()` = declared exclusive claims checked before start** (ports, files).

**Do not copy**
1. One-role-per-component kinds with a separate trait tree and no way to combine (scar 1).
2. Writing the key twice (macro + typetag).
3. Embedding auth/connection values into each component; no shared pool, no rotation contract, no reverse lookup.
4. References hidden in expression strings (enrichment tables): dependency graph needs a compiler run and stubs.
5. All components in one crate with a feature per component — pays 2-hour feature matrix.
