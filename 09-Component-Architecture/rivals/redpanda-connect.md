# Redpanda Connect / Benthos — component contract study

- Engine: `redpanda-data/benthos` @ `d524625a9df3cc0cd908e513208acb91aabf2ab8` (2026-12-17). Paths marked **[B]**.
- Connectors: `redpanda-data/connect` @ `1d2164dbac5929a8e8a11c70cd1e75c08cca27bb` (2026-12-25). Paths marked **[C]**.

Go, one binary, plugins compiled in via blank imports + `init()`. Trusted, in-process; the public API (`public/service`) is an
"air gap" over internal types. Census in [C] `internal/impl` (non-test): 50 batch outputs, 33 processors, 33 batch inputs,
32 inputs, 21 outputs, 20 batch processors, 11 caches, 5 metrics, 1 rate limit. Catalog CSV lists 329 rows.

## 1. Unit of authoring

Two functions: a **spec builder** (data) and a **constructor** (code), tied by a string at `init()`:

```go
err := service.RegisterProcessor(
    "reverse", service.NewConfigSpec(),
    func(conf *service.ParsedConfig, mgr *service.Resources) (service.Processor, error) {
        return &ReverseProcessor{logger: mgr.Logger()}, nil
    })                                    // [B] public/service/example_processor_plugin_test.go:49
```

Smallest complete processor: ~30 lines (struct, `Process`, `Close`, register). Realistic: `sql_raw` processor 376 lines + 449 lines of shared
`conn_fields.go`; `discord` input 281; `redis_list` output 243; `http_server` input 1006.

A second, code-free unit: **template** = YAML with `name, type, fields, mapping (Bloblang), tests`; expands into other components at
load ([B] `internal/template/config.go:50-61`, examples in `config/template_examples/`). Tests live in the same file as input/expected pairs.

## 2. Identity

- `(type, name)`, name matches `^[a-z0-9]+(_[a-z0-9]+)*$` ([B] `internal/bundle/package.go:38`). Types: buffer, cache, input, metrics, output,
  processor, rate_limit, tracer, scanner ([B] `internal/docs/component.go:32-42`). No namespace, no per-component version;
  `Version("3.65.0")` is documentation: "the release that first ships it" (`public/service/config.go:398-405`).
- **Duplicate names silently overwrite**: `s.specs[spec.Name] = processorSpec{…}` with no existence check ([B] `internal/bundle/processors.go:65`);
  only custom resources check (`internal/bundle/environment.go:83-87`). Import order decides the winner. (It is also used as a feature to replace
  a plugin; not documented in this function.)
- Instance identity = `label`, linted for uniqueness over the whole config: `LintDuplicateLabel` ([B] `internal/docs/config.go:61`). Label feeds logs, metrics, and
  — accidentally — shared-state keys (§5).
- `Environment` is an explicit, cloneable registry (`Clone/With/Without`, `environment.go:73-93`): tests and multi-tenant builds take a subset.

## 3. Parameters: descriptor data, extracted by hand

- The schema is a fluent builder: `NewStringField("dsn").Description().ShortDescription().Example().Advanced().Secret().Version("4.10.0").Optional().LintRule(blobl)`.
  `ShortDescription` was added specifically for form UIs, `Description` is AsciiDoc ([B] `config.go:174-196`).
- Values come out one by one through string keys: `conf.FieldString("driver")`, `conf.FieldBool("unsafe_dynamic_query")`… each with its own
  `if err != nil`. Count in [C] non-test code: **2,009 `service.New*Field(` declarations vs 2,040 `.Field*(` extractions** — every parameter is written twice,
  and the pair is linked only by a string. `NewSQLRawProcessorFromConfig` spends 75 lines extracting 4 logical fields ([C] `internal/impl/sql/processor_sql_raw.go:137-212`).
  The typo/type mismatch is found at runtime when a constructor runs.
- Errors are easy to drop: AWS helper reads `region, _ := parsedConf.FieldString("region")`, `secret, _ := …` ([C] `internal/impl/aws/session.go:52-79`).
- Cross-field rules = Bloblang strings in `LintRule` on field or spec (18 uses in [C]); not executed by the UI as visibility rules, they are lints.
- Conditional fields: none. `driver` enum + one `dsn` string whose format is a 40-line AsciiDoc table with 14 rows ([C] `sql/conn_fields.go:32-86`).
- Expressions are **typed field kinds**: `NewInterpolatedStringField`, `NewBloblangField` (compiled at construction, evaluated per message with
  `batch.BloblangExecutor(..)`). A literal string that might be dynamic needs an extra boolean `unsafe_dynamic_query`, then the same field is
  extracted by one of two accessors (`processor_sql_raw.go:172-181`).
- Child components are parameters too: `NewInputField`/`FieldInput` returns an `OwnedInput` ([B] `config_input.go:36-60`): brokers, retries, fallback, `branch`,
  `switch`, `workflow` are ordinary plugins with processor-typed fields. No special "control flow" kind.

## 4. Dependencies on other components

- Built-in shareable kinds: cache, rate_limit, input, output, processor (config section `*_resources`, each with `label`). A consumer declares
  a **plain string field** and probes in the constructor:

```go
if i.binLogCache, err = conf.FieldString(fieldCheckpointCache); err != nil { return nil, err }
if !conf.Resources().HasCache(i.binLogCache) {
    return nil, fmt.Errorf("unknown cache resource: %s", i.binLogCache)
}                                         // [C] internal/impl/mysql/input_mysql_stream.go:316-321
```

- There is **no "reference" field type**: the schema cannot say "this string is the label of a cache". The UI, linter and dependency graph do
  not know. I found ≥10 such fields (`cache`, `checkpoint_cache`, `cursor_cache`, `transaction_cache`… in discord, jira, git, cockroachdb, spicedb, mysql, oracledb,
  saphana) each with a different name and a hand-written check; 17 `Has/Probe` calls in total.
- Hand-written checks drift: `mssqlserver` reads the label, and `if conf.Resources().HasCache(lsnCache) {…}` has **no else**
  ([C] `internal/impl/mssqlserver/input_mssqlserver_cdc.go:250-259`) — a typo passes the constructor (and lint), leaves the cache key empty, and fails only
  when the checkpoint is first read at connect time (`:514-517`).
- `HasCache` doc: "useful during component initialisation as it is defensive against ordering" ([B] `public/service/resources.go:251-253`).
- Access is by closure, not by handle: `AccessCache(ctx, name, func(c Cache))`; "can block if CRUD operations are being actively performed on the resource" (`:243-244`).
  The lock is held during `fn`, so a resource can be replaced live; the consumer cannot keep the pointer (by convention).
- Init: resources are registered lazily (`LazyAdd(label, func…)`, [B] `internal/manager/type.go:287-345`) so a resource may reference another; first access under a write lock
  constructs it (`live_resources.go:20-50`).

## 5. Long-lived resources and pools — the core pain

- Every SQL component opens its own `*sql.DB`: insert, raw, select processors; select, raw inputs; insert, raw outputs; the SQL cache =
  8 call sites of `sqlOpenWithReworks` in [C] `internal/impl/sql/`, each with own `dsn` field, pool settings and Close goroutine.
  Same DSN in five places = five pools.
- Because the API had no generic shared resource, connectors invented **four different ones**:
  1. `GetGeneric/SetGeneric/GetOrSetGeneric(key, value any)` — untyped process-wide map with a comment on how not to collide ([B] `resources.go:337-360`).
  2. `FranzSharedClientSet/Pop/Use(name, …)` register on top of it: "a duplicate name for shared clients has been detected"
     ([C] `internal/impl/kafka/franz_shared_client.go:26-132`).
  3. schema_registry output finds the *input's* HTTP client by label: `o.mgr.GetGeneric(o.inputResource); … res.(*schemaRegistryInput).client`; unlabelled components
     register under a fixed default key ([C] `output_schema_registry.go:219-223, 253-260`). Component-to-component coupling with a type assertion.
  4. Discord: a package-global `refCountedSessions` keyed by **bot token** ([C] `internal/impl/discord/session.go:30-88`).
- 2026 answer in the engine: **`RegisterCustomResource(name, spec, ctor) → any`** ([B] `environment.go:137-157`): user-defined top-level config section with labels; the
  demonstration in tests is literally `db_pools` with `primary`/`analytics` and a `pool_label` string field (`resources_custom_test.go:44-150`).
  Limits visible in code:
  - value is `any`; consumer does `v.(*dbPool)`; access key is `(typeName, label)` strings;
  - built **eagerly in config order** in `manager.New` (`internal/manager/type.go:347-371`), unlike built-in lazies, so a custom resource that needs another custom
    resource depends on YAML order;
  - close via runtime type switch on `Close(ctx)`/`io.Closer`; the first failing close returns early and leaves the rest open (`type.go:1159-1174`);
  - not hot-swappable (`GetCustomResource` returns the raw value with no lock).
  - **Zero users in [C]** at this commit (grep `CustomResource`).

## 6. Credentials

- No credential concept. Auth = reusable **field bundles**: `SessionFields()` for AWS (28 call sites), `NewHTTPRequestAuthSignerFields`, `NewTLSToggledField`, and since 2026
  `NewOAuth2Field`, whose doc admits: "This package does not parse the field into a client, so plugins read its child fields by those names"
  ([B] `public/service/config_oauth2.go:11-12`).
- Bundles evolve badly: `SessionFieldsWithVersions(map[string]string)` with index lookups and `panic("aws session field names are out of step with the fields")`
  ([C] `internal/impl/aws/config/config.go:35-52`) exists only to print correct "added in version" docs per component.
- Secrets: `.Secret()` marks for redaction; values come from env interpolation. Refresh lives in each SDK. Rotation = restart/redeploy.
- DSN string holds password → separate redaction library (`sqlredact.Open`, `redact.String(dsn)`).

## 7. Kinds

| Kind | Author interface | Extra vs. processor |
|---|---|---|
| Processor / BatchProcessor | `Process(ctx, *Message) (MessageBatch, error)` / `ProcessBatch` + `Close` ([B] `processor.go:15,41`) | — |
| Input / BatchInput | `Connect(ctx)`, `Read(ctx) (*Message, AckFunc, error)`, `Close` (`input.go:29,68`) | reconnect loop owned by engine; ack callback per message |
| Output / BatchOutput | `Connect`, `Write/WriteBatch`, `Close` (`output.go:25,58`) | constructor also returns `maxInFlight int` and `BatchPolicy` |
| Cache | `Get/Set/Add/Delete/Close` (`cache.go:22`) | optional `SetMulti` |
| RateLimit, Buffer, Scanner, Metrics, Tracer | own interfaces | |

- Poll, webhook, stream inputs share **one** contract: `Connect` + `Read` with sentinels `ErrNotConnected` (reconnect me) and `ErrEndOfInput` (finish gracefully).
  Poll interval and HTTP serving are inside the component; HTTP path is registered imperatively `mgr.RegisterEndpoint(path, desc, handler)` ("Registering a path a second time
  replaces the handler", `resources.go:126-142`).
- Single vs batch is doubled everywhere: 2 interfaces, 2 constructors, 2 `Register`, 2 `MustRegister`, 2 air-gap adapters, 2 auto-retry wrappers.
- Constructor return type carries scheduling facts: `func(conf, mgr) (out BatchOutput, batchPolicy BatchPolicy, maxInFlight int, err error)` (`plugins.go:129`). To know
  concurrency the engine must construct the component.
- **Optional capabilities = Go interface upgrade**: `ConnectionTestable { ConnectionTest(ctx) }` (`package.go:107`), private `batchedCache { SetMulti }` (`cache.go:54`, asserted at `:70`).
  Catch: every wrapper must forward them. The same 5 lines `t, ok := x.child.(ConnectionTestable)` are repeated in `input.go:114,154`, `input_auto_retry.go:52`,
  `input_auto_retry_batched.go:107`, `input_max_in_flight.go:41,94`, `output.go:90,122`; the catalog cannot list who supports a test. 45 implementations in [C].

## 8. Versioning and migration

- No component versions. New behaviour = **new component name**: `sql` → `sql_raw`/`sql_insert`/`sql_select`; `kafka` → `kafka_franz` → `redpanda`; `.Deprecated()` on 44 specs/fields in [C].
  Old name stays as an adapter: `sql` processor maps `data_source_name`, `result_codec` to `newSQLRawProcessor(...)` in 45 lines ([C] `sql/processor_sql_deprecated.go:60-106`).
- Three Kafka generations side by side: `input_sarama_kafka.go`, `input_kafka_franz.go` ("deprecated as of version 4.68.0"), `input_redpanda.go`.
- No automatic config migration found (searched `migrat` in [B] `public/`, `internal/docs`, `internal/config`: only "scaffold for internal components migrating to the new APIs").
  A YAML **template can act as a data-only alias** with field mapping and tests (`config/template_examples/processor_plugin_alias.yaml`).
- Value-level migration is code: `reworkOldClickhouseDSN` rewrites `tcp://` DSNs and logs a warning ([C] `sql/conn_fields.go:408-449`).

## 9. Registry & catalog

- Registry = maps filled by `init()`; catalog = `ConfigView` walk and `FullConfigSchema().MarshalJSONV0()`, no instance needed because the spec is data.
- Distributions by import sets: `public/bundle/free`, `public/bundle/enterprise`, `public/components/<name>`; five `cmd/redpanda-connect*` binaries.
- Support level, cloud availability, commercial name, deprecated flag live in **a separate CSV** `internal/plugins/info.csv` (329 rows, 8 columns incl. `cloud_unsupported_reason`)
  joined by (name,type) — a second catalog which must be kept in step by tests (`info_test.go`). Enterprise gate is a call in the constructor:
  `license.CheckRunningEnterprise` (32 sites).

## 10. Testing

- `spec.ParseYAML(yaml, env)` → `ParsedConfig`; `MockResources(OptAddCache("foo"))` ([B] `resources.go:55-90`): constructor tested without engine. Good ergonomics.
- `public/service/integration` ships reusable **behavioural suites** for cache and stream implementers (`cache_test_definitions.go`, `stream_test_definitions.go`).
- `NewStreamBuilder().SetYAML()` for full e2e in-process.

## 11. Scars

1. `XUnwrapper() any // for internal use only, do not use this` on `Resources` ([B] `resources.go:382`) — the air gap has a hole.
2. `any` triple: `GetGeneric(key any) (any, bool)`, `AccessCustomResource(…, func(any))`, `CustomResourceConstructor … (any, error)`.
3. Descriptor and extraction written twice (2,009 / 2,040); `const` blocks of field names per connector (`siFieldBodyKey = "body_key"`) to survive it.
4. "TODO V5" list: `metrics.go:197,219` (wrong int API), `stream_builder.go:157` ("Add context here, Travis is onto us"), `:976,1001`; five `Deprecated:` message methods because the first
   version swallowed errors (`message.go:560-716`, `interpolated_string.go:64-71`); `errors.go:144` "This method is harmful and should be avoided".
5. Close boilerplate: SQL processor needs an `RWMutex`, a `shutdown.Signaller` and a goroutine only to close a pool (`processor_sql_raw.go:234-243, 369-376`).
6. Rule text in the doc comment: messages "MUST be derived from the provided message" (`processor.go:25`) — an invariant the type system does not hold; 2026 "strict" tests chase it
   (`message_ordering_test.go` 693 lines, `strict_batch_test.go` 1135 lines).
7. `NewDurationField // TODO: Add linting rule for duration` (`config.go:59`): typed field that the schema knows only as string.

## 12. For Nebula

**Steal**
1. Spec as **data**, readable without instance; `ShortDescription` vs `Description`, `Advanced`, `Secret`, `Version` per field.
2. `ErrNotConnected`/`Connect` split: the author writes connect and read, the engine owns backoff, reconnect, ack loop (`input.go:29-57`).
3. Explicit cloneable `Environment` registry + `MockResources` (tests, per-tenant allow-list).
4. Behavioural test suites exported to implementers of a kind.
5. Data-only template components with embedded tests — also a cheap mechanism for renames and presets.

**Do not copy**
1. References to resources as untyped strings: not in schema, not validated uniformly (mssqlserver: typo survives until connect).
2. Pool per node; the escape hatch (`Generic`) breeds ad-hoc registries — 4 variants in one repo. When the typed resource arrived (2026) it was `any` + eager + order-dependent.
3. Descriptor + stringly extraction. In Rust the struct can be the extraction.
4. Doubled single/batch API and constructor tuples with scheduling facts.
5. Overwrite on duplicate registration.
