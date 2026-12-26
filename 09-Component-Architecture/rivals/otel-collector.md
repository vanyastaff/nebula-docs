# OpenTelemetry Collector (Go)

Repos read (never built or run):
- `[C]` core: `open-telemetry/opentelemetry-collector` @ `b9b1982ddf5d86996b4edfd8a2c57de36e1eca42` (2026-12-23)
- `[X]` contrib: `open-telemetry/opentelemetry-collector-contrib` @ `f74d34fe3057a45a4db66d402f8db6a1d4b50786` (sparse checkout, see list at the end)

Paths are relative to the repo named by the tag. Unlabelled paths are `[C]`.

Product shape: a daemon with a static graph (receiver -> processor -> exporter, connectors join pipelines,
extensions stand outside the graph). No durable executions, no per-run state, no multi-tenancy. Relevant because
plugins are compiled in, there are ~5 component kinds, and it is the only one of the five products studied here
where "a component references another component by typed id" is a first-class config value.

## 1. Unit of authoring
The author writes: `config.go` (struct with `mapstructure` tags), `factory.go`, the runtime object, `metadata.yaml`
(input to codegen), and gets `internal/metadata/generated_*.go`, generated tests and docs.

The base contract is two methods (`component/component.go:25,43,61`):

```go
type Component interface {
	Start(ctx context.Context, host Host) error
	Shutdown(ctx context.Context) error
}
```

and a factory (`component/component.go:182-193`): `Type() Type`, `CreateDefaultConfig() Config`, where
`type Config any` (`component/config.go:13`).

Smallest real: an extension factory is 34 lines (`[X] extension/oauth2clientauthextension/factory.go:17-34`):

```go
return extension.NewFactory(metadata.Type, createDefaultConfig, createExtension, metadata.ExtensionStability)
...
func createExtension(_ context.Context, set extension.Settings, cfg component.Config) (extension.Extension, error) {
	return newClientAuthenticator(cfg.(*Config), set.Logger)
}
```

Line counts (non-test):

| component | lines | notes |
|---|---|---|
| oauth2clientauthextension `[X]` | ~690 | config 121, factory 34, extension 174, rest = token sources |
| webhookeventreceiver `[X]` | ~700 | config 165, factory 71, receiver 331, req_to_log 134 |
| sqlqueryreceiver `[X]` | receiver 120, logs_receiver 434, factory 24 | plus shared `internal/sqlquery` ~820 |

What the author pays every time: the downcast `cfg.(*Config)` in each create function (`Config` is `any`, so the
type link between `CreateDefaultConfig` and `CreateX` is not checked by the compiler).

## 2. Identity
- `component.Type`: private field, regex `^[a-zA-Z][0-9a-zA-Z_]{0,62}$` (`component/identifiable.go:22`), with the comment
  "This must be kept in sync with the regex in cmd/mdatagen/validate.go." (`:21`) - two copies of one rule.
- `component.ID` = `type[/name]`, parsed by `UnmarshalText` (`component/identifiable.go:85,130-131`); name <= 1024
  characters (`:173-174`). So the *instance* id carries its *type*: `basicauth/client`, `otlp/2`.
  Consequence: a reference tells you the type of the target without a lookup.
- Duplicate type = startup error, not overwrite: `duplicate component factory %q` (`otelcol/factories.go:57-63`),
  the same for a clash with an alias (`:72`). Compare Benthos, where the last registration silently wins.
- No version in the identity; there is a stability level instead (section 8).
- Rename: `xreceiver.WithDeprecatedTypeAlias(alias)` - "Only one alias is supported per receiver. When the alias is
  used in configuration, a deprecation warning is automatically logged" (`receiver/xreceiver/receiver.go:108-114`).
  Real use: `type: webhook_event`, `deprecated_type: webhookevent` in `[X] receiver/webhookeventreceiver/metadata.yaml:2-3`
  and `factory.go:39`. The map gets a second entry; `ValidateComponentType` accepts either
  (`internal/componentalias/`).
- Ambiguity rule: a connector and an exporter/receiver may not share an ID (`otelcol/config.go:70,75`), because a
  connector appears in both lists.

## 3. Parameters
- Runtime truth = Go struct + `mapstructure` tags. Defaults = the value returned by `CreateDefaultConfig()`, then YAML is
  unmarshalled *into* it (`otelcol/internal/configunmarshaler/configs.go:51-53`). There is one source of defaults and it is code.
- Validation = optional `Validate() error` on any nested struct: "MUST implement confmap.Validator if any validation is
  required for that part of the configuration" (`component/config.go:9`). It is called recursively by reflection
  (`confmap.Validate(cfg)`, `otelcol/collector.go:402`).
- Tag discipline is enforced by a *test* not the compiler: `componenttest.CheckConfigStruct`
  (`component/componenttest/configtest.go:19-24`), and mdatagen emits that test into every component
  (`cmd/mdatagen/internal/templates/component_test.go.tmpl:105`).
- Conditional parameters: no union type. OAuth2 config has flat fields with prose - "Only used if GrantType is set to
  urn:ietf:params:oauth:grant-type:jwt-bearer" repeated **6 times** (`[X] extension/oauth2clientauthextension/config.go:40-74`),
  validated by an `if` (`:107`).
- Mutual exclusion is hand-written: 4 rules for `db_auth` vs `datasource`/`password`/`username`/driver
  (`[X] receiver/sqlqueryreceiver/config.go:30-50`).
- Optional sections: Go pointers were not enough (unset vs default vs explicit), so there is now
  `configoptional.Optional[T]` with None/Default/Some flavours and a magic `enabled` field
  (`config/configoptional/optional.go:18-50`, `:32`).
- Expressions / dynamic options / UI visibility: not found (searched `expression`, `options`, `visible` in
  `component/`, `confmap/`, `config/`). Only `${env:X}`/`${file:X}` providers resolved once at load (confmap providers).
  Not an editor-driven product.

**Schema**: being retrofitted, and the direction is being reversed right now.
- 24 `config.schema.yaml` and 24 `generated_config.go` in core today.
- `cmd/schemagen/README.md`: "Script is only for temporary use... Ultimately, the configuration schemas would be maintained
  manually, and the generation process would be reversed – Go config files from schemas."
- End state already visible: `config/configauth/generated_config.go` is "Code generated by mdatagen", from
  `config/configauth/config.schema.yaml`, whose field is
  `type: string` + `x-customType: go.opentelemetry.io/collector/component.ID`.
  So a **reference to another component is a plain string in the schema**, visible only through an `x-` extension that
  names a Go type; *which capability* the target must have is not in the schema.

## 4. Dependencies between components
### 4a. The pattern: typed reference value in config, resolved by capability

```go
// config/configauth/generated_config.go:10-16
type Config struct {
	AuthenticatorID component.ID `mapstructure:"authenticator,omitempty"`
	_ struct{}
}
```

Resolution = map lookup + type assertion to the *capability* interface (`config/configauth/configauth.go:29,43,56`):
`GetServerAuthenticator`, `GetHTTPClientAuthenticator`, `GetGRPCClientAuthenticator`. Errors are distinct:
`authenticator not found` / `requested authenticator is not a HTTP client authenticator` /
`...not a gRPC client...` / `...not a server...` (`:21-24`).

Capabilities are narrow interfaces, not types: `extensionauth.HTTPClient{RoundTripper(base)}`,
`GRPCClient{PerRPCCredentials()}`, `Server{Authenticate(ctx, headers)}` (`extension/extensionauth/`). One object may
implement several: the oauth2 extension implements HTTP and gRPC
(`[X] extension/oauth2clientauthextension/extension.go:97,119`). The consumer depends on "something that can decorate an
HTTP transport", never on "oauth2".

### 4b. It has been generalised into a newtype per capability
- `configstorage.ID` - `type ID component.ID` + `GetStorageClient(ctx, kind, host, ownerID, name)` and errors
  `no storage client extension found` / `requested extension is not a storage extension`
  (`config/configstorage/configstorage.go:20-38`).
- `configdbauth.ID` `[X]` - `IsEmpty()`, `GetProvider(extensions) (dbauth.Provider, error)`; errors
  "no credential provider configured", "requested credential provider is not present",
  "requested extension is not a credential provider" (`[X] config/configdbauth/configdbauth.go:40-42,63-80`).

So the field type itself says what is accepted (`DBAuth configdbauth.ID`). This is a slot, in config, with no separate
"dependencies" declaration. Two of the same kind = two fields with different names. Conditional = `omitempty` + `IsEmpty()`.

### 4c. When it is checked - the hole
| check | where | when |
|---|---|---|
| pipeline refs receiver/processor/exporter exist | `otelcol/config.go:101,108,121` | config validate |
| `service.extensions` refs exist | `otelcol/config.go:81-85` | config validate |
| pipelines connect, signals supported | `service/service.go:398-418` via `graph.Build` | `validate` (dry run) |
| **`auth.authenticator`, `storage`, `db_auth` exist and have the right capability** | inside each component | **`Start`** |

Evidence for the last row: `host.GetExtensions()` is only consulted in `Start`
(`exporter/otlpexporter/otlp.go:80`, `exporter/otlphttpexporter/otlp.go:89`, `receiver/otlpreceiver/otlp.go:119,197`), and
`Collector.DryRun` passes receivers, processors, exporters and connectors but **no `ExtensionsConfigs`/`ExtensionsFactories`**
to `service.Validate` (`otelcol/collector.go:391-418`; the fields exist, `service/service.go:76`). Conclusion from reading, not
from running: `otelcol validate` accepts a config whose authenticator id does not exist or is of the wrong capability.
All information needed for the check (typed newtype in a typed struct) is available; there is just no walker that collects references.

### 4d. Extension-to-extension
Optional interface `Dependent{ Dependencies() []component.ID }` (`extension/extensioncapabilities/interfaces.go:20-22`) ->
topological start order, reverse shutdown (`service/extensions/graph.go:28-45`, `extensions.go:42-71`), with good errors:
"unable to find extension %s on which extension %s depends", "unable to order extensions by dependencies, cycle found"
(`graph.go:45,76`). Weakness: `Dependencies()` is a method of the *built instance*, written by hand, and it can disagree with
the reference fields in config; nothing cross-checks it.

## 5. Long-lived resources
- An extension is the only shareable long-lived object. Lifecycle: extensions start before pipelines, stop after them.
- No pool sharing: `sqlqueryreceiver` builds one pool per receiver config, shared only by its own queries
  (`[X] receiver/sqlqueryreceiver/receiver.go:49-62`). Two receivers on one database = two pools. A shared "database connection"
  extension: not found (searched `sql.DB` in the checked-out `[X] extension/`: only `storage/dbstorage`, which opens its own pool to implement key-value storage, `extension.go:22,51`).
- What they share instead is a **credential provider**, and the pool stays with the consumer.
- Factory-per-signal forces a private registry: one `otlp` config used in 3 pipelines must give one server.
  `receiver/otlpreceiver/factory.go:125-131`:

  > "We maintain this map because the receiver.Factory is asked trace and metric receivers separately when it gets
  > CreateTraces() and CreateMetrics() but they must not create separate objects, they must use one otlpReceiver object
  > per configuration."

  `var receivers = sharedcomponent.NewMap[*Config, *otlpReceiver]()` - package-global mutable map keyed by *config pointer*,
  148 lines of support (`internal/sharedcomponent/sharedcomponent.go`), 4 `LoadOrStore` sites (`factory.go:45,67,89,111`).

## 6. Credentials
- Secret type: `configopaque.String` marshals to `[REDACTED]` in every text/binary form (`config/configopaque/opaque.go:15-35`).
- Transport-level credentials: the extension returns a decorated `RoundTripper`; refresh is inside `Token()` with
  an `expiryBuffer` (default 5 min) - `if o.token.Valid() && time.Until(expiry) > o.expiryBuffer`
  (`[X] extension/oauth2clientauthextension/extension.go:125-133`). The consumer never sees the token, so rotation is invisible to it.
- **Connection-level credentials** (the DB case): a separate, newer capability (`[X] extension/dbauth/dbauth.go`):

  ```go
  type Provider interface { GetCredential(ctx context.Context, req Request) (*Credential, error) }
  type Credential struct { Username *string; Secret string; NotAfter *time.Time; _ struct{} }
  type Request struct { Endpoint string; Username string; _ struct{} }
  ```

  "It must honor context cancellation and be safe for concurrent use — a connection pool may call it from many goroutines";
  `NotAfter` is "advisory only: the provider owns refresh-before-expiry". The request passes the **endpoint and username**
  because an RDS IAM token is scoped to them - i.e. a credential is not a constant, it is a function of what you connect to.
- Consumer side: `postgresCredentialConnector.Connect` asks the provider "every time a physical connection opens"
  (`[X] receiver/sqlqueryreceiver/internal/postgresql_auth.go:26-79`). Rotation needs no pool rebuild: old connections live, new ones
  use the new secret. Limit: supported "only with the 'postgres' driver" (`[X] receiver/sqlqueryreceiver/config.go:39`).
- Capability `dbauth` sits beside `extensionauth` instead of extending it, because "decorate HTTP" and "give me a password" are
  different shapes. One credential trait did not fit both.

## 7. Kinds
One small `Component` + **one factory interface per kind**: receiver, processor, exporter, connector, extension
(`component/component.go:92` ff.). All sealed by `unexportedFactoryFunc()` (`receiver/receiver.go:90,131`), so they are built only
through `NewFactory(type, default, WithTraces(fn, stability), ...)` (`:182-206`); a missing signal returns
`pipeline.ErrSignalNotSupported` (`:147-171`). This lets core add members without breaking any plugin.

| kind | extra members |
|---|---|
| receiver (source/trigger) | `CreateTraces/Metrics/Logs(…, next consumer)`; push model, the receiver calls `next` |
| processor | consumer + next; `Capabilities().MutatesData` so the engine clones only when needed (`processor/batchprocessor/batch_processor.go:167`) |
| exporter | consumer only |
| connector | signal × signal matrix |
| extension | nothing extra; capabilities by optional interface |

**Matrix cost.** The connector factory encodes from×to in method names: 9 `Create*`, 9 `*Stability()`, 9 `With*`
(`connector/connector.go:81-117,163-227,272-304`), 427 lines for one interface. The 4th signal (profiles) did not go into it: it lives in
parallel experimental modules `xreceiver`, `xprocessor`, `xconnector`, `xextension`, whose factories wrap the stable ones
(`receiver/xreceiver/receiver.go:29-40,116-125`).

**Behaviour that varies inside a kind is a helper, not a kind.**
- Poll trigger: author writes a `Scraper`; `scraperhelper.NewMetricsController(...)` owns interval, timeout, start/stop and
  returns a normal receiver (`[X] receiver/httpcheckreceiver/factory.go:44-56`; `[X] receiver/githubreceiver/factory.go:114`).
- Webhook trigger: a normal receiver that starts its own HTTP server in `Start`
  (`[X] receiver/webhookeventreceiver/receiver.go:105-154`). Each has its own port, HMAC verification and health endpoint (`:265,276`); githubreceiver
  declares the same fields again (`[X] receiver/githubreceiver/config.go`, `type WebHook struct`: path, health_path, required_headers, secret).
- Retry, queue, batch, timeout for exporters: `exporterhelper.NewTraces(..., WithRetry, WithQueue, WithTimeout)`
  (`exporter/exporterhelper/common.go:34-47`, `queue_batch.go:17`): engine behaviour as options around an author's plain push function.

Optional runtime capabilities are found by type assertion after construction: `PipelineWatcher{Ready,NotReady}`,
`ConfigSnapshotWatcher`, `ComponentStatusWatcher`, `Dependent` (`extension/extensioncapabilities/interfaces.go:20-100`; use in
`service/extensions/extensions.go:98-142`). The catalog cannot show them, since they need a live instance.

Host side is the same: "The component is expected to cast the component.Host to the interface it needs and return an
error if the type assertion fails" (`component/host.go:10-11`). Dynamic children: `receivercreator` starts receivers at runtime through
an optional host interface `GetFactory(kind, type)` (`service/hostcapabilities/interfaces.go:33`; `[X] receiver/receivercreator/runner.go:55-63`, which
itself does an unchecked `factory.(rcvr.Factory)`).

Suspending/wait, durable state, sub-workflow, AI agent, human input: not found - outside the product's scope. Persistence for queues is
via the storage extension only.

## 8. Versioning and migration
- No config version, no migrate function. Searched `migrat`, `UpgradeConfig`, `schema_version` in `component/ confmap/ otelcol/`: not found.
- Tools they use instead:
  1. **Stability per signal per component**: Undefined/Unmaintained/Deprecated/Development/Alpha/Beta/Stable, each with a log message
     (`component/component.go:98-175`), printed at start; declared in `metadata.yaml` (`stability: beta: [logs]`).
  2. **Type alias** (one) for renames (section 2).
  3. **Feature gates** generated from metadata.yaml (`cmd/mdatagen/internal/templates/feature_gates.go.tmpl`) for behaviour changes.
  4. **Deprecated keys by hand**: `deprecationWarnings []string`, a private field inside the HTTP client/server configs filled in Unmarshal and
     logged later (`config/confighttp/client.go:31-33,88`, `server.go:40-42,167`).
- Works because config is a file in the user's Git; not an answer for stored workflows.
- **Go API** evolution is where they are strong: sealed factories, functional options, and `_ struct{} // prevent unkeyed literal
  initialization` in every public struct (e.g. `config/configauth/generated_config.go:14-15`, `[X] extension/dbauth/dbauth.go`).

## 9. Registry and catalog
- No init-time magic. `ocb` (cmd/builder) reads a YAML manifest of Go modules and generates `components.go` with explicit
  `NewFactory()` lists (`cmd/builder/README.md`; result: `cmd/otelcorecol/components.go`, "DO NOT EDIT").
  The contrib distribution manifest has 267 `gomod:` lines (`[X] cmd/otelcontribcol/builder-config.yaml`).
- The registry is a plain `map[Type]Factory` built by `MakeFactoryMap` and passed as a value (`otelcol/factories.go:55-79`), not a global.
- Catalog = `metadata.yaml` per component: name, type, class, stability, distributions, codeowners, telemetry; generates code, README header, and tests.
- Every component is a Go module (85 `go.mod` in core alone): isolation of dependencies, at the cost of ~75 `replaces` lines in the core
  builder config.

## 10. Testing
- Generated: `component_test.go.tmpl` emits config-struct check (`:105`) and a lifecycle test per component (`:229,358,470,574,651,689`) - create, start with
  a no-op host (`{{ .Tests.Host }}`, `:232,692`), shutdown - extensions twice, to prove restart works (`:689-699`) - with zero author code.
- `receivertest.CheckConsumeContract` (`receiver/receivertest/contract_checker.go:74`): behavioural contract test. The author supplies a
  `Generator`; the harness makes the next consumer fail randomly (non-permanent/permanent) (`:280-299`) and checks that no data is lost or
  duplicated against the declared contract. Strongest contract test of the five products.
- Fakes: `componenttest` (nop host, nop telemetry), and a test module next to each capability interface: `extension/extensionauth/extensionauthtest/{nop_client,nop_server,err}.go`.

## 11. Scars
1. **Reference holes**: section 4c - typed refs, untyped discovery, checked only at `Start`.
2. **Factory per signal -> global map keyed by config pointer**: section 5.
3. **Decoded config is mutable and shared**: reload diff has to hash the *raw* config because decoded values "are handed to live components and may be
   mutated in place" (`otelcol/config_diff.go:19-21`).
4. **n×m connector factory** and 4 shadow `x*` modules (section 7).
5. **Schema second**: temporary struct->schema generator, now being reversed (section 3).
6. `Config any`: downcast in every constructor; "any" also hides mistakes until run time.
7. `Start(ctx)` semantics: "as of today, the context passed to Start() lives for the entire lifetime" (`component/component.go:40`) - contract described
   as provisional in a stable API.
8. Public API leaks: `GetExporters()` host interface deprecated since v0.121.0 and still present (`service/hostcapabilities/interfaces.go:25-27`);
   "This is a dangerous 'bare' function value, should define an interface" (`otelcol/collector.go:57`); decompression "(hopefully temporary) hack"
   (`config/confighttp/compression.go:171`).
9. 32 TODO/FIXME/HACK and 20 `// Deprecated` in core non-test Go files of the sparse checkout - low for its size.

## 12. For Nebula
Steal:
1. **Capability-typed reference as the field type** (`configdbauth.ID`, `configstorage.ID`): the consumer names the capability, the user picks any
   component that has it (`config/configstorage/configstorage.go:25-38`).
2. **`GetCredential(ctx, {endpoint, username})` called per physical connection**; provider owns refresh, `NotAfter` advisory (`[X] extension/dbauth/dbauth.go`).
3. **Sealed per-kind factory + options**, so the engine can add members without breaking plugins (`receiver/receiver.go:90,182-206`).
4. **Kind = small; behaviours = helpers** (`scraperhelper`, `exporterhelper`).
5. **Generated lifecycle tests and a loss/duplication contract test** (`receiver/receivertest/contract_checker.go:74`).

Do not copy:
1. Resolving references inside `Start` with no pre-check, though the types already say what is needed (section 4c).
2. A dimension of the problem (signal) in method names (`connector/connector.go:81-117`).
3. One factory call per use of the same config, then global dedupe (`receiver/otlpreceiver/factory.go:125-131`).
4. Optional capabilities detectable only on a live instance (`service/extensions/graph.go:41`): catalog and validator cannot see them.
5. Schema added after the fact, by a tool described as temporary (`cmd/schemagen/README.md`).

Sparse checkout of contrib covered: extension/{oauth2client,basicauth,bearertokenauth,sigv4}authextension, extension/{storage,dbauth},
extension/awsrdsiamauthextension, config/configdbauth, receiver/{sqlquery,webhookevent,github,awss3,receivercreator,httpcheck},
internal/sqlquery, exporter/{prometheusremotewrite,sql}exporter, processor/transformprocessor, cmd/otelcontribcol. "Not found" statements about contrib
apply to that subset only.
