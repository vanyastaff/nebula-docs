# Terraform plugin framework (Go) + terraform-provider-aws

Repos read (never built or run):
- `[F]` `hashicorp/terraform-plugin-framework` @ `d78ffcd52a03842f2901157d494a8f7c6b22d64a` (2026-12-07), full checkout
- `[A]` `hashicorp/terraform-provider-aws` @ `1666bf4cdcd065b8665545eba88ac5e5511f3a39`, sparse: `internal/{framework,conns,provider}`,
  `internal/service/{s3,secretsmanager,sqs,lambda}`

Unlabelled paths are `[F]`. Terraform core itself was not cloned: anything about core behaviour is either quoted from framework
comments or marked UNVERIFIED.

Product shape: a provider is one binary holding many component kinds; core drives them over RPC. State is durable and
outlives plugin versions, so this is the best evidence of the five on **state/config upgrades** and on **"value not known yet"**.

---

## 1. Unit of authoring

A kind = one small interface; the author writes a struct + a model struct + a `Schema()` method that returns data.

`resource/resource.go:28-57`: `Metadata, Schema, Create, Read, Update, Delete`, all with the shape
`(ctx, XRequest, *XResponse)` and no return value.

Small real resource, 236 lines: `[A] internal/service/lambda/function_recursion_config.go`. **Two attributes** cost: schema 20 lines,
Create 38, Read 29, Update 40, Delete 26, Import 3, finder 23, model 5. `if resp.Diagnostics.HasError() { return }` is repeated
after nearly every step.

Action, 222 lines, one method: `[A] internal/service/lambda/invoke_action.go` (`Schema`, `Invoke`, model).
Ephemeral (a short-lived secret), 109 lines: `[A] internal/service/secretsmanager/secret_version_ephemeral.go` (`Schema`, `Open`, model).
Large: `[A] internal/service/s3/bucket_lifecycle_configuration.go` 1,319 lines + migration 583 lines.

Every AWS component embeds a generic base to shed boilerplate:

```go
type functionRecursionConfigResource struct {
	framework.ResourceWithModel[functionRecursionConfigResourceModel]
}
```
`ResourceWithModel[T]` = `ResourceWithConfigure` + `withNoOpUpdate[T]` + `withModel[T]` (`[A] internal/framework/resource_with_model.go:18-23`).
Other mix-ins: `WithNoUpdate`, `WithImportByID`, `WithImportByIdentity`, `WithTimeouts`, `WithList`, `withRegion`… ~30 files in `[A] internal/framework/`.
The framework gives a bare contract; **the biggest consumer had to write a second framework on top**.

## 2. Identity

- Type name = a string set in `Metadata` (`resource/resource.go:29-31`, e.g. `examplecloud_thing`). Provider prefix is a convention; `ProviderTypeName`
  is offered to build it (`provider/provider.go:27-33`).
- Uniqueness checked at load, per kind: "Duplicate Resource Type Defined", "Duplicate Data Source Type Defined", "Duplicate Action Defined",
  "Duplicate Ephemeral Resource Type Defined"… (`internal/fwserver/server.go:358,632,687`, `server_actions.go:83`, `server_ephemeralresources.go:84`).
  Namespaces are separate per kind: the same name can be a resource and a list resource (that is on purpose, section 7).
- Rename: `ResourceWithMoveState` - "A `moved` configuration block that changes the resource type"; "explicitly opt-in" because
  "state data operations can cause data loss" (`resource/resource.go:134-159`). The *target* declares which sources it accepts.
- Instance identity separate from state: `ResourceWithIdentity.IdentitySchema`, its own versioned schema (`resource/resource.go:203-238`).

## 3. Parameters

Two truths, checked against each other:
1. `Schema()` returns a value: `schema.StringAttribute{Required, Optional, Computed, Sensitive, WriteOnly, Validators, PlanModifiers, Default,
   CustomType, DeprecationMessage, Description}` (`resource/schema/string_attribute.go:40-164`).
2. A model struct with `tfsdk:"..."` tags and three-valued types `types.String`.

**Sync is by exact 1:1 reflection, at run time** (`internal/reflect/struct.go:22-30,88-113`):

> "Every property must be tagged, and every property must be present in the type of `object`, and all the attributes in the type of `object`
> must have a corresponding property... This is to catch typos and other mistakes early."

Failure: `mismatch between struct and object: Struct defines fields not found in object: …. Object defines fields not found in struct: …` (`:113`).
It is a run-time error on the first `Plan.Get(ctx, &model)`, in the user's hands. So AWS turned it into a unit test over all components: `ResourceWithModel[T].ValidateModel`
sets a null `T` into the schema (`[A] internal/framework/resource_with_model.go:26-51`), called from
`[A] internal/provider/framework/provider_test.go:305-328`, with one named exemption: "Hacky yukkery caused by attribute of type map[string]Object"
(`:320`). **That test exists only because `T` was made a type parameter of the base struct**: from a plain `Resource` nobody can learn the model type.

**Three-valued values.** `Null / Unknown / Known` (`attr/value_state.go:9-18`), carried by every value (`types/basetypes/string_value.go:90-93`).
Unknown = "known after apply". Reading an unknown into a plain Go type is a hard error: "Received unknown value, however the target type cannot handle
unknown values. Use the corresponding `types` package type" (`internal/reflect/into.go:116-124`). The provider can therefore validate and plan before upstream outputs exist,
and the type system forces the author to think about it. Cost: `.ValueString()`, `.IsNull()`, `.IsUnknown()` everywhere, and plan noise:
any computed attribute that is null in config is marked unknown on update (`internal/fwserver/server_planresourcechange.go:250-252,414-540`), so authors add
`UseStateForUnknown()` by hand. 33 uses of `RequiresReplace`/`UseStateForUnknown` in four AWS services alone.

Validation layers: attribute validators -> `ConfigValidators()` (declarative list, documentable) -> `ValidateConfig()` (imperative). The comments say the
imperative form's documentation "must be manually added" (`resource/resource.go:75-88,188-200`).

Conditional visibility, dynamic option lists: not found (CLI product; searched `visible`, `options` in `resource/schema`).
Expressions are evaluated by core before the call; provider sees values only (UNVERIFIED beyond `Config` type `tfsdk.Config`).

## 4. Dependencies

- Component -> provider: **`ProviderData any`** (`resource/configure.go:14-24`). Provider's `Configure` puts anything into
  `ResourceData any`, `DataSourceData any`, `EphemeralResourceData any`, `ActionData any`, `ListResourceData any`, `StateStoreData any`
  (`provider/configure.go:53-86`) - **six `any` fields, one per kind**, for what in AWS is always the same `*conns.AWSClient`.
- Each component downcasts. AWS does it once in the base and **ignores failure silently** (`[A] internal/framework/resource_with_configure.go:25-29`):
  ```go
  if v, ok := request.ProviderData.(*conns.AWSClient); ok { r.meta = v }
  ```
  A wrong type gives a nil client and a panic later, not an error here.
- `Configure` runs for every RPC (`resource/resource.go:70-73`; call before Create `internal/fwserver/server_createresource.go:67-86`), on a fresh instance. The instance is stateless
  per call; long-lived things live only in the provider data.
- Component -> other component: through expressions on *attribute values*, not declared. No reference kind in the schema: the attribute types are bool, dynamic, float32/64,
  int32/64, list, map, number, object, set, string and nested variants (`resource/schema/*_attribute.go`). `secret_id` is just `schema.StringAttribute{Required: true}`
  (`[A] internal/service/secretsmanager/secret_version_ephemeral.go`, Schema). A wrong ARN type is found by the remote API.
- Two of the same dependency (two AWS accounts) = two provider configurations chosen in the user's config (aliases; mentioned in `provider/provider.go:113`). Component code sees one.

## 5. Long-lived resources

- One provider instance = the shared runtime object. AWS keeps `clients map[region]map[service]any` behind one lock, created lazily and cached only when the call has no custom
  options (`[A] internal/conns/awsclient.go:36-45,487-540`). `any` + type assertion again; the mismatch is an error there (`:505`).
- Region override per component: `resource.region` attribute is **injected by a wrapper**, and the client cache is keyed by region; authors get it by writing one annotation (section 9).
- Invalidation/rotation: not found - a run is short, so credentials are refreshed by the SDK and the process ends. Not transferable to a long-running engine.

## 6. Credentials and secrets

- `Sensitive bool` = masks output, still stored in state. `WriteOnly bool` = "Terraform will not store this attribute value in the plan or state artifacts"
  (`resource/schema/string_attribute.go:69,156-164`), enforced after the author's code: the framework nulls write-only attributes in every response, also in state upgrades
  (`internal/fwserver/server_upgraderesourcestate.go:229,257`; `write_only_nullification.go`).
- The price: since the engine keeps nothing, it cannot see a change. AWS adds a companion counter: `secret_string_wo` + `secret_string_wo_version`, each `RequiredWith` the other
  (`[A] internal/service/secretsmanager/secret_version.go:90-101`), plus a computed `has_secret_string_wo` (`:63`).
- **Ephemeral resource** = a value with a lease: `Open` -> `Result` (never in state), `Private` (opaque bytes given back later), `RenewAt time.Time`
  (`ephemeral/open.go:48-65`); optional `Renew`, `Close` (`ephemeral/ephemeral_resource.go:44-63`). "Renew cannot return new result data… only appropriate for remote objects like
  HashiCorp Vault leases, which can be renewed without changing their data" (`:50-52`). That is the honest limit: *renew* and *rotate* are different operations, and only the first is modelled.

## 7. Kinds: one interface per kind, optional interfaces per capability

| kind | required methods | optional interfaces |
|---|---|---|
| Resource (`resource/resource.go`) | 6 | Configure, ConfigValidators, ValidateConfig, ImportState, ModifyPlan, MoveState, UpgradeState, Identity, UpgradeIdentity |
| DataSource | 3 (Read) | Configure, ConfigValidators, ValidateConfig |
| Ephemeral | 3 (Open) | Renew, Close, Configure, ConfigValidators, ValidateConfig |
| Action (`action/action.go:8`) | 3 (Invoke + `SendProgress`) | Configure, ModifyPlan, ConfigValidators, ValidateConfig |
| Function (`function/function.go:14`) | 3 (Definition, Run) | - |
| ListResource (`list/list_resource.go:27`) | 3 | Configure, validators, RawV5/V6Schemas |
| StateStore (`statestore/statestore.go:12`) | 9 | Configure, validators |

New kinds arrive as optional interfaces on the provider: `ProviderWithEphemeralResources` (Terraform 1.10), `…WithActions` (1.14), `…WithListResources`, `…WithStateStores`
(`provider/provider.go:96,128,143,173`). **Seven kinds were added/kept over years without breaking `Provider`** - strongest evidence for "narrow core + sub-interface".

**What the separation costs.** Every kind has its own schema package, near-copies of each other (non-test lines):

| package | lines | | package | lines |
|---|---|---|---|---|
| resource/schema | 6,058 | | action/schema | 4,582 |
| datasource/schema | 4,775 | | list/schema | 3,837 |
| ephemeral/schema | 4,757 | | statestore/schema | 3,477 |
| provider/schema | 4,672 | | metaschema + identityschema | 3,614 |

`string_attribute.go` exists **9 times**. Benefit: a data source attribute has no `Default`, an action attribute no `Computed`: illegal combinations do not compile. Server side is 57 files in
`internal/fwserver` (13,722 lines), repeating the same detect-Configure / call / check pattern per RPC. This is a Go tax (no associated types), not a law of the design.

**Name collisions are an API decision.** `ListResource` is meant to be implemented by the same struct as `Resource`, so its methods are named `ListResourceConfigSchema`,
`ListResourceConfigValidators`, `ValidateListResourceConfig` (`list/list_resource.go:39,93,109`), and it reuses `resource.ConfigureRequest` (`:76`). AWS then writes
`type directoryBucketListResource struct { directoryBucketResource; framework.WithList }` (`[A] internal/service/s3/directory_bucket_list.go:30-33`). By contrast `Resource`, `DataSource`, `Ephemeral`, `Action`
all have a method `Schema` with different argument types, so one Go struct can never be two of them, even when they share config and client.

**Capability by type assertion breaks under wrapping.** AWS wraps every component for cross-cutting work (region, tags, identity): 1,085 lines, `[A] internal/provider/framework/wrap.go`.
A wrapper must implement *all* optional interfaces, so to the framework every resource now "has" every capability:
- it must re-create the framework's own "not supported" error by hand: `"Resource Import Not Implemented"` (`:701-704`);
- `UpgradeState` returns `nil` when the inner has none (`:753-768`), so the framework says "This resource was implemented **with** an UpgradeState() method"
  (`internal/fwserver/server_upgraderesourcestate.go:159`) about a resource that has none;
- where presence itself matters (identity), they need a second wrapper type `wrappedResourceWithIdentity` (`:789-797`).
A declared capability set (data) would survive wrapping; a type-assertion does not.

Long-running/suspend: not found as a kind. Closest: `Deferred{Reason}` ("Absent Prerequisite", "Resource Config Unknown"), "currently experimental" (`resource/deferred.go:7-29`), and per-operation timeouts (AWS `WithTimeouts`).
Streaming: `List` returns `iter.Seq[ListResult]` (`list/list_resource.go:160`).

## 8. Versioning and migration (the reference implementation)

Contract:
- Schema carries `Version int64`; "Versioning is only required if there is a breaking change involving existing state data" (`resource/schema/schema.go:62-72`). Default 0.
- `UpgradeState(ctx) map[int64]StateUpgrader`: "Only the specified state upgrader for the prior state version is called, **rather than each version in between**, so it must encapsulate all logic to convert the prior
  state to the current schema version" (`resource/resource.go:176-185`).
- `StateUpgrader{ PriorSchema *schema.Schema; StateUpgrader func(...) }` (`resource/state_upgrader.go:16-39`). With `PriorSchema` the old state is typed; without it you get `RawState` JSON.
- Engine calls it automatically on read when versions differ. Same version = the engine does its own pass-through and **ignores attributes unknown to the schema** (`IgnoreUndefinedAttributes: true`,
  `internal/fwserver/server_upgraderesourcestate.go:57-66,85-115`): dropping an optional field needs no version bump.
- Missing upgrader for a version -> clear error (`:136,159`). Empty result -> "Missing Upgraded Resource State… Preventing the unexpected loss of resource state data" (`:248-252`). No data is copied automatically
  (`resource/upgrade_state.go:57,72`).

Why direct-to-latest and not a chain: it removes "all intermediate steps must stay correct forever", but N versions mean N upgraders that must *all* be edited on each new version (v0->vN, v1->vN…).

Real cost, `[A] internal/service/s3/bucket_lifecycle_configuration_migrate_v0.go`: **583 lines for one step** 0 -> 1, whose content is `Int64 -> Int32`, `string -> int64`, date normalisation. It has a full copy of the old schema
(~170 lines, `:27-195`), a copy of every nested model (`…ModelV0`), and one converter function per nested block. One type is even marked "Identical to lifecycleRuleAndOperatorModel" and still copied.
Tests: `…_migrate_v0_test.go` 2,822 lines. Caller: `bucket_lifecycle_configuration.go:653-662`.

Frequency: in 4 services, 4 components have a state upgrader (lifecycle, lambda invocation, provisioned concurrency, secret rotation), out of 51 resources found by annotation. No component there has more than one version step. The three SDKv2 ones are 60-81 lines each.
So migrations are **rare but heavy when nested**; most evolution goes through optional + deprecated attributes (`DeprecationMessage`, `string_attribute.go:117`).

Upgraders carry a known hole: declaring one for the *current* version is accepted and never called; "the framework can introduce a unit test helper" is a TODO (`server_upgraderesourcestate.go:78-82`).

## 9. Registry and catalog

- Provider returns lists of constructors: `Resources(ctx) []func() resource.Resource` (`provider/provider.go:60-66`). To learn a name or schema the framework must construct an instance and call `Metadata`/`Schema`.
  Names, schemas and constructors are cached per kind with 2 mutexes each in `internal/fwserver/server.go:75-160`.
- AWS replaces hand lists by comment annotations + codegen: `// @FrameworkResource("aws_s3_bucket_lifecycle_configuration", name="Bucket Lifecycle Configuration")`, `// @IdentityAttribute("bucket")`
  -> `service_package_gen.go` with `{Factory, TypeName, Name, Region, Tags, Identity, Import}` (`[A] internal/service/s3/service_package_gen.go:24-110`). Behaviour (tags, region, identity) is data in the spec, applied by interceptors.
  The wrapper then answers `Metadata` from the spec, and the base's own `Metadata` is `panic("not implemented")` (`[A] internal/framework/resource_with_configure.go:18-22`): a *required* trait method nobody may implement.
- Catalog for docs/tools: `GetProviderSchema` RPC returns all schemas; needs no configuration.

## 10. Testing

- Acceptance tests against the real cloud with a separate module (`terraform-plugin-testing`: `resource.ParallelTest`, `plancheck`), e.g. `[A] internal/service/lambda/function_recursion_config_test.go:15-17`. Contract checks (empty plan after apply, import = state) are test steps.
- Cheap whole-provider unit test: iterate all components, check names, schemas, model/schema match (`[A] internal/provider/framework/provider_test.go:40-50,114-328`).
- State upgrade tests from raw JSON of the old version.

## 11. Scars

1. **Schema and model twice**, matched by reflection at run time (section 3); AWS's test plus an exemption.
2. **`ProviderData any` ×6** and silent downcast (section 4).
3. **Capabilities by type assertion** masked by wrappers (section 7).
4. **9 copies of the attribute types** (section 7).
5. `(ctx, Request, *Response)` with out-parameters: "forgot to set the state" is a legal program, so the framework checks after the call: "Missing Resource State After Create… may have been successfully created, but Terraform is not tracking it"
   (`internal/fwserver/server_createresource.go:134-147`). A return type `Result<State>` would make it impossible.
6. Create error after a successful remote call: author must save partial state by hand before returning the error; no `effect done` notion in the contract. UNVERIFIED how often it is missed.
7. Two generations live side by side in one binary: AWS muxes SDKv2 and framework (`[A] internal/provider/factory.go:22-47`); in the 4 services: 42 SDKv2 vs 9 framework resources, years after the new contract. The provider schema has to be duplicated:
   "This schema must match exactly the Terraform Protocol v5 (Terraform Plugin SDK v2) provider's schema" (`[A] internal/provider/framework/provider.go`, `Schema`). New contracts are adopted for new components only.
8. Protocol types leak: `RawState *tfprotov6.RawState`, `DynamicValue *tfprotov6.DynamicValue` with TODOs to remove (`resource/upgrade_state.go:28-30,59-62`).
9. Semantics mismatch null vs empty: `autoflex:",legacy"` tags to keep SDKv2 behaviour (`[A] internal/service/s3/bucket_lifecycle_configuration.go:770-773,809,980-989`). Auto-mapping library for models <-> SDK structs: 7,759 lines (`[A] internal/framework/flex`).
10. 21 TODO/FIXME in `[F]` non-test code, 7 of them "Clean up this abstraction back into an internal … method".

## 12. For Nebula

Steal:
1. Versioned schema + `map[version]upgrader` with a typed prior schema, called by the engine on load, with data-loss guards (`resource/resource.go:173-185`, `server_upgraderesourcestate.go:248`).
2. Null / Unknown / Known distinction at validation time, so that a config with not-yet-computed expressions can be validated without lying (`attr/value_state.go:9-18`).
3. Narrow required core per kind + optional capability; new kinds without breaking old ones (`provider/provider.go:81-180`).
4. Write-only parameters enforced by the engine, after the author's code (`resource/schema/string_attribute.go:156-164`).
5. A lease shape for short-lived values: `Open -> {Result, Private, RenewAt}`, `Renew`, `Close` (`ephemeral/open.go:48-65`).

Do not copy:
1. Schema and typed model written separately and compared at run time (`internal/reflect/struct.go:88-113`). In Rust a derive can make this impossible.
2. `any` for provider data (`provider/configure.go:53-86`).
3. Capability detection only by down-casting; it must be data too (`[A] wrap.go:701-797`).
4. Out-parameter responses (`server_createresource.go:134-147`).
5. Full copies of old schemas as the only comfortable way to migrate (`[A] bucket_lifecycle_configuration_migrate_v0.go`).
