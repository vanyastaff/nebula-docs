# Dagster — Pythonic resources (nested typed dependencies) and the newer Components framework

Source: `dagster-io/dagster` @ `23a6e44cd7c661708ba69044b86fc8af59edff3a` (2026-12-23). Paths repo-relative; shorthands:
**res** = `python_modules/dagster/dagster/_config/pythonic_config/resource.py`, **cfg** = `…/pythonic_config/config.py`,
**typ** = `…/pythonic_config/typing_utils.py`, **conv** = `…/pythonic_config/conversion_utils.py`,
**C/** = `python_modules/dagster/dagster/components/`, **L/** = `python_modules/libraries/`.

Two generations of contract coexist, and a third wrapper on top:
1. legacy `@resource(config_schema=…)` + `required_resource_keys={"x"}` + `context.resources.x`;
2. `ConfigurableResource` (Pydantic class, param annotation = dependency);
3. `Component` (YAML `type:` + `attributes:`; class generates definitions of kinds 1–2).
The three layers are the best evidence here: each layer re-declares what the one below already had.

## 1. Unit of authoring
- Action: decorated function; config and resources are recognised **by annotation**: `def my_asset(config: MyCfg, db: DatabaseResource)` (cfg:166-182; `_core/definitions/resource_annotation.py:12-49`).
- Smallest resource: `SlackResource` = one field + `get_client()`; ~18 lines without docstring (`L/dagster-slack/dagster_slack/resources.py:7-53`), followed by a legacy twin `slack_resource` in the same file (:56-).
- Realistic big: `SnowflakeResource`, 24 `Field(...)` declarations, class spans lines 55-869 in an 1183-line file, plus legacy twin (:1066-1111) plus a component that copies its fields (see §11).
- Component: subclass `Component, Resolvable, Model` + `build_defs(context) -> Definitions` (C/component/component.py:140-160, 296-297). Real: `FivetranAccountComponent` 307-line file (`L/dagster-fivetran/.../workspace_component/component.py:84-307`), `S3ResourceComponent` 20 lines (`L/dagster-aws/dagster_aws/components/s3.py:9-31`).

## 2. Identity
- Resource: **no identity of its own**; the name is the dict key in `Definitions(resources={"writer": WriterResource(...)})` (res:619-622) and must equal the *parameter name* in the asset: resource keys are `{arg.name for arg in get_resource_args(fn)}` (C/lib/executable_component/function_component.py:78-80; same mapping `_core/definitions/op_invocation.py:178`).
- Component type: Python import path in YAML (`type: dagster_fivetran.FivetranAccountComponent`), parsed to `EnvRegistryKey(namespace, name)` and imported (C/core/decl.py:128-140). No version, no id independent of the module path.
- Rename: only alias = defining module when a class is re-exported (C/core/snapshot.py:50-59: `aliases.append(EnvRegistryKey(namespace=obj.__module__, …))`). No rename map found (grep `migrat|upgrade` in `components/` and `dagster_dg_cli/cli`: only an unrelated comment).
- Duplicate detection for state keys: warning only (C/core/component_tree_state.py:122-135).

## 3. Parameters
- Pydantic annotations are *re-compiled* into Dagster's own older config system: `infer_schema_from_config_class` → `Shape/Selector/Array/Noneable/StringSource` (conv:92-354). Two type systems with lossy mapping: discriminated union must be translated both ways, `{"pet_type":"cat","meows":1}` ⇄ `{"cat":{"meows":1}}` (cfg:207-227, 334-347; conv:233-315).
- Deferred values: `EnvVar(str)` — a *string subclass* whose `__str__` raises: "Raises an exception of the EnvVar value is directly accessed" (`_config/field_utils.py:526-555`), serialized as `{"env": NAME}` (:565-569). Because Pydantic 2 casts it to a plain str, a post-init pass re-inserts the objects into `__dict__` (cfg:131-152, 267). For bool/float no such type: only `StringSource/IntSource/BoolSource` ("no FloatSource, so we just return float", conv:185).
- Components: every field is widened to accept a template: "make all fields injectable: `if field_type != str: field_type = field_type | str`" (C/resolved/base.py:275-277). Jinja `NativeTemplate` then returns arbitrary Python objects (C/resolved/context.py:146-174). `resolve_value(as_type=…)` is "purely for type hinting and does not impact runtime behavior" (:189-197).
- Consequence for the UI: the form layer must undo this. `split_form_schema` strips `ui:*`, the sentinel `"__DAGSTER_UNSET_DEFAULT__"`, null variants, and "Jinja escape-hatch variants" by guessing that a bare `{"type":"string"}` in an `anyOf` is the template arm (C/resolved/form_schema.py:1-18, 167-192). A real `int | str` field therefore loses its string arm in the form.
- Per-field custom resolution: `Annotated[T, Resolver(fn, model_field_type=…)]` separates *stored type* from *runtime type* (C/resolved/model.py:89-150; e.g. `Callable` stored as `str | ByName | ById`, Fivetran :115-121).
- Form hints: `ComponentFormConfig(label, hidden, placeholder, multiline, widget, advanced, id_source)`; widgets: cron, date, secret (C/resolved/form_config.py:17-28, 50-136). Conditional visibility and dynamic options: **not found** (grep `dynamic_options|options_fn|ui:enum|visible`).

## 4. Dependencies = typed field (key evidence)
**Resource → resource**
```python
class S3Resource(dg.ConfigurableResource):
    aws_credentials: AWSCredentialsResource      # typed field = dependency
    bucket_name: str
```
(`dagster_tests/core_tests/resource_tests/pythonic_resources/test_nesting.py:91-93`). A field is a dependency if its annotation is a resource class, or `ResourceDependency[T]` for non-resource values (res:835-855). `Optional` is supported by special case (res:842-847); lists of resources or unions of resource classes are not recognised by that function, so they fall through as plain config.
Such fields are excluded from the config schema (cfg:438-442) and separated at construction (res:219-235). So one class yields two disjoint sets: data fields and dependency fields. That is a clean split driven by type alone.

**How the reference is stored: it is not.** Definitions are Python code; the child is a live object captured in the parent. Identity is recovered later *by object identity*:
```python
matches = [key for key, resource_def in resource_defs.items() if resource_def is partial_def]
```
(res:1007-1018). Same `is` scan to draw the edge in UI, where a child not registered at top level is shown as `ANONYMOUS` with only its class name (`_core/remote_representation/external_data.py:204-212, 1361-1395`). "resource resolution depends on always resolving to the same ResourceDefinition instance" is enforced with `@cached_method` (res:294, 746).

**Two resolution modes with different semantics** (res:346-379):
- *partial* child (`configure_at_launch()`): looked up in the shared, already initialised resources → one shared instance; it must also be registered top level, else "Any partially configured, nested resources must be provided as a top level resource" (res:1031-1035).
- *fully configured* child: its `resource_fn` is called again for **each parent** inside the parent's own `ExitStack` (res:367-379). So an AWS client used by `s3` and `ec2` is set up and torn down twice even though the author passed the same object (test_nesting.py:86-121 passes one object to two parents; asserts values, not instance count). Sharing depends on whether config was complete, which nobody sees at the call site. (Derived from code; no test on instance count found.)

**Validation.** Requirements are a typed list of objects with `is_satisfied/ensure_satisfied`, evaluated when definitions are bound, before any run; error lists the keys that would fit (`_core/definitions/resource_requirement.py:15-87`). But for asset params the check is **key only**: `OpDefinitionResourceRequirement` inherits `expected_type = ResourceDefinition` (:16-20, 62, 89-95), and the executor passes whatever sits under the key (`_core/execution/plan/compute_generator.py:101-114`). `def a(db: SnowflakeResource)` bound to `{"db": SlackResource()}` is not rejected by these paths (searched `isinstance|expected_type` in compute_generator, op_invocation, op_decorator: no check). The type in the signature is documentation.
Reverse mistake is caught: annotating with a factory whose product type differs raises a long guided error (res:951-990).

**Component → component (connection)**. The connection slot is `Annotated[SQLClient, Resolver(lambda ctx, value: value, model_field_type=str)]` (C/lib/sql_component/sql_component.py:31-37). In the document it is a **template string that executes code**:
```yaml
credentials: "{{ context.load_component('shared/aws_credentials') }}"
```
(`docs/docs/integrations/libraries/aws/component.md:84`). Nothing in the JSON schema says this string is a reference or to which type; the UI sees a text box. The edge is recorded only as a side effect when the template runs: `load_component` calls `mark_component_load_dependency(from, to)` (C/core/context.py:182-201), which then does give correct cascading invalidation (C/core/component_tree_state.py:68-105). Reference target = relative file path; moving a folder breaks it. `expected_type` is optional and unused in the template form (component_tree.py:473-497).

**Conditional / auth choice.** No slot-level condition. Snowflake: `password`, `private_key`, `private_key_path`, `authenticator` as optional strings and a validator that counts them (`L/dagster-snowflake/dagster_snowflake/resources.py:304-326`).
**Two of the same kind**: two params/fields with different names, fine.

## 5. Long-lived resources
- Contract: `setup_for_execution` / `teardown_after_execution` / or one context manager `yield_for_execution` (res:448-476); async CM allowed only with an event loop in context, otherwise an error (res:410-429). Overriding `yield_for_execution` silently drops the other two unless called manually (res:469-470).
- Scope = one run/step process: resources are initialised in topological order by level, torn down in reverse, and init failure is an event (`_core/execution/resources_init.py:152-185, 246-283`). With `step_handle_for_single_step_plans` each step re-initialises (:235-242). No cross-run pool found.
- Config/runtime split is explicit: instances are frozen Pydantic; mutation raises "consider building a separate, stateful client class, and provide a method on the resource to construct and return the stateful client" (cfg:91-99). In practice authors hand out a connection per call: `with snowflake.get_connection()` (resources.py:525-585) — and that generator has no `try/finally` (`yield conn; …; conn.close()`), so a failing body skips close, while the newer `create_snowpark_session` in the same class does it right (:622-625).
- `create_resource() -> TResValue` lets a config class yield a different runtime type (res:306-312); then the *user* must write `ResourceParam[Database]` instead of the class (res:199-209): the split leaks into call sites.
- Rotation: `EnvVar` re-read on each init; no invalidation hook (grep `rotate|invalidat` in pythonic_config: none).

## 6. Credentials
- No credential concept. A credential is a string field on the resource, usually `EnvVar`. Secrets are plain `str`: `password: str | None` (snowflake resources.py:106), `aws_secret_access_key: str | None` (`L/dagster-aws/dagster_aws/components/credentials.py:29-31`).
- An opt-in masking flag `json_schema_extra={"dagster__is_secret": True}` exists (conv:142-153) with **one** use across all libraries (`L/dagster-tableau/dagster_tableau/resources.py:577`).
- Refresh is hand-written per client (`L/dagster-airbyte/dagster_airbyte/legacy_resources.py:680-766`). No test/verify method in the contract.
- Shared auth in Components had to become a fake component: `Boto3CredentialsComponent.build_defs` returns an empty `Definitions()` (`L/dagster-aws/.../credentials.py:17-57`); same for `SnowflakeConnectionComponentBase` (`…/sql_component/component.py:34-35`). One base for everything means some kinds must implement a method that has no meaning for them.

## 7. Kinds of nodes
No single base; a family of decorators/classes, each with its own definition class:
| kind | form | extra members vs plain op/asset |
|---|---|---|
| action | `@op`, `@asset`, `@multi_asset`, `@asset_check` | typed outputs, `can_subset`, partitions |
| poll trigger | `@sensor(minimum_interval_seconds, default_status, target/job/jobs/asset_selection)` fn returns `RunRequest|SkipReason|SensorResult`; string cursor via `context.update_cursor` (`decorators/sensor_decorator.py:39-71`, `sensor_definition.py:378-398`) | cursor, interval, dedup `run_key`; does not carry data items, only run requests |
| special sensors | asset 246, multi-asset 1351, run-status 1232, automation-condition 350 lines (wc of `_core/definitions/*sensor*.py`) | each re-implements arg handling and cursor |
| schedule | `@schedule` | cron |
| webhook, realtime stream, human wait, AI agent | not found as author contracts | — |
| branch/loop | optional outputs, dynamic outputs, `@graph` | composition not nodes |
| generated nodes | `StateBackedComponent`: `write_state_to_path` + `build_defs_from_state` (C/component/state_backed_component.py:38-111, 228-252) | separates "fetch external metadata" from "build nodes" so load is offline and deterministic |
- `ComponentTypeSpec.produces` must be *declared* by hand "because a component's definitions are only known once it is instantiated with config" (component.py:49-54): a price of a factory-shaped contract. The catalog cannot tell trigger from action without the author's claim.

## 8. Versioning and migration
- None for config or components: no version field, no migration function (search in §2). `component.yaml` → `defs.yaml` rename handled by a "backcompat" loader branch (C/core/decl.py:442, 494-513).
- Framework-level deprecations are done with wrapper objects that warn on access: `DeprecatedScope` (C/resolved/scopes.py:142-180) and `@deprecated(breaking_version="2.0")` (res:381-387): cheap and precise.
- App-managed components (UI edited) store `component_type` + raw YAML string verbatim, keyed by generated id, content-versioned by uuid, "last-writer-wins" (C/component/app_managed_state.py:28-39, 99-118). After an incompatible class change the stored YAML fails validation at load (decl.py:368-377); no upgrade path.

## 9. Registry & catalog
- Discovery: Python entry-point group `dagster_dg_cli.registry_modules`, + three old group names kept for compatibility (C/core/package_entry.py:14-22), scanning modules for classes with marker `__dg_package_entry__` (:80-86).
- Snapshot carries JSON schema, summary/description from docstring, owners, tags, produces (C/core/snapshot.py). The web server reads it from code-location metadata as an encoded JSON string; no author code runs in the web process (`dagster-graphql/.../fetch_component_types.py:19-36, 85-99`). Schema → (dataSchema, uiSchema) split is done server-side next to the encoder "so the two halves move together" (form_schema.py:14-17).
- UI editing is opt-in per component: `ComponentFormConfig(editable=True)` → `x-app-managed` (form_config.py:35, 102-111).

## 10. Testing
- Resource/asset: call as plain Python, `my_asset(db=FakeDb())` or `process_config_and_initialize_cm()` (res:485-534).
- Component: `Component.from_attributes_dict(attributes={…})` with `ComponentTree.for_test()` (component.py:359-394); `create_defs_folder_sandbox`, `scaffold_component`, `load_component_and_build_defs`, `swap_defs_file` (C/testing/utils.py:126-293). An entire previous test util module is deprecated (C/testing/deprecated/utils.py, six `@deprecated`).

## 11. Scars
1. **Typing tricks to make "a field may be a not-yet-resolved dependency" type-check**: a metaclass rewrites annotations to `Annotated[T | PartialResource, "resource_dependency"]`, forces `union_mode="left_to_right"` after Pydantic 2.5 broke it, needs placeholder types because the metaclass runs before the classes exist, plus a no-op descriptor only for type checkers, weakened to `Any` because of a mypy bug (typ:39-78, 104-168, 171-223). `ResourceDependency[T]` erases to `Any` (typ:140-144).
2. "This class centralizes and implements all the chicanery we need in order to support caching decorators. If we decide this is a bad idea we can remove it all in one go" (cfg:63-67); "This is a hack to allow us to set attributes on the class" (cfg:79-81).
3. Context-manager guessing: `inspect.isgenerator(result) or isinstance(result, ContextDecorator)` (res:937-939); regression #33511 where the framework called `__enter__` on a user's object nested via `ResourceDependency` (test_nesting.py:485-521).
4. Migration cost of function → class resources: `IAttachDifferentObjectToOpContext` (whole file `attach_other_object_to_context.py`), `ConfigurableLegacyResourceAdapter` (res:782-827), 11 library classes use the attach interface, 44 `@dagster_maintained_resource` legacy twins remain beside 54 `ConfigurableResource` classes (grep counts in `L/`).
5. Same schema three times: `SnowflakeResource` → `_copy_fields_to_model(copy_from=SnowflakeResource, copy_to=…)` with `create_model` to get `SnowflakeConnectionComponent` (`…/sql_component/component.py:38-61`); AWS repeats all credential fields by hand (`components/credentials.py:20-54`).
6. "These are unfortunately named very similarily" `config_schema`/`schema` (res:244); unions resolved by "trying each resolver in order until one succeeds" swallowing exceptions (C/resolved/model.py:61-85); `stash: dict[str, Any]` to smuggle the load context (context.py:52-55).
7. `_is_dagster_maintained` boilerplate in every first-party resource (e.g. slack resources.py:47-49).

## 12. Steal / do not copy
**Steal**
1. Type-directed partition of one struct into *data fields* and *dependency fields* (res:865-903, cfg:438-442): one declaration, two schemas.
2. Requirement objects with `ensure_satisfied` checked at bind time and an error naming valid candidates (resource_requirement.py:51-78) — with real type matching added.
3. Frozen config object vs separate runtime value (`create_resource -> TResValue`, cfg:91-99).
4. Recorded dependency edges → cascading invalidation when a referenced component changes (component_tree_state.py:68-105): exactly what credential rotation needs.
5. `StateBackedComponent`: split "fetch remote metadata" from "build definitions"; `ComponentFormConfig` typed UI hints kept apart from data schema.

**Do not copy**
1. References as code-executing template strings (`{{ context.load_component('…') }}`): invisible to schema, UI and static checks.
2. Sharing semantics that depend on whether the child is "fully configured" (res:358-379).
3. `T | str` on every field; make "literal vs expression" an explicit tag in the stored value instead of guessing later (base.py:275-277 vs form_schema.py:167-192).
4. One `Component` base for connections, credentials and pipelines (`build_defs` returning empty).
5. Dependency type only in the signature while the runtime matches by name (resource_requirement.py:89-95).
