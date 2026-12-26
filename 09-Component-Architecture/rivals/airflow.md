# Apache Airflow — reference by name (`conn_id`), untyped connection row, hook as the typed lens

Source: `apache/airflow` @ `1b1fe8fe9dffaaef3eb3bb4123bb1b485bdc3b37` (2026-12-25), sparse checkout: core, task-sdk, providers amazon / common / google / http / postgres / sftp / slack / snowflake / standard. Paths repo-relative. Shorthands:
**sdk/** = `task-sdk/src/airflow/sdk/`, **core/** = `airflow-core/src/airflow/`,
**aws/** = `providers/amazon/src/airflow/providers/amazon/aws/`, **sf** = `providers/snowflake/src/airflow/providers/snowflake/hooks/snowflake.py`,
**pg** = `providers/postgres/src/airflow/providers/postgres/hooks/postgres.py`, **ai/** = `providers/common/ai/src/airflow/providers/common/ai/`.

Five roles: **Operator** (node), **Hook** (client + connection reader), **Connection** (stored row), **Trigger** (async wait, serialisable), **provider.yaml** (package manifest).

## 1. Unit of authoring
- Operator class: constructor params → `self.x`; `template_fields` lists attribute names to render; `execute(context)`.
- Smallest: `EmptyOperator`, 39-line file (`providers/standard/src/airflow/providers/standard/operators/empty.py`). Realistic small: `SlackAPIOperator` ~75 lines, of which the constructor and hook construction are a re-listing of the same five names (`providers/slack/src/airflow/providers/slack/operators/slack.py`):
```python
def __init__(self, *, slack_conn_id: str = SlackHook.default_conn_name, method: str,
             base_url=None, proxy=None, timeout=None, retry_handlers=None, **kwargs):
    ...; self.base_url = base_url; self.timeout = timeout; self.proxy = proxy
@cached_property
def hook(self): return SlackHook(slack_conn_id=self.slack_conn_id, base_url=self.base_url, ...)
```
- Big: `SnowflakeHook` file 1260 lines; `base_aws.py` 1109 + `connection_wrapper.py`; BigQuery operators file 3180; `BaseOperator` itself 2089 lines (sdk/bases/operator.py).

## 2. Identity
- Operator: Python import path + class name; no key, no version. Provider package has a version, one per environment.
- Connection type: string `connection-type`, one global namespace across providers; first registration wins, later ones get a log warning (core/providers_manager.py:698-750).
- Encoding scar: because a connection may be written as a URI, `_` ⇄ `-` in the type is lossy; `provider.yaml.schema.json` (`connection-type` description, a 100-word warning) and a 25-line error path that guesses the other spelling (sdk/definitions/connection.py:236-272). `postgresql` is special-cased to `postgres` (core/models/connection.py:262-267).
- Connection: `conn_id`, unique string per installation (core/models/connection.py:145), later `team_name` was added for multi-team.

## 3. Parameters
- **No declared schema for operator parameters**: Python signature + docstring. There is no UI form for operators; the only runtime type check is for BaseOperator's own args, via a hand-kept dict: "This is a temporary solution until we find a more sophisticated method for argument validation" (sdk/bases/operator.py:627-668).
- Templating by attribute name: `template_fields = ("bucket_key", "bucket_name")` (sdk/bases/operator.py:964-968). The list is strings, so a typo or a renamed attribute is found only at run time: "is configured as a template field but … does not have this attribute" (sdk/definitions/_internal/templater.py:131-139). Rendering mutates the operator in place (:162-).
- `template_ext`: a *value* ending with `.sql` is replaced by file content (templater.py:91-110): meaning depends on the suffix of user data.
- Data dependency through values: assigning an `XComArg` to a template field creates an upstream edge (`_set_xcomargs_dependencies`, operator.py:1476-1510). Good: edges are derived from typed values.
- Defaults by parameter name: `default_args` fills any constructor arg with the same name (`for arg in sig_cache.parameters: if arg not in kwargs and arg in default_args`, operator.py:560-562). This is how people share `gcp_conn_id` over a DAG; it works only because all operators use the same argument name.
- Connection form fields: `conn-fields` in `provider.yaml` = label + JSON Schema subset (`type, default, format: password|multiline|…, enum, min/max, pattern`), plus `ui-field-behaviour` hidden/relabel/placeholder (core/provider.yaml.schema.json, `connection-types`). Conditional visibility: **not found** (no `visible|depends|if` keys; `additionalProperties: false` on the field object).

## 4. Dependencies
- Reference = a plain `str` param by naming convention `*_conn_id`. In the nine checked-out provider folders 994 such annotated params: `gcp_conn_id: str` 623, `aws_conn_id: str` 150 (grep `[a-z_]*conn_id: str`). Nothing says which connection type is expected: type is only implied by which hook the author constructs.
- Mismatch handling is per hook: AWS warns "expected connection type 'aws', got … might not work correctly" and continues (aws/utils/connection_wrapper.py:200-207); others do not check.
- Two of one kind: easy, by name (`source_aws_conn_id`, `dest_aws_conn_id`); that is the real strength of a param reference.
- Known before run? No. No reference check in `core/serialization` or `core/dag_processing` (grep `conn_id`: 0 hits); missing connection → `AirflowNotFoundException` when the hook is used (sdk/execution_time/context.py, end of `_get_connection`). `conn_id` itself is often a template field (`aws_template_fields` always adds `aws_conn_id, region_name, verify`, aws/utils/mixins.py:173-183), which makes static knowledge impossible: per-tenant connection by expression.
- **Connection → connection** is hidden in the untyped `extra` JSON:
  - Postgres IAM: `{"iam": true, "aws_conn_id": "my_aws_conn"}`, default `aws_default` (pg:203-206, 615); Azure variant `azure_conn_id` (pg:593, 677).
  - Snowflake OAuth via Azure: `extra["azure_conn_id"]` (sf:674) — not present in the provider's `conn-fields`, so not visible in the form.
  - AI fallback list: `fallback_conn_ids` is at least declared, as `array of string` (providers/common/ai/provider.yaml, `pydanticai_bedrock`).
  No edge is recorded; deleting or renaming the referenced connection is not guarded (not found).
- **One connection type = one hook class.** `Connection.get_hook()` maps `conn_type → hook_class_name` (sdk/definitions/connection.py:232-288). A second consumer of the same secret needs a new *type*: `pydanticai_bedrock` re-declares AWS key, secret, session token, profile, region instead of referring to an `aws` connection; `pydanticai_azure`, `pydanticai_vertex`, `pydanticai_snowflake`, `langchain`, `llamaindex` likewise (providers/common/ai/provider.yaml:182-567; providers/snowflake/provider.yaml). Credential identity and client identity are fused, so secrets are typed in twice.

## 5. Long-lived resources
- No framework-owned resource. A hook is created per task execution (`cached_property hook`), its client dies with the process. No pool sharing contract across tasks found.
- Connection is fetched per use through env/secret backends/API (sdk/execution_time/context.py `_get_connection`), so rotation is picked up by the next task. That is the benefit of having no resource layer.
- **Shared stream (new)** — the only sharing primitive, on the trigger side: triggers declare `shared_stream_key()`; equal keys share a single poll loop; each filters by `filter_shared_stream`; ack mode advances the broker only after all subscribers' events are persisted (core/triggers/base.py:256-, 339-; core/triggers/shared_stream.py, 1369 lines). Sharing is keyed by *config value*, not by object identity. Used in-tree so far only by `standard/triggers/file.py` and an example DAG.

## 6. Credentials
- `Connection` = fixed columns `host, schema, login, password, port` + `extra` JSON string (sdk/definitions/connection.py:88-107). Every integration re-interprets them: Slack token is `password` (slack/provider.yaml relabeling "Slack API Token"); Slack webhook URL is `host`; Snowflake OAuth uses `login` as `client_id` and `password` as `client_secret` (sf:710-711); AWS key id is `login`.
- Auth mode is not a type. Snowflake: `authenticator` free string, plus presence rules: a private key drops the password; a `refresh_token` silently changes authenticator to `oauth`; `grant_type` inferred (sf:628-711, `_add_authentication_config`). The form shows `authenticator` as a text field with the valid list in the placeholder.
- Of those keys, `refresh_token`, `oauth_password`, `client secret` helpers exist only in the placeholder of the raw `extra` box (providers/snowflake/provider.yaml), i.e. secrets without `format: password`. Masking then depends on key-name lists (`DEFAULT_SENSITIVE_FIELDS`, core/settings.py:776).
- **Secret-ness has two disagreeing sources**: a fixed list of key names, and `format: password` per declared field (`is_sensitive`, core/providers_manager.py:1031). The API needed a union: "name-based masking … cannot use that knowledge, because it only knows a fixed list of secret names", applied across *all* providers' keys because "after a `conn_type` change the stored `extra` still holds the previous type's secrets" (core/api_fastapi/core_api/datamodels/connections.py:36-56), plus `restore_provider_sensitive_extra`, which puts the stored value back when the client returns the mask (:59-75). Newer connection types still forget the flag: `pydanticai_bedrock` declares `aws_secret_access_key` and `api_key` without `format: password`; there is no `format: password` in the whole providers/common/ai/provider.yaml (:362-391). They then rely on the name list for masking; the effect in the web form was not traced (UNVERIFIED).
- One bag for control keys and driver options: `PostgresHook.ignored_extra_options` is a deny-list of ten control keys because everything else in `extra` is passed to the driver (pg:242-253, 399-402).
- Refresh: hand-written per hook. Snowflake has `_SnowflakeOAuthManager` caching token+expiry in the hook instance (sf:129-240), refreshed refresh-tokens are not persisted (no write-back of `refresh_token` in the response handling). AWS delegates to botocore `RefreshableCredentials` (aws/hooks/base_aws.py:235-283): a callback `refresh_using`.
- Test: optional duck-typed `hook.test_connection() -> (bool, str)` (sdk/definitions/connection.py:290-325); disabled by default for security (core/config_templates/config.yml:539). To test an unsaved connection a context var `_preset_connections` is injected so that the hook can look itself up *by id* — a workaround for hooks accepting only an id.
- Custom credential source: `SessionFactory` class path from config (base_aws.py:1096-1109).

## 7. Kinds of nodes
| kind | contract | extra vs operator |
|---|---|---|
| action | `BaseOperator.execute`, `on_kill` | — |
| wait/poll inside flow | `BaseSensorOperator.poke -> bool / PokeReturnValue`; `mode` poke/reschedule | interval, timeout, soft_fail, back-off |
| async wait | operator calls `self.defer(trigger=, method_name=, kwargs=, timeout=)`, which raises; resumes in `getattr(self, next_method)(context, **kwargs)` (operator.py:1712-1751) | second entry method by *string name* |
| trigger | `BaseTrigger.serialize() -> (classpath, kwargs)`, `async run() -> AsyncIterator[TriggerEvent]`, `cleanup`, `on_kill` (core/triggers/base.py:171-260) | must be reconstructable |
| event source for scheduling | `BaseEventTrigger` + `AssetWatcher` | `hash`, shared stream, `asset_state_store` |
| human | `HITLOperator(subject, options, params, defaults, assigned_users, response_timeout)`; first built on triggers, now own state: `TaskAwaitingInput` on ≥3.3, fallback `defer(HITLTrigger)` (providers/standard/src/airflow/providers/standard/operators/hitl.py:110-125) | form schema = same `Params` as the DAG |
| remote job | `ResumableJobMixin`: `submit_job, get_job_status, is_job_active, is_job_succeeded, poll_until_complete, get_job_result` + `external_id_key` (sdk/bases/resumablejobmixin.py) | persisted external id, reconnect after crash |
| branch / skip | `BranchMixIn`, `SkipMixin` | — |
| webhook in | not found as an operator/trigger contract (REST API creates runs) | — |
| AI agent | `AgentOperator(prompt, llm_conn_id, toolsets, capabilities, …)` ~29 params, 5 bases (ai/operators/agent.py:566) | tools = `HookToolset(hook, allowed_methods=[…], pinned_arguments={…})` |
- Notable quality: `on_kill` vs `cleanup` is separated and documented: cleanup runs on every exit incl. rolling deploy; cancelling external work belongs only to `on_kill` (base.py:212-250).
- `HookToolset` turns methods of a *client* into agent tools, with an explicit allow-list ("auto-discovery is intentionally not supported for safety") and pinned args refused if the model supplies them (ai/toolsets/hook.py).

**Cost of the deferrable pair.** Each deferrable operator duplicates its params in a trigger class: S3KeySensor builds `S3KeyTrigger` with 11 args (aws/sensors/s3.py:202-219), whose constructor, attributes and `serialize()` list them again (aws/triggers/s3.py:112-160): one parameter in five places. What cannot be serialised bounces: `check_fn` is a callable, so the trigger gets only `should_check_fn=bool(...)`, fires an event with file metadata, the worker runs the function and *defers again* if false (sensors/s3.py:215, 221-234). A botocore `Config` "cannot be serialized, so one that reaches a trigger argument fails the task at defer time, once the operator's AWS call has already been made" (aws/utils/mixins.py:40-58). Sync and async implementations of the check are written twice and differ (`_check_key` vs `run`).

## 8. Versioning and migration
- No parameter migration. Compatibility is done in code:
  - Extra-key prefix: Airflow <2.3 stored `extra__snowflake__account`; every hook still reads both, 5 provider files (sf:404-427; slack/utils/__init__.py; google/common/hooks/base_google.py:185-193; dataprep.py). **Stored data was never rewritten**, so the read shim is permanent; and the UI metadata layer still adds the prefix internally (`_ensure_prefix_for_placeholders`, core/providers_manager.py:88-111; `_add_widgets` :1009-1032).
  - Version branches: 375 uses of `AIRFLOW_V_3_*_PLUS` in the checked-out providers, 10 `version_compat.py` files, and a whole `common.compat` provider whose `sdk.py` (403 lines) re-exports the SDK for both majors.
  - HITL silently moves `execution_timeout` to `response_timeout` in the constructor (hitl.py, `__init__`).
- Trigger rows persist `classpath + kwargs`: renaming a trigger class or kwarg breaks deferred tasks in flight (derived from `serialize` contract; no alias mechanism found in base.py).
- `external_id_key`: "Renaming this on a deployed operator breaks in-flight retries" (sdk/bases/resumablejobmixin.py:127).

## 9. Registry & catalog
- `provider.yaml` (≈40 top-level lists: operators, hooks, sensors, triggers, toolsets, connection-types, notifications, …) validated by JSON Schema; at runtime delivered by an entry point.
- Evolution is the lesson: (1) `hook-class-names` forced import of every hook to learn its type: "This makes it impossible to selectively only import those hooks that are used" (core/providers_manager.py:763-767); (2) `connection-types` allowed lazy import; (3) UI fields were Python methods returning **wtforms/flask widgets** (`get_connection_form_widgets`), so the catalog needed the web framework and the hook's driver; now deprecated since 3.2 for declarative `conn-fields` (:1137-1172). `_load_ui_metadata` reads "without importing hooks" (:1062).
- During the transition both forms live in the same product: 6 provider.yaml files with `conn-fields` and 8 Python files with `get_connection_form_widgets`; Snowflake keeps the two lists by hand (sf:297-388 vs provider.yaml), already slightly different (label "Insecure mode" sf:322 vs "Insecure Mode" provider.yaml:283).
- Consistency between yaml and class is only a log line: "Inconsistency! The hook class … declares connection type …" (:1190-1199).

## 10. Testing
- `mock.patch` of the hook, `create_connection_without_db` fixture (devel-common/src/tests_common/pytest_plugin.py); `devel-common/src/tests_common/test_utils/*` (mock context, in-process task run, watchers). `SuccessTrigger`/`FailureTrigger` in core/triggers/testing.py:24, 38.
- No public contract test for "operator args ↔ trigger args ↔ serialize()"; that is where drift appears.
- `test_connection` implemented in 14 places in the checked-out providers.

## 11. Scars
1. **`extra` as an untyped bag**: mixes secrets, driver options, control flags, references to other connections; string-typed booleans (`_try_to_boolean`, sf), two key spellings, deny-lists.
2. **Fixed columns with rotating meaning** + relabel/hide config to repair the form.
3. **Form description in framework code** (wtforms widgets in hooks) → coupling to a UI toolkit, now being unwound with two parallel sources (§9).
4. **AWS precedence maze**: credentials from login/password → extra → `extra.session_kwargs` (deprecated) → file (deprecated) (aws/utils/connection_wrapper.py:303-321); "There are different logics exists historically for STS Client", three rules and an "undocumented `test_endpoint`" (:145-152).
5. **BaseOperator metaprogramming**: "we do too much metaprogramming in here … To future reader: if you want to try … If you get nowhere leave your record here for the next poor soul" (operator.py:670-677); `sys.setrecursionlimit(5000)  # TODO fix this in a better way` (:1350); metaclass wraps every `__init__`, records kwargs, patches `__setattr__`.
6. **`**hook_params` round trip**: `S3KeyTrigger.serialize` emits key `"hook_params": self.hook_params`, but the constructor takes `**hook_params`, so after one round trip it is nested `{"hook_params": {...}}`, and `hook()` ignores it anyway (aws/triggers/s3.py:126, 151, 163-170; derived from reading, not executed).
7. **Trigger `__init__` not chained**: `queue` is a class attribute "since many provider triggers don't call super().__init__()" (core/triggers/base.py:88-91); template_fields for triggers are recomputed in a *setter* with special cases (:112-155).
8. `AwsGenericHook` finds its caller's class by walking `inspect.stack()` for the user-agent (base_aws.py:543-590), since a hook does not know its operator.
9. Secret lookups swallow all backend exceptions at DEBUG and go on to the next backend (sdk/execution_time/context.py:313-319); a special exception had to be added for "Authoritative deny — must NOT fall through" (:311).
10. sync/async doubles: `get_connection/aget_connection`, `get_hook/aget_hook`, `get_uri/aget_uri` ("can cause a deadlock", sdk/bases/hook.py).
11. `PostgresHook.sqlalchemy_url` mutates the shared connection object with the IAM token (`conn.login, conn.password, conn.port = …`, pg:304), whereas `get_conn` does `deepcopy` first (pg:380).

## 12. Steal / do not copy
**Steal**
1. Declarative manifest readable without importing the component (`_load_ui_metadata`), incl. JSON Schema per field; they arrived there in the third iteration (§9).
2. `on_kill` (user intent, cancel remote work) ≠ `cleanup` (release local handles).
3. `ResumableJobMixin`: persist the external id before polling; enumerated decisions `submit / reconnect / already_succeeded / resume`; the remaining gap between submit and persist is documented (sdk/bases/resumablejobmixin.py:155-159).
4. Shared poll by `shared_stream_key` with ack only after persist; a value key instead of a shared object.
5. Agent tools with an allow-list and pinned arguments the model cannot override (HookToolset).

**Do not copy**
1. `*_conn_id: str`: 994 params whose expected type is unknown to editor, validator and dependency graph.
2. Generic row + `extra` JSON; references between connections inside it.
3. Connection type ≡ client class: one secret re-entered per consumer library.
4. Params restated in operator, trigger ctor, attributes and `serialize()`; resume by method-name string and class path.
5. Read-time compat shims instead of rewriting stored data once.
