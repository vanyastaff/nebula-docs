# Prefect — how "Block" models configuration, credentials and nested dependencies

Source: `PrefectHQ/prefect` @ `07bc6a2475faab33cf21a4a7b02629baba45b300` (2026-12-23). Paths are repo-relative.
Shorthand: **core** = `src/prefect/blocks/core.py` (2144 lines), **bdocs** = `src/prefect/server/models/block_documents.py`,
**bschemas** = `src/prefect/server/models/block_schemas.py`, **orm** = `src/prefect/server/database/orm_models.py`.

Prefect has no "node" in the n8n sense: the work unit is a decorated Python function (`@task`/`@flow`); the *component* with
schema, identity, UI form, secrets and references is the **Block**. Blocks are the purest shipped example of
"a dependency is a typed field": `credentials: AwsCredentials` on `S3Bucket` is both a Python type and a form field and a DB edge.

## 1. Unit of authoring
- Task: a function. Credential dependency = ordinary typed argument. Smallest real one:
  `src/integrations/prefect-slack/prefect_slack/messages.py:14-25` — `@task async def send_chat_message(channel: str, slack_credentials: SlackCredentials, ...)`, ~12 lines of code without docstring.
- Block: Pydantic subclass, minimum 3 lines (`src/prefect/blocks/AGENTS.md:26-32`):
  ```python
  class MyBlock(Block):
      _block_type_slug = "my-block"
      api_key: SecretStr
      endpoint: str
  ```
- Real mid-size: `Secret` 54 lines (`src/prefect/blocks/system.py:26-79`), `AwsCredentials` ~205 lines (`src/integrations/prefect-aws/prefect_aws/credentials.py:60-264`).
  Real big: `S3Bucket` starts at `prefect_aws/s3.py:811` in a 2516-line file, with an async and a sync twin of most methods.
- "couples business logic with data contained in an block document" (core:337-338) — config, client factory and operations live in one class. This is the root of most scars below.

## 2. Identity
Three separate identities, all server-side rows (orm:988-1118):
| object | key | note |
|---|---|---|
| BlockType | `slug`, unique (orm:998-1002) | derived: `slugify(cls._block_type_slug or cls.get_block_type_name())` (core:497-499), name defaults to class name (core:493-495) |
| BlockSchema | `(checksum, version)` unique (orm:1028-1033) | `version` = package `__version__` unless overridden (core:515-533) |
| BlockDocument | `(block_type_id, name)` unique (orm:1073-1078) | the saved instance |
- Slug is nearly always **implicit**: only 8 classes in `src/` set `_block_type_slug` (grep: 7 in `blocks/notifications.py`, 1 in `prefect_kubernetes/jobs.py:621`), so renaming a class or display name changes the primary key.
  Own docs: "renaming it creates a new block type and orphans existing documents" (`src/prefect/blocks/AGENTS.md`, Anti-Patterns). No alias mechanism found (grep `alias` in core/dispatch).
  Renames needed hand-written DB migrations: `_migrations/versions/postgresql/2022_07_19_160058_bb4dc90d3e29_renames_existing_block_types.py` (5 renames, 7 deletions).
- Duplicate slug: warning only, **last import wins** — "The existing type will be overridden" (`src/prefect/utilities/dispatch.py:171-192`). No namespace: `credentials` of two packages collide.

## 3. Parameters
- Schema source = Pydantic annotations → JSON Schema; extras `block_type_slug`, `secret_fields`, `block_schema_references` are injected (core:282-329), plus `position` for form order (core:1998-2013).
- Secrets are **types** (`SecretStr`, `SecretDict`, `Secret[T]`) and are lowered into dotted paths, wildcard included: `["x","y","z.*","child.a"]` (core:295-305). The server masks by path, without author code (`src/prefect/server/schemas/core.py:852-876`). Good split.
- Conditional visibility / dependent fields: **not found** (no show/hide vocabulary in core; grep `visible|depends_on|show_if`). Conditional auth is flat optional fields + imperative validators: `SnowflakeCredentials` has 6 optional auth fields, a 7-way `authenticator` literal and 5 `@model_validator(mode="before")` (`prefect_snowflake/credentials.py:85-244`). The UI cannot know which fields go together.
- Dynamic options (fetched lists): not found.
- Templates: not in blocks. Deployment/worker config uses `{{ prefect.blocks.<slug>.<name>.path[0].x }}` strings (`src/prefect/utilities/templating/__init__.py:319-350`); whole-string placeholders keep type, embedded are coerced to `str` and raise on dict/list (ibid. 356-365). Resolved right before launch in `workers/base.py:267-276`.

## 4. Dependencies = typed field (the key evidence)
**Declaration.** The annotation *is* the slot. `S3Bucket.credentials: Union[MinIOCredentials, AwsCredentials]` (`prefect_aws/s3.py:828-831`). There is no second list of required credentials.
`schema_extra` walks annotations (Union/list/dict/tuple) and emits, per field, `{block_type_slug, block_schema_checksum}`; unions become a list (core:307-329, 535-540).
In the shipped catalog 17 of 40 block types carry such references (counted from `src/prefect/server/collection_blocks_data.json`); two of the same kind = two fields with different names; field name is the edge label.

**Storage.** On save, a child that is itself saved is replaced by a reference (core:674-684); the flow-parameter serializer emits the same shape (core:444-450):
```python
block_document_data[key] = {"$ref": {"block_document_id": field_value._block_document_id}}
```
The server strips the refs out of the encrypted JSON and stores them as rows `(parent_id, reference_id, name=field)` (bdocs:87-107; orm:1102-1118). So the graph is queryable (FKs) while the payload stays opaque/encrypted. An *unsaved* child is inlined in the parent instead (tests/blocks/test_core.py:2055 "hardcoded_child" vs :2115 "saved_child").

**Resolution.** Reads run a recursive CTE and **splice child data back into the parent** (bdocs:387-430, 245-256): `parent.data["credentials"] = <child data>`, ids go to a side map `block_document_references`. The client then Pydantic-validates the whole tree and re-attaches ids to nested instances (core:877-885, 951-995).

**Validation: what is and is not checked.**
1. FK existence — yes, as a raw `IntegrityError` (tests/server/models/test_block_documents.py:528-540).
2. Cycles — only since May 2026: DB CHECK for self-reference, deleting offending rows first (`_migrations/versions/postgresql/2026_05_05_000000_7218aad17905_…self_check.py`), a graph walk on insert (bdocs:704-742), depth cap 50 in the server (bdocs:190-208) and again in the client (core:951-971). Typed fields do not give acyclicity at the instance level.
3. **Type of the referenced document — no.** `create_block_document` separates refs and inserts them; nothing compares the target's type with the schema's `block_schema_references` (all uses of that key in `src/prefect/server` are in `block_schemas.py`; the document model never reads it). A wrong ref is found when the client loads it.
4. Schema mismatch — docstrings promise "a warning will be raised" when schemas differ (core:1111-1112) but `_from_block_document` never compares checksums (core:865-893); only a Pydantic failure surfaces (core:1455-1478).

**What broke:**
- *Refs in containers.* Schema generation and registration support `list[Block]`, `dict`, `tuple` (tests/blocks/test_core.py:1481-1634), but storage says: "Current assumption is that any block references will be stored on a key of the block document data and not nested in any other data structures" (bdocs:158-160), and `_to_block_document` only converts direct `Block` fields (core:676-684). So a list of saved blocks is stored as inlined copies. By reading (not executed): masking walks dicts only (`utilities/collections.py:103-113`), so `children.token` never matches data under a *list* — secrets in list-nested blocks are not obfuscated.
- *Unions.* "There is an issue with pydantic and nested blocks with union types … _uninitialized_ instance without the field attributes" → hand-written validator that looks up `block_type_slug`, else **tries each class until one validates** (`prefect_aws/s3.py:841-873`). Copy-pasted into `prefect_kubernetes/jobs.py:567-600`, which additionally sniffs distinguishing field names. A `block_type_slug` discriminator had to be retrofitted into every serialized block (core:380-396, 482-484).
- *Cascade delete.* `reference_block_document_id … ondelete="cascade"` (orm:1109-1111): deleting the credential deletes the *edge*, not the parent and with no error. The parent then loads with the field missing; where the field has `default_factory=AwsCredentials` (`s3.py:829`; same pattern for GCP/K8s/Snowflake, 20 `default_factory=…Credentials` hits in `src/integrations/*/prefect_*`) it silently becomes ambient credentials. (Derived from code; no test found covering deletion of a referenced document.)
- *Resolved view destroys references.* The environment-transfer CLI iterates `block_document_references.values()` looking for key `block_document_id` (`cli/transfer/_migratable_resources/blocks.py:324-341`), but the server emits `{"block_document": {"id": …}}` (bdocs:246-255), then re-creates the parent from the spliced `data` with "TODO: Check if data needs to be written differently to maintain composition" (:361-368). Composition is lost on transfer.
- *Metadata lives on the class.* Loading an instance writes `block.__class__._block_schema_id = …` (core:878-880): last loaded document mutates global state.
- *Metadata leaks into payload.* `SnowflakeCredentials.get_client` must filter `_`-prefixed keys because "A loaded block … includes private block metadata (e.g. `_block_document_id`)" (`prefect_snowflake/credentials.py:381-390`).

**Known before run?** For flow parameters, yes in form: `validate_parameters` walks the tree, resolves `$ref` only when it looks like a block ref, leaving "JSON Schema paths and URLs" alone (`src/prefect/flows.py:626-653`) — the `$ref` key collides with JSON Schema's own `$ref`. For blocks loaded inside a function (`AwsCredentials.load("x")`), the engine knows nothing.

## 5. Long-lived resources
- No resource layer. A block instance *is* the pool holder: `SqlAlchemyConnector._engine` is a private attribute created lazily (`prefect_sqlalchemy/database.py:119-200`), closed via context manager.
  Its docstring: "recommended that this block is loaded and consumed within a single task or flow because if the block is passed across separate tasks and flows, the state of the block's connection and cursor could be lost" (:45-47). So: one pool per load.
- `connection_info` (with password) is embedded in the connector itself — no nested credential block, unlike `SnowflakeConnector` (`snowflake-connector → snowflake-credentials` in catalog). Two styles are officially allowed (`blocks/abstract.py:204-208`).
- Ad-hoc sharing: `@lru_cache(maxsize=8)` keyed by hand-written `__hash__` over all credential fields (`prefect_aws/credentials.py:32-57, 123-134`). For `assume_role_arn` the cached client is built from one-time STS credentials (:190-226), so nothing renews it after expiry (derived).
- `Webhook` uses module-global transports "to maintain a process-wide connection pool" (`blocks/webhook.py:16-24`).
- Rotation: no invalidation hook found (grep `rotate|invalidate` in blocks, integrations).

## 6. Credentials
- Contract: `CredentialsBlock.get_client(*args: Any, **kwargs: Any) -> Any` — the only abstract method (`blocks/abstract.py:62-70`); callers pass stringly `client_type`.
- Refresh: not in the contract. Databricks hand-rolls `_cached_token/_token_expiry` with a 60 s margin on the instance (`prefect_databricks/credentials.py:69-70, 151-223`); refreshed tokens are never written back. No OAuth authorization-code flow found.
- Test/verify: no contract method found.
- Secret typing relies on the author: `aws_session_token: Optional[str]` is not a secret type (`prefect_aws/credentials.py:92`), so it is neither masked nor write-only.
- At rest: Fernet on the whole JSON payload, refs excluded (orm:1085-1099, bdocs:87-93).
- Update hazard: UI posts masked values back; server detects "identical to the obfuscated value" and keeps the old secret (bdocs:558-587).

## 7. Kinds
Not one base: function decorators for work, blocks for config, separate data models for triggers.
| kind | expression | extra contract |
|---|---|---|
| action | `@task` with ~25 knobs (`tasks.py:1902-1934`) | cache/retry/hooks as decorator args |
| capability blocks | ABCs `NotificationBlock`, `JobBlock`, `DatabaseBlock`, `ObjectStorageBlock`, `SecretBlock` (`blocks/abstract.py:80-534`) | `trigger()→JobRun.wait_for_completion/fetch_result` for remote jobs (:129-191) |
| trigger | server-side data: `EventTrigger`, `MetricTrigger`, `CompoundTrigger`, `SequenceTrigger` (`events/schemas/automations.py:51-429`) — no author code, no polling contract | posture/threshold/within |
| human wait | `suspend_flow_run(wait_for_input=PydanticModel)` → typed form, process exits and is re-scheduled (`flow_runs.py:508-615`); "Cannot suspend task runs" (:551) | needs `persist_result`, key for replay |
| webhook in | not found in this repo as an author contract; only the outbound `Webhook` block (`blocks/webhook.py:28`) (inbound webhooks as a Cloud feature: UNVERIFIED) | — |
| loop/branch/sub-flow | plain Python | none |
| AI agent/tools | not found in `src/prefect` (class `Agent` is a legacy work-queue agent) | — |
- `_block_schema_capabilities = ["notify"]` strings (abstract:85, filesystems.py:28-58) let the UI filter pickers and the server check `"notify" not in block.get_block_capabilities()` (`server/events/actions.py:1453`) — structural "any block that can X" without naming classes. But only 3 distinct sets exist and 34 of 40 catalog blocks declare none; the sibling webhook action uses `isinstance` instead (:1379).

## 8. Versioning and migration
- History of the identity itself: version → checksum (`2022_05_10_…replace_version_with_checksum`) → checksum **and** version (`2022_08_18_…adds_block_schema_version`). Hash alone was not enough.
- Checksum covers the full JSON schema minus `secret_fields` (core:557-577) — hence titles, descriptions, and `position`: "Adding or reordering fields changes the checksum and invalidates previously stored schema references" (`blocks/AGENTS.md`, Pitfalls). A docstring edit = new schema version. Parents embed the child's checksum, so changes cascade upward.
- Instance migration is manual: `load(validate=False)` → fill → `save(overwrite=True)` (core:1159-1179; `docs/v3/advanced/custom-blocks.mdx:182-194`). Missing fields become `None` via `model_construct` (core:1458-1473).
  The official doc example assigns `block.bucket_path` although the new field is `bucket_folder` (mdx:175 vs 190) — `extra="allow"` (core:350-353) hides the typo. The test suite comments the same regret: "TODO: This should raise an AttributeError, but it doesn't because `Config.extra = "allow"`" (tests/blocks/test_core.py:2975-2978).
- No upgrade function, no per-version branches in block code (grep `version >=` in blocks: 0). Fleet migration was done once in Alembic with hard-coded old/new checksums (`2022_07_06_…4cdc2ba709a4…`, `BLOCKS_TO_MIGRATE`).
- Only one implementation per slug can be loaded at a time; schemas coexist, code does not.

## 9. Registry & catalog
- Runtime: subclass hook registers into a dict by slug (`utilities/dispatch.py:100-137`); packages imported through `prefect.collections` entry points on lookup (core:932-937); unknown slug → error with a hard-coded hint list for 3 slugs (core:938-949).
- UI/server: gets schemas from DB only. At startup it registers protected blocks, the in-process registry and a **checked-in 285 KB snapshot** `collection_blocks_data.json` of integration schemas (`server/models/block_registration.py:28-30, 180-266`) → forms work without the integration installed on the server. Memoized by hash (:32-70).
- Exception: automations load block *code* in the server to run `notify` (`server/events/actions.py:1952-1983`, a copy of `_from_block_document`), so only blocks importable there work; that is why Slack's block still lives in core ("TODO: Move to prefect-slack once collection block auto-registration is available", `blocks/notifications.py:152`).

## 10. Testing
- `BlockStandardTestSuite`: inherit, give a class, get checks for description, doc URL, field descriptions ending with a period, valid code example, square logo (`src/prefect/testing/standard_test_suites/blocks.py:66-130`). It skips block-typed fields: "Block field descriptions aren't currently handled by the UI" (:80-84).
- Blocks work without a server if unsaved (core:341-343) → plain unit tests. Tasks: call `.fn`.

## 11. Scars
1. **Everything twice**: `_save`/`_save_sync`, `aload`/`load`, `aregister…`/`register…` — "Changes to one must be mirrored in the other" (`blocks/AGENTS.md`); core:1271 TODO about it.
2. `model_json_schema` override: "TODO: stop overriding this method" (core:2053), `$defs`→`definitions` kept for the UI (core:2058-2060).
3. `extra="allow"` on the base contract (core:351).
4. `get_client(*args: Any) -> Any`; `DatabaseBlock` "TODO: This interface is heavily influenced by PEP 249… A separate interface may be necessary" (abstract:194-198).
5. Seven copies of the same `logger` property across ABCs (abstract.py:47, 89, 136, 171, 215, 368, 500).
6. Protected blocks force-overwritten at startup with `override=True` (block_registration.py:87-98).
7. Broken transfer of composition (§4), class-level mutable ids (core:879-880).

## 12. Steal / do not copy
**Steal**
1. Dependency as an ordinary field whose *type* yields the picker, the schema edge and the runtime value (s3.py:828; core:307-329).
2. Split storage: payload encrypted, references as rows with field name and FK (bdocs:87-107) — enables "where used", cascade policy, transfer.
3. Secret-ness from types, lowered to paths the server can mask with no plugin code (core:295-305; schemas/core.py:852-876).
4. Capability tags for structural matching of a picker (`["notify"]`), if made compile-checked.
5. Schema snapshot shipped as data so catalog needs no plugin load (block_registration.py:180-253); `BlockStandardTestSuite` for conformance; typed `wait_for_input`.

**Do not copy**
1. Hash of the *presentational* schema as version identity (core:557-577): docstring and field order become breaking.
2. Returning resolved children in place of references (bdocs:245) — every consumer that writes back loses the graph. Keep ref and resolved value as distinct types.
3. Untagged unions tried in order (s3.py:864-868); always persist the kind next to the id.
4. Silent cascade + ambient default credential (orm:1109-1111 + s3.py:829); refuse delete while referenced, and no implicit default for a missing dependency.
5. Config, credential, pool and operations in a single class (core:337; database.py:119): no owner for lifecycle, no rotation, hand-written `__hash__` caches.
