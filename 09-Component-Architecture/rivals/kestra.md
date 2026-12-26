# Kestra — one annotated Java class per node, connection fields inlined into every node

Sources (all shallow clones, read only):
- **K** = `kestra-io/kestra` @ `243fb10c6ff07638b390f3df1f7cabbcb78843b9` (2026-12-24, `version=2.2.0-SNAPSHOT`)
- **JDBC** = `kestra-io/plugin-jdbc` @ `cb16af44f2f35eab4d532b234a92f2e2a3895f95`
- **AWS** = `kestra-io/plugin-aws` @ `7999b8f50da6cd150f7afab049589d753f0523d2` (built against `kestraVersion=1.3.52`), **AWSLIB** = `kestra-io/plugin-aws-lib` @ `e37386ebea7d7d67ea2ac4d3c804e9aa28b922a7`
- **GCP** = `kestra-io/plugin-gcp` @ `8c831783fd78b58067f5b55026c3e4b867e13dcd`, **GCPLIB** = `kestra-io/plugin-gcp-lib` @ `eb0251d2c7f0bd4904121c233a98f144c255f467`
- **AI** = `kestra-io/plugin-ai` @ `e0ca641db72f1e8bf82843dd51b97e1fc405eb7a`

Path shorthands: **Kc/** = `K:core/src/main/java/io/kestra/core/`, **Kp/** = `K:core/src/main/java/io/kestra/plugin/core/`, **Km/** = `K:model/src/main/java/io/kestra/core/models/`, **aws/** = `AWS:src/main/java/io/kestra/plugin/aws/`, **awslib/** = `AWSLIB:src/main/java/io/kestra/plugin/aws/shared/`, **jdbc/** = `JDBC:plugin-jdbc/src/main/java/io/kestra/plugin/jdbc/`, **ai/** = `AI:src/main/java/io/kestra/plugin/ai/`.
Enterprise Edition code (credentials, versioned plugins, policies) is closed; everything about it below comes from OSS comments.

## 1. Unit of authoring
- A class: fields = parameters, `run()` = behaviour, nested static `Output` = output schema, `@Plugin(examples, metrics, aliases, beta)` + swagger `@Schema` = docs.
- Smallest: `Kp/debug/Return.java`, 110 lines, of which the class body is ~38:
```java
public class Return extends Task implements RunnableTask<Return.Output> {
    @Schema(title = "The templated string to render.")
    private Property<String> format;
    @Override
    public Return.Output run(RunContext runContext) throws Exception { ... }
```
  plus five Lombok annotations every class must carry (`@SuperBuilder @ToString @EqualsAndHashCode @Getter @NoArgsConstructor`).
- Contract itself is one method: `T run(RunContext)` (Kc/models/tasks/RunnableTask.java:7-12).
- Big: `aws/s3/Trigger.java`, 460 lines, implements seven interfaces (:118-119); `Kp/http/Request.java` 435; `ai/agent/AIAgent.java` 957; `Kp/flow/Approval.java` 904.

## 2. Identity
- Key = fully qualified Java class name (`Km/Plugin.java:23-26`, `getClass().getCanonicalName()`), stored as `type:`. No namespace beyond the package; moving a class is a breaking change.
- Rename = `@Plugin(aliases = "old.fqcn")`: "aliases are considered as deprecated plugins replaced by the class annotated" (`Km/annotations/Plugin.java:36-39`); resolved case-insensitively (Kc/plugins/RegisteredPlugin.java `findClass`). Only a *name* alias: no parameter mapping.
- Removal in 2.x without alias: core has `Kp/flow/Loop.java` but no `ForEach`/`ForEachItem` class or alias (grep over `core/src/main`: only two comments); the AWS plugin's shipped example still uses `io.kestra.plugin.core.flow.ForEach` (aws/s3/Trigger.java:58, 89; that repo builds against 1.3.52).
- Duplicates: later registration overwrites in a `ConcurrentHashMap.put/putAll` (Kc/plugins/DefaultPluginRegistry.java `registerAll`), no conflict error.
- `version` is a field on every task/trigger, and the identifier becomes `type:version` only if the registry supports it (Kc/plugins/serdes/PluginDeserializer.java:197-203); OSS returns `false` (DefaultPluginRegistry.java:346-348).

## 3. Parameters
- Schema source: reflection (victools) over fields + `@PluginProperty(dynamic, group, hidden, language, secret, index, internalStorageURI, additionalProperties)` (`Km/annotations/PluginProperty.java:12-59`), generator is 1613 lines (Kc/docs/JsonSchemaGenerator.java).
- **`Property<T>`** (Kc/models/property/Property.java) is the central idea: a parameter is *declared* as "expression or T", and the author must render it explicitly, giving the type again: `runContext.render(this.bucket).as(String.class).orElseThrow()`.
  - Good: laziness is in the type; the author picks *when* to render and with which extra variables (`as(Class, Map)`), and can bypass the cache for short-lived tokens (awslib/AbstractConnectionInterface.java:184-187).
  - Stored form is always a string: arrays/objects are re-serialised to a JSON string and parsed again at render (Property.java `deserialize`, :399-424), serialised back with `gen.writeString(getExpression())` (:440). So `[1,2]` in YAML becomes `"[1,2]"` after a round trip.
  - Literal vs expression is guessed by looking for `{{`: `ofExpression` rejects a string without `{` (:149), lists are treated as an expression only if the trimmed string starts and ends with delimiters (:243, :321).
  - `T` is erased, so the class is passed again at each call; only later was a `declaredType` captured from Jackson (:60-61, :421).
- Older alternative still in use: plain `String` + `@PluginProperty(dynamic = true)`; `Kp/flow/If.java:83-85`: "we can't use Property<String> here because of the cache of the property evaluation which causes issue when using If in a ForEach with concurrencyLimit > 1!" (issue #8697). Two ways to say "templated", and one of them is unusable in loops.
- UI hints: `group`, `index`, `language` (Monaco), `$requiredGroups` ("at least one property in this group", `Km/annotations/RequiredGroups.java:8-13`). Conditional visibility, dependent fields and dynamic (remote) options: **not found** for tasks (grep `visible|dependsOn` in annotations/docs/validations: only flow-level *inputs* have `dependsOn`).
- Cross-field rules are Bean Validation methods: `@AssertTrue boolean isFetchTypeValid()`; must skip themselves when the value is an expression (jdbc/AbstractJdbcTrigger.java, `isFetchTypeValid`: "Skip validation for dynamic Pebble expressions").
- Every single `.as(...)` re-validates the whole task (Kc/runners/RunContextProperty.java:42-48, called at the end of each `as/asList/asMap`).

## 4. Dependencies
**Connection = no concept in OSS.** A node that needs AWS *inlines the connection's fields*. Sharing is Java inheritance:
- interface with getters + defaults (`AbstractConnectionInterface`), abstract class with fields that `extends Task` (awslib/AbstractConnection.java:20).
- Triggers extend `AbstractTrigger`, so cannot extend `AbstractConnection`; they **re-declare every field** and copy them one by one into an inner task:
```java
List listTask() {
    return List.builder().id(this.id).type(List.class.getName())
        .region(this.region).endpointOverride(this.endpointOverride).proxy(this.proxy)
        .accessKeyId(this.accessKeyId).secretKeyId(this.secretKeyId)
        ... // 26 setters, repeated for downloadTask(): 18
```
  (aws/s3/Trigger.java:237-266, 269-290; same in aws/sqs/RealtimeTrigger.java:225-).
- **Proof that copying drifts**: `webIdentityToken` (OIDC) was added to the shared connection as an interface method with `default … return null` (awslib/AbstractConnectionInterface.java:55-57; field :46 of AbstractConnection). None of the 13 AWS trigger classes declares it (`grep -c webIdentityToken` = 0 in each), so tasks support keyless auth and triggers do not, with no compile error. The `default null` was the price of not breaking implementors. Same shape in GCP: `workloadIdentityToken`, `getProxy` default null (GCPLIB `GcpInterface.java`), and `impersonatedServiceAccount` missing in `bigquery/Trigger` and `monitoring/Trigger` (grep count 0).
- Two connections of one kind in a node (e.g. copy between accounts): impossible by this inheritance; would need a second prefixed field set.
- Reuse across nodes in a flow: repeat `accessKeyId/secretKeyId/region` in each node. The mechanism meant to fix this, `pluginDefaults` (values by type), was **removed from OSS in 2.x**: test `shouldReturnConstraintWhenFlowUsesRemovedPluginDefaults` (K:core/src/test/java/io/kestra/core/services/FlowServiceTest.java:146-167) and lenient parsing silently ignores it (`FlowParsingServiceTest.java:48-70`), while comments still talk about it (Kc/runners/FlowWithDefaultCache.java:13-20).

**Typed nested plugin = the good part.** For non-task parts Kestra has `AdditionalPlugin` (Kc/plugins/AdditionalPlugin.java, 23 lines): any abstract subclass becomes an open, typed slot:
```java
@NotNull @PluginProperty(group = "main") private ModelProvider provider;
private List<ToolProvider> tools;
private MemoryProvider memory;
```
(ai/agent/AIAgent.java:754, 772, 796). Third parties add implementations; the schema lists valid subtypes by `declaredType.isAssignableFrom(cls)` (Kc/docs/JsonSchemaGenerator.java:1299-1310, subtypeResolver) and the deserializer enforces the base type (PluginDeserializer.java `baseType.isAssignableFrom`). So slot = field type, cardinality = `List<>`, optional = nullable. Config is inline in the node; there is no reference to a shared instance.
Weakness: slot type is too coarse. `ModelProvider` has abstract `chatModel`, `imageModel`, `embeddingModel` (ai/domain/ModelProvider.java:115-127): **12 of 21 providers throw `UnsupportedOperationException` from `imageModel`**, 3 from `embeddingModel`, 1 from `chatModel` (counted by regex in ai/provider). The catalog offers Anthropic for embeddings and fails at run time. Also `instanceof GoogleGemini` in the agent itself (AIAgent.java:822-828).

## 5. Long-lived resources
- None in the contract. A connection is opened per task run: `DriverManager.getConnection(jdbcUrl, props)` (jdbc/JdbcConnectionInterface.java:95-103).
- They had pooling and gave it up; the parameters survive as dead fields: `connectionPooling`, `connectionPoolSize` — "Deprecated, ignored. Connections are no longer pooled." (jdbc/AbstractJdbcBaseQuery.java:47-63, again in AbstractJdbcTrigger.java:50-66 and AbstractJdbcBatch). A pool parametrised *from the node* has no owner.
- AWS clients: built and closed in each run / each poll (aws/s3/Trigger.java:300-302 `killable.run(() -> task.client(runContext), …)`). SQS even exposes pool tuning (`maxConcurrency`, `connectionAcquisitionTimeout`) for a client that lives for one task run (aws/sqs/SqsConnectionInterface.java).
- AI memory in PostgreSQL re-implements a mini JDBC connection with its own `host/port/user/password` fields and runs `CREATE TABLE IF NOT EXISTS` on each close (ai/memory/PostgreSQL.java `connection`, `ensureTableExists`) — third copy of "postgres connection" next to plugin-jdbc and `embeddings/PGVector`.
- Kill/stop: `WorkerJobLifecycle.kill()/stop()` default no-op (Kc/models/WorkerJobLifecycle.java), each author builds own machinery: `KillableClientHolder` (aws/utils), `isActive + CountDownLatch` (aws/sqs/RealtimeTrigger.java:384-415), hidden in `transient` fields so that "core's EqualsBuilder.reflectionEquals trigger change detection ignores it" (KillableClientHolder javadoc): runtime state lives in the same object as config.

## 6. Credentials
- OSS: secrets only as template function `{{ secret('NAME') }}` in a string property. No credential type, no test action, no refresh hook. EE has a mint function `oidcToken()` (referenced in awslib/AbstractConnectionInterface.java:45-52).
- Refresh is done inside the client code by re-rendering an expression: `runContext.render(getWebIdentityToken()).skipCache()` "an oidcToken() token lives minutes while a task may run for hours" (:184-187). Nice trick: *the expression is the refresher*.
- `@PluginProperty(secret = true)`: javadoc says "Kestra will reject flows that supply a literal value" (PluginProperty.java:50-54); the code only adds a **warning** (Kc/services/FlowService.java:802-810), reads a private field by reflection (Kc/utils/SecretUtils.java:74) and scans only the task's own fields, not nested plugins, so `tools[].apiKey` (ai/tool/TavilyWebSearch.java:83) is never checked.
- Marking is manual and incomplete: of 6 `Property<String> password` declarations in plugin-jdbc only 3 carry `secret = true`; the base used by all drivers does not (jdbc/AbstractJdbcBaseQuery.java:41-42).
- Generic HTTP auth is a closed tagged union BASIC/BEARER/DIGEST (Kc/http/client/configurations/AbstractAuthConfiguration.java) with two `configure` overloads (sync/async); OAuth2 not in the union.

## 7. Kinds of nodes
Base classes `Task` and `AbstractTrigger` (config envelope) + *role interfaces*; the engine dispatches by `instanceof`:
| kind | interface | extra members |
|---|---|---|
| plain action | `RunnableTask<O>` | `run` |
| branch/parallel/loop/dag | `FlowableTask<O>` | `tasksTree`, `allChildTasks`, `childTasks`, `resolveNexts`, `resolveState`, `getErrors`, `getFinally` — runs in the executor |
| human wait | `PausableTask extends StatefulTask` | `resumeInputs` (same schema as flow inputs), `resumeOutputs`, `pauseDelay`, `created` ("must be idempotent"), `pausedOutputs`, `expiredDecision`, `executionLevelOutcome` (Kp/flow/PausableTask.java) |
| sub-workflow | `ExecutableTask<O>` | `createSubflowExecutions`, `createSubflowExecutionResult`, `subflowId`, `getRestartBehavior` |
| mutate execution | `ExecutionUpdatableTask` | `update(Execution, ctx)` |
| schedule | `Schedulable` | `previousEvaluationDate`, missed-run policy |
| poll | `PollingTriggerInterface` | `getInterval`, `eval → Optional<TriggerEvaluationResult>` |
| stream | `RealtimeTriggerInterface` | `eval → Publisher<TriggerEvaluationResult>`, `stop`, `kill` |
| webhook | `AbstractWebhookTrigger` (class) | `evaluate(WebhookContext) → Mono<HttpResponse<?>>`; `key`, `inputs`, `fetchType` fields |
| dedup state for poll | `StatefulTriggerInterface` | only 3 fields `on/stateKey/stateTtl`; logic is static helpers |
| MCP tool | `McpToolTrigger` | separate `evaluate(Flow, Map, …)` signature |
- Envelope is not split by role: `timeout`, `taskCache`, `workerSelector` are on all tasks; a validator warns they are "only relevant for runnable tasks" (Kc/services/FlowService.java:786-799).
- Batch/paged actions: no kind; authors loop inside `run` and spill to internal storage with `fetchType: STORE`.
- Poll dedup is the author's job and hard: S3 trigger keeps a copy `stateAsRead` to roll back entries whose move/delete failed (aws/s3/Trigger.java:300-383, "action before writeState").
- **AI agent + tools**: any `RunnableTask` can be a tool: `KestraTask` takes `List<Task> tasks`, generates the JSON schema of the task class, removes what the user already set, exposes the rest to the LLM (ai/tool/KestraTask.java:91, 105-135). LLM-filled fields are marked with the magic string `"..."` (:79). Conversely web search is written twice, as `tool/TavilyWebSearch` and `retriever/TavilyWebSearch`, because the slot type is the base class.

## 8. Versioning and migration
- Flow: append-only revisions. Component parameters: **no migration hook found** (searched `core/migration`, `plugins`, `models`; `MigrationScript` is DB schema only, Kc/migration/MigrationScript.java).
- Side-by-side versions: EE only (`isVersioningSupported`; `injectPluginVersions` is a no-op in OSS, Kc/services/FlowParsingService.java:185).
- Real method: keep the old field forever and branch in code. `store/fetch/fetchOne` "deprecated since 0.19.0, forRemoval" still override `fetchType` (jdbc/AbstractJdbcBaseQuery.java:84-103 and `renderFetchType`); in Snowflake removed names are kept as empty setters: `default void setPrivateKeyFile(Property<String> file){};` — the user's value is **silently discarded** (JDBC:plugin-jdbc-snowflake/.../SnowflakeInterface.java:143-153, `@Deprecated(since = "0.23.0")`).
- `if (version >= …)` count: 0 (no param version exists).

## 9. Registry & catalog
- Discovery: Java `ServiceLoader<Plugin>` per isolated class loader; instantiates each class once (Kc/plugins/PluginScanner.java:152-), sorts into **18 parallel typed lists** in `RegisteredPlugin` (tasks, triggers, storages, secrets, taskRunners, assets, apps, charts, …; RegisteredPlugin.java constants + fields). A new plugin category touches scanner, record, `isValid`, `allClass`, `baseClass`, schema subtype `else if` chain.
- Defaults for the schema come from *running the builder* by reflection: `cls.getMethod("builder")…build()` then calling getters (JsonSchemaGenerator.java:1579-1612). So catalog generation executes author code.
- UI gets JSON Schema draft-7 over HTTP: `/plugins/schemas/{type}`, `/properties/{type}`, `/{cls}`, `/{cls}/versions/{v}` (K:webserver/.../PluginController.java:115-680).
- **Offline schema bundle**: `plugins-schema.json` built in CI and shipped in the jar, so the editor completes plugins that are not installed; missing jars are fetched on save (K:docs/architecture/PLUGIN_AUTO_DOWNLOAD.md; Kc/plugins/PluginSchemaBundleService.java). Motivation: 1,300+ plugins, image > 2.6 GB.
- Plugin UI modules per task type (`pluginUiManifest`) and `PluginEndpoint` (scoped, stateless) allow custom panels without giving repositories to the plugin (Kc/plugins/endpoint/PluginEndpoint.java).

## 10. Testing
- `@KestraTest` starts a Micronaut context; `RunContextFactory.of(...)` + `task.run(ctx)`; triggers via `TestsUtils.mockTrigger(runContextFactory, trigger)` then `trigger.evaluate(...)` (AWS:src/test/java/io/kestra/plugin/aws/s3/TriggerTest.java:190-193); full-flow tests by YAML resource (`@ExecuteFlow`, `@LoadFlows` in K:tests/src/main/java/io/kestra/core/junit/annotations).
- No contract test that task and trigger expose the same connection fields; that is exactly where §4's drift sits.

## 11. Scars
1. **Connection fields copied per trigger** and drifted (§4). Extracted `plugin-aws-lib`/`plugin-gcp-lib` repos fix the task side only; the old GCP classes stay as deprecated shells (GCP:src/main/java/io/kestra/plugin/gcp/{AbstractTask,GcpInterface,CredentialService}.java).
2. **Telescoping constructors on the shared config record**: `AwsClientConfig` has 13 components and three `@Deprecated` constructors, each "drops the proxy" (awslib/AbstractConnection.java:65-140). Positional record as cross-repo ABI.
3. **Pooling abandoned**, dead parameters kept (§5).
4. **`Property<T>` post-processing in the schema**: "This hack exists because for Property we generate a anyOf …" (JsonSchemaGenerator.java:552-556), `replaceOneOfWithAnyOf`, `removeRequiredOnPropsWithDefaults` + a second removal later, commented-out pattern with "TODO this was a good idea but their is too much cases where it didn't work" (:887-891), "HACK: Registered a custom JsonUnwrappedDefinitionProvider" (:710). `Property` also carries two complete serializer pairs, Jackson 2 and 3 (Property.java:380-490).
5. **StackOverflow trap in the authoring contract**: "abstract plugin base class must define using the PluginDeserializer, AND concrete subclasses must be annotated by @JsonDeserialize() to avoid StackOverflow" pasted above each provider base (ai/domain/ModelProvider.java:58-60, ToolProvider.java:29-31; PluginDeserializer.java:163-165).
6. `eval` vs deprecated `evaluate` on both trigger interfaces, each default calls or throws, so an author implementing neither gets a *runtime* `UnsupportedOperationException` (Kc/models/triggers/PollingTriggerInterface.java:34-46, RealtimeTriggerInterface.java:19-29).
7. Vendor `switch` in the "generic" JDBC base: 15+ product names to obtain the database name, plus `MULTI_STATEMENT_DRIVERS` by substring (jdbc/AbstractJdbcBaseQuery.java:189-193, 456-476).
8. `RunContext`: ~45 abstract methods incl. storage, KV, SDK, ACL, assets, traces, checkpoints (Kc/runners/RunContext.java), a god object; `cloneForPlugin` exists because config lookup depends on the current plugin.
9. EE/OSS split inside contract: properties that exist but are "Enterprise Edition only; ignored/rejected" (`policyRefs`, `assets`, Approval `assignment/case/title`).

## 12. Steal / do not copy
**Steal**
1. Slot = field typed by an *open base contract* (`ModelProvider provider; List<ToolProvider> tools`), subtypes listed in the schema automatically (JsonSchemaGenerator.java:1299-1310).
2. "Expression or T" as a type, rendered by the author at a chosen moment, incl. `skipCache()` as credential refresher. But tag the stored value explicitly.
3. Role interfaces that also say *where* the node runs (executor vs worker vs webserver), and `resumeInputs` using the same schema type as workflow inputs.
4. Schema bundle independent of installed code; editor works before the plugin is there.
5. Any plain action usable as an agent tool from its own schema (KestraTask).

**Do not copy**
1. Connection as inherited fields (13 triggers without OIDC; dead pool params).
2. Fat provider base with `UnsupportedOperationException` (12/21): capability must be visible in the slot type.
3. Aliases without parameter mapping; empty setters that swallow old values.
4. Runtime state (`transient` latches, client holders) inside the config object.
5. Secret-ness as an optional annotation with a warning.
