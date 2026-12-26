# FACTS — Nebula today (main 1b7ee9e, 0.47.0). Verified in code by the organiser.
All paths relative to nebula. Read them yourself before relying on a detail.

## Fixed constraints (any design must respect; changing one = you must say so and justify)
- Plugins: Rust crates, statically linked, trusted, in process (docs/PRODUCT_CANON.md §12.6). No WASM, no dynamic load.
- Plugin authors depend on `nebula-sdk` only. Layers are CI-enforced (AGENTS.md map): `component`, `schema`, `credential`,
  `workflow`, `metadata` are Core; `action`, `resource`, `plugin` are Business; `engine` is Exec.
- Identity is a Rust associated const (`const KEY`) — owner's decision; nothing is written twice; the word "Draft" never in names.
- Authors write `*Metadata`, the runtime admits `*Definition` (owner's decision).
- Catalog/UI needs schema, metadata, needs, ports of every component WITHOUT creating an instance.
- Owner prefers the right long-term design over compatibility; breaking changes are welcome; tech debt is not.
- Owner wants: action → many resources + credentials; resource → resources + credentials; credential → maybe credentials/resources
  (docs/INTEGRATION_MODEL.md today says a credential is a leaf).
- Workflow is compiled at activation into a frozen plan; at start all bindings are resolved to concrete ids (binding manifest) and
  frozen for the run (`apps/server/src/execution_binding_resolver.rs`). A missing one is refused before the run, all of them at once (#1291).
- Node parameters = plain `data` + `sources` list by address (expression/template/reference) (#1256, `crates/workflow/src/parameters.rs`).
  `data` NEVER becomes code or a reference, whatever it looks like (security invariant, vs. Windmill `$res:` injection).
- Every external effect goes through a resource handle and is journaled (operation ledger), `crates/action/AGENTS.md`.
- Canon §4.5: no public surface the engine does not honour ("false capability").

## What a component is today
- `crates/component/src/component.rs`: `trait Component { type Kind; type Config: HasSchema+DeserializeOwned; const KEY; fn metadata() -> Metadata }`
  (115 lines). Resource (`Provider: Component<Kind=Resource>`) and `Credential: Component<Kind=Credential>` are on it.
- Action is NOT: own `Action { const KEY; type Input; type Output; fn metadata() -> ActionMetadata; fn dependencies() }`
  (`crates/action/src/action.rs`), own `ActionMetadata` (18 forwarding builder methods + ports, isolation, effect, max_concurrent, upgrades).
- Kinds of action = 11 traits + 7 dyn handles in `enum ActionHandle` (`crates/action/src/handle.rs`): Stateless, Stateful, Paginated, Batch,
  Control, Stream, Agent, RemoteEffect, Resource, Trigger, Poll, Webhook. The plugin author picks a factory by hand:
  `Arc::new(GenericStatelessFactory::<Query>::new()?)` (`crates/plugin-postgres/src/plugin.rs`).
- Step results: `enum ActionResult<T>` { Success, Skip, Drop, Continue, Break, Branch, Route, MultiOutput, Wait{condition: Webhook|Until|Duration|Approval|Execution}, Terminate }
  (`crates/action/src/result.rs`) — already a sum type; which variants are legal for which kind is checked at run time.
- Needs = "slots": struct fields `#[resource] db: ResourceHandle<Database>` / `#[credential] login: CredentialSlot<BasicAuthCredential>`;
  the derive emits `dependencies()`. Stored apart from parameters: `NodeDefinition.slot_bindings: {slot: {kind, id}}`,
  resources table `credential_bindings` JSON apart from `config`.
- Upgrades (#1292): `ActionUpgrade::from_version(1.0).move_value(..).replace_value(..).set_missing(..).remove(..)`, declarative, admitted against the
  form, preview + apply. Only for action parameters.
- Forms: `#[derive(Schema)]` with `visible_when`/`required_when` conditions, tagged unions (`Mode`), `OptionSource`/`FieldSource` loaders
  with `type Access` (a credential or nothing).

## Pains found in the code (evidence for the tournament)
P1 **Alternative auth.** `crates/plugin-http/src/api.rs`: `http.api` has EIGHT optional credential slots (bearer, api_key, basic, oauth2, github,
   google, microsoft, slack) and an if/else chain to pick one; "at most one" is a special flag `takes_one_credential()` in
   `crates/resource/src/factory.rs:549`, invisible to the action side. A third-party service credential cannot be used with `http.api`
   without editing plugin-http (plugin-http depends on plugin-services for that reason).
P2 **Triggers have a weaker contract.** `TriggerBinding.config: serde_json::Value` "opaque" (`crates/workflow/src/definition.rs:89-113`); a trigger's
   slots can never be bound by id (`compile_bindings_for_trigger` in `crates/plugin/src/compiler.rs:1370` always uses the default name);
   `PollAction::poll`, `TriggerAction::start`, `WebhookAction::handle_request` get no typed input; upgrades refuse triggers
   (`crates/action/src/upgrade.rs`, `UpgradeFault::Trigger`); webhooks have a second, string-keyed factory (`action_kind: "slack"|"stripe"|"generic"`,
   `crates/action/src/webhook/factory.rs`). Poll cursors are in memory only (doc comment in `crates/action/src/poll/mod.rs`).
P3 **False capabilities.** `ActionKind::{Stream, Interactive, Resource}` are refused by the plan compiler (`crates/plugin/src/compiler.rs:548`);
   `ResourceAction` is refused at run time too; `Interactive` has no trait.
P4 **Boilerplate.** Core actions without needs write by hand `dependencies()` with a `OnceLock` and an empty `FromWorkflowNode`
   (12 copies in `crates/plugin-core/src/actions`); author chooses the factory type.
P5 **Three self-reports of one fact** on resources: `HasCredentialSlots::declares_credential_slots()`, `credential_slot_names()`,
   `DeclaresDependencies::dependencies()`, cross-checked at run time (`crates/resource/src/manager/registration.rs:766-820`).
P6 **Upgrades exist only for action parameters**; stored resource configs, credential setup data and trigger configs have none; renaming a slot
   has no upgrade ("Slots, ports, connections and triggers do not move", PR #1292). The `resources` table does not store which version of the kind
   the config was written for.
P7 **Option lists can use a credential, not a resource**: `SourceAccess` knows only `CREDENTIAL` (`crates/schema/src/loader.rs`), so
   `postgres.query` cannot offer the tables of the chosen database.
P8 **No contract for "an action as an agent tool"**; `AgentAction` gets tools as whatever the author codes. `SupportPort` exists for sub-nodes but
   gives untyped JSON values (`crates/action/src/context.rs` `SupportInputs`).
P9 Resource → resource is not possible yet (e.g. a database through an SSH tunnel resource).
P10 A slot names one concrete type, never a capability ("anything that can authorize an HTTP request", "any chat model").

## Rivals: read the notes in rivals/*.md (17 files, all with path:line) and
/mnt/project-files/component-tournament/competitor-source-findings.md. Sources are cloned in rival-sources.
Findings worth knowing: only Terraform has real versioned upgrades of stored state; nobody validates references to shared objects fully before
start; n8n engine v2 returns `outputs | wait | subExecution | actions` as the step result; OTel references name a capability, not a component;
Vector regrets "one role per component" and "one build() for everything"; Prefect stores references as rows with field names but breaks on refs in
lists/unions; Windmill's references-in-strings needed an injection defence; Activepieces ended with 7,559 AI-only duplicate actions because models
cannot fill human forms; Airflow/Kestra copied connection fields into triggers and they drifted.
