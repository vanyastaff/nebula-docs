# Attack on stored data, editor, AI author, upgrades and the way from main (A, B, C, E)

Tests: copies in `/tmp/attack-data/{A,B,C,E}`; `A/mistakes/tests/attack.rs`, `B/tests/attack.rs`, `C/src/tests.rs` (module `attack`), `E/engine/tests/attack.rs`. All were run; output is quoted.
Changes to the copies: only added tests, and in C one public function that returns the list `rehearse` refuses with. **[run]** = a test shows it, **[text]** = an exact line of the entrant, **[main]** = Nebula's code, **[count]** = counted by me on the JSON of section 5.
The prototypes are small. Where Nebula's own schema check would catch a thing, I say so and lower the severity.

## 1. Table of hits

S = SERIOUS, m = minor, ok = attacked and held. No FATAL hit was found.

| # | Attack | A | B | C | E |
|---|---|---|---|---|---|
| 1 | fan-out over databases, rows computed at run time | **S** all rows go to the first database | ok | m author builds it by hand | ok |
| 2 | rows reordered, copied, deleted, renamed by a tool that knows no connections | **S** 1,426 of 11,227 accepted are wrong | ok, 0 of 48,906 | **S** 475 of 1,834 accepted are wrong | ok (name is in the row) |
| 3 | need that the component does not have (typo, left over, git merge) | **S** ignored, tunnel is bypassed | ok, refused | **S** ignored, tunnel is bypassed | ok, refused |
| 4 | switch of a union variant, old source left | ok, one subtree | ok, refused | **S** accepted, no account is used | ok, one slot |
| 5 | main's real `http.api` documents, v1 to v2 | **S** public APIs do not survive | **S** 1 of 4 documents survives | **S** no code; its own example loses the header | **S** header has to move into another, encrypted record |
| 6 | a need moves into rows (one database became many) | **S** no such step | **S** forbidden by its own rule | **S** no code | **S** accepted, fails in the run |
| 7 | export, import, choose again | m not built, no kind stored | **S** all tenants go to one database | m not built, no kind stored | m not built, but `is` is stored |
| 8 | rename onto a name that is taken | m overwritten in silence | ok, "kept" is reported | m no code | m overwritten in silence |
| 9 | plugin of one tool is missing: open and upgrade the rest | m whole agent blocked | m whole agent blocked | m no code | ok, a tool is a node |
| 10 | connection stands, the credential below it was deleted | m not seen before the run | ok, seen | m not seen | not testable, rows cannot be deleted in its prototype |
| 11 | required value is missing at activation | ok | m accepted | ok | m accepted |
| 12 | copy an agent with three tools | ok, 1 record | ok, 1 record | ok, 1 node | **S** 4 nodes, 3 links to repair |
| 13 | a model writes a connection it does not know | m nothing separates it | ok in `Edit` | m same list as expressions | m separate field, rule not stated |
| 14 | queries for "who uses this credential" | m recursive path | m needs a parser or an index | ok, one flat path | ok, two flat paths |
| 15 | renaming a slot or a config field changes identities in main | **S** not mentioned | **S** not mentioned | **S** not mentioned | **S** not mentioned |
| 16 | steps with main green after each | S 4–6 are one release | S 5 and 7 are one release | S 5 replaces the engine | m 1–4 are real steps, 5 and 7 are not |

## 2. The hits with evidence

**1. Computed fan-out.** A says "data may choose among pinned calls *by name* (`Wish.tool`)", but its only fan-out, `each`, makes every wish with an empty tool name (`more/src/lib.rs`, `tool: String::new()`) and the engine
takes the first call for an empty name (`turns`, `|| w.tool.is_empty()`). Two calls `eu` and `us`, two items: `missing=[] prod=["for eu", "for us"] stage=[]` **[run]**. Accepted, and the second tenant's row is written into the first tenant's database.
Repair: refuse an empty name when there is more than one call, and a field that says where the name stands in the item. Cheap (one argument, one check). What stays: each database repeats the whole call, so one change of the SQL is N places in the document; B and E have one.
In C the author writes `Named<Use<Database>>` and looks the name up himself. It works, but a fixed row that names `mars` is not in the list of wrong things; it is one more "example": `ends: fails: no database mars` **[run]**.

**2. Row edits.** Same generator for A and C (seed 42, 20,000 documents, 1–5 edits, new rows take the first free name). B's own test was run again: 48,906 accepted, 0 wrong.
- C stores rows in `data` under names and the connections beside them by address. That is `Keyed`, which B built and disproved (its number: 1,468 of 8,259). In C's real code: `row a (sql `new`) runs on res_a` **[run]**: delete a tool, add a new one, and it owns the old connection. 26 % of the accepted documents.
  Repair: a row becomes a record with its own sources, as in B. That changes the stored form, `open`, every address and the upgrade steps; the node contract stays. This is a borrowed mechanism, not a small fix.
- A moves the whole call, so a connection never leaves its row. But nobody checks that `as` is unique. Two tools named `run`, one on `stage` without approval, one on `prod` with approval: `missing=[]`. In one order the wish runs at once on `stage`, in the other it asks for a yes for `prod` **[run]**.
  So the order of rows decides the database *and whether a person is asked*. Repair: one uniqueness check. Cheap.
- C with the same name twice: a JSON object. C's own parser keeps both and the check then refuses. `serde_json` (used by main) keeps the last one without a word, so one tool disappears. Also, `definition` is `JSONB` (`0003_workflows.sql`) and `serde_json` runs without `preserve_order` on purpose
  (`Cargo.toml:175`): **the order of C's rows is not stored at all.** A person who moves a tool up gets it back where it was.

**3. A need that does not exist.** Postgres behind a tunnel, stored as `tunnel` where the form says `via`: A `missing=[]`, the query ran on `far/d` directly, without the bastion **[run]**. C reads `/tunel` and gives `through = None` **[run]**.
B: `no place /tunnel for its source`. E: "`postgres.database` has no need `tunnel`". The same gap makes a wrong upgrade invisible in A: `need("auth", "logn")` compiles, the record gets `with.logn`, and the API is then called without an account: `Ok(Done)`, `headers=[[]]` **[run]**. B refuses this in the compiler and E at admission.
A has a second gap here: `missing` knows verbs only; for a stored connection it answers ``no verb `?` in this build``, so nothing checks a resource or credential when it is saved. Repair for A and C: refuse unknown keys and addresses; for A also run the walk over connections. Cheap.

**4. Variant switched, source left** (git merge: one side edits `data`, the other `sources`). C: `{"nobody":{}}` with a source at `/auth/account/account` is accepted, `signer = None`; `header` with both sources takes the old key **[run]**. The document shows an account and the request goes out without it.
Main's rule (#1256) that every source needs a `null` of its own in `data` would stop this; C's loader creates the missing place instead (`Json::put`). Repair: keep `NodeParameters::new` as the only door. Cheap.

**5. `http.api` from main.** All four show S5 on an invented v1 (`url` plus one token). The real one has eight slots and `api_key_header` **beside** them with a default (`crates/plugin-http/src/api.rs`), so the header name is stored whether or not a key is used.

| stored v1 document | A | B (steps written as well as `Step` allows) | E |
|---|---|---|---|
| public API, default header | v2 without `sign_in`; run: "`sign_in` has no choice" | variant `key` is made out of the header: "choose a core.api_key" | ok |
| bearer, default header | ok; the header lies unused in `signed` | two variants: "exactly one variant expected" | ok, header left in `data` |
| API key, no header stored | ok | accepted before the run, then `/auth: /key: /header: missing` | needs a new credential type |
| API key with `X-Acme` | ok | ok | `problems=[]`, `X-Acme` stays behind unread |

- A: `Set` works in `args.data` only; no step can choose a variant. The commonest document, an API without login, needs a hand edit. Repair: one step `choose("sign_in", "public")` that applies when nothing is chosen. Cheap.
- B: `MoveIf` tests the kind at the *same* address, and `Set` and `Move` create the way to their goal. "The header goes along only if the key does" cannot be said. Repair: a condition on another address for every step, plus "only if the variant exists". Middle: it is a small language now, and the compile-time check must follow it.
- E: "Fields of an alternative (header name) live in that credential's own form" **[text]**. So a value of a resource row has to move into a credential row whose `data` is sealed, and one key used by two APIs with two header names must become two credentials. A step works on one record. This follows from "one ability slot takes both".
  Repair: a second slot and the header in the config, which gives back the "at most one" rule that E had removed; or a migration written by hand in the credential service.
- C: "Not compiled: upgrades" **[text]**. Its example `.case("/auth", "header", &[("/api_key", "/key")])` drops the header name although `Header { name, key }` needs it.

**6. A need moves into rows.** This is the most likely change of a node that grows. v1: one database and a list of statements. v2: each row has its database.
- E: `group_need("db", "dbs", "main")` gives a table with one name, but the rows have no name to pick. `problems=[]`, then `/rows/0/db: text expected, got null`, for fixed and for computed rows **[run]**. Its own green test hides it: the *v1* document there already has `"db": "main"` in each row (`engine/tests/trial.rs`, `s5_…`).
  For computed rows no step can help ("computed rows cannot be rewritten", §12.1 **[text]**). Repair: a row without a name takes the only member of the table. Cheap, and it also removes half of weak point 1.
- B: "a step may not carry anything from one row to another" is a compile error, and there is no step from a plain list to rows. `Move /targets → /to` compiles, says "moved", and the result is refused: "data stands where only a connection or a record can be" **[run]**. Every existing workflow with that node is then edited by hand.
  Repair: `ListToRows { name_from }`, "one need into every row", and for a computed list a way to make the `each` template. Middle: three step kinds.
- A: no step from `On` to a list of calls; the steps are `value, need, into, value_into, set`. Repair needs a step that builds a whole call. Middle.

**7. Import in B.** `Record::open` turns a `pick` into `{"kind":"open","hint":"export: one of eu, us"}`. The field `by` and the names are gone. The person who imports "chooses again" one database. Result: `before the run=[]`, both tenants inserted into `eu`, `us=[]` **[run]**. Accepted and wrong, by the way the design itself provides.
Repair: keep `by` and the names and open each member. Cheap. A, C and E have not built import. A (`{"res": id}`) and C (`{"path", "connection": id}`) store no kind, so an export has to look up every id and an offline reader sees only ids; B stores `of`, E stores `is`.

**8–11.** A: `{"name":"old","table":"typed"}` becomes `{"table":"old"}`. E: `label: "typed"` becomes `"old"`. Main today keeps the value and says why (`KeepReason::Taken`, `crates/workflow/src/upgrade.rs`), so this is a step back. E's `remove("/to")` also deletes the source of `/total` (text prefix, not segment) **[run]**.
A stops half way in the agent (`versions 2 1 1` after an error, on a `&mut` record). B says "no component" for the whole agent. A and C see a deleted credential under a live connection only in the run: `missing=[] run="`b` does not exist"` **[run, A]**; for C the workspace table has no such link.
B and E accept a query without `sql` before the run; Nebula's schema check exists already and has to stay in the path, therefore minor.

**12. E's agent is four nodes** (read, not run: the prototype has no `in`). Tools point back with `"in": "help"` **[text]**. Copy the agent and the copy has no tools and is valid; copy all four and three `in` must be rewritten. Node keys are unique per workflow (`crates/workflow/src/validate.rs:82`) and the key is the name the model sees, so the copies become `refund_2` and a goal text that says "refund" is wrong.
Delete the agent and three nodes hang. `NodeDefinition` does not refuse unknown fields (`node.rs:18`), so an older server does not see `in`: a tool with only fixed parameters is then a node without an incoming edge. `in` is not in `Placed` and not in any test. Repair: a separate tool name, copy and delete as a group, a raised `schema_version`. Middle.

**13. Models.** Only B has an answer in types: `Edit` has no variant that carries a connection, a copy by a machine opens its needs. Its limit: `Edit` has no variant for `each` and `pick` either, so nobody, not even a person, can build document 4 with it; and a whole document as text goes around it (B says so).
In A, C and E an id that exists in the workspace and fits by kind is accepted from whoever wrote the document. An id that does not exist is refused by all. An id put into `data` never becomes a connection in any of the four.

**15. What all four forgot.** In main a connection's identity contains the *names* of its slots: `SlotIdentity::Structural` is a list of `(slot, credential)` pairs (`crates/resource/src/dedup.rs:59`). It goes, with the fingerprint of the config, into the digest of every operation (`effect_driver/journal.rs:2563–2580`, "occurrence mismatch, and nothing is sent")
and into `shared_resources.slot_identity` (`0007_resources.sql`), on which subscriptions, events and deliveries hang. So `bearer → login`, `bearer → sign_in` or `bearer → /auth/account/account`, or `url → base_url`, gives a *new* shared resource without the old subscriptions, and an operation in flight does not match.
Renaming a need, the very thing S5 asks for, is therefore not only a document change. Repair for all: identity by credential and a stable slot id, or a migration of both tables in the same transaction. Middle; it has to be in every plan.

## 3. Places, editor, queries

**Stored places a person must change** **[count]** (an address in `sources` and its `null` in `data` are two places)

| Edit | A | B | C | E |
|---|---:|---:|---:|---:|
| choose two databases (new node) | 2 | 4 | 4 | 2 |
| `http.api`: key with header → OAuth2 | 1 | 3 | 3, leftovers accepted | 1, header name lives in the credential |
| copy an agent with three tools | 1 | 1 | 1 | 4 nodes + 3 `in` |
| rename a tool with one connection and one fixed value | 1 | 1 | 2 | node key, `in` unchanged, prompt text |
| move a tool up | 1 | 1 | not storable | 1 |
| change the SQL of a computed fan-out over N databases | **N** | 1 | 1 | 1 |
| rename a member `eu` | 1 | 1 | 2 | 1 + every fixed row |

**Editor.** Today's client has no control for slots at all (`apps/client/src`, 3,190 lines: no use of `slot_bindings`), and `FORM_SCHEMA.md` says "A credential of a resource is not a field of its form". New features needed:

| | Features | Number |
|---|---|---:|
| A | need panel; a choice whose need is in `with` and whose value is in `args`; list of calls; form inside a form; holes. Lost: a condition between a need and a field | 5 |
| B | need inside the form; union with needs; rows of records; nested call; model places; `each` and `pick`; choose again after import | 7 |
| C | need inside the form; union with needs; named rows; nested component with `open` and approver; rehearsal screen | 5 |
| E | need panel (the API is documented already); table of names with a `Pick` list; member nodes on the canvas; model places | 4 |

**Unions.** Main stores `{"mode": .., "value": ..}` for every union and calls the tagging fixed (`FORM_SCHEMA.md:189, 505`); 69 `.rs` and `.md` files contain both keys. B replaces it and says so, but counts 10 files. C (`{"account": {..}}`) and E (`{"table": {..}}`) store the new form too and do not list it: every stored union breaks.
A leaves plain unions alone and adds a third form `{is, with, args}`.

**"Who uses this credential."** Three tables for all (`workflow_versions`, `resources`, `credentials`), and one more round for "which workflows, through a resource". The credential row keeps its `data` sealed as `BYTEA`, so every design needs a new open column for its needs; only E says so. SQLite has no recursive JSON path.
E: `slot_bindings.*.id` and `.*.each.*.id`. C: `sources[*].connection`. A: any depth under `with`; it plans an index table, then it is one query. B: rows, `each`, `call` and `among` nest, and plain user data stands inside the same tree, so a path query also finds a value `{"id": "res_X"}`; it needs the Rust walk or an index table.

## 4. The way from main 0.47.0

**Counted in main** (`1b7ee9e`): 286 implementations of the twelve kind traits (148 of them in `crates/engine`, all but 5 in tests; `StatelessAction` alone 178), 211 `impl Action`, 184 `impl Provider` (18 outside tests), 51 `FromWorkflowNode`, 51 `HasCredentialSlots`; `ActionResult` in 163 files, `slot_bindings` in 33, `credential_bindings` in 27; 54 tables.
All four delete these traits, so all four rewrite the 286. E changes the least per item (same split, other signature); A and C also rewrite every vendor client into requests.

| | Green steps | The one big step | Stored data that breaks | Price, my estimate |
|---|---|---|---|---|
| A | 1–3 beside the old code | 4–6: document, compiler, engine, plugins together. A says so | all nodes, triggers, resources; runs must drain | high |
| B | 1 and 3 | 2 rewrites the rows while the old traits still ask for slots: an adapter from `/x` to slot `x` is needed and **not listed**; then 5 + 7 | all of A's, plus every union | high |
| C | 1–2 | 3–5. The adapter covers `StatelessAction` only (178 of 286); stateful, agent and trigger nodes stop | all of B's; order of rows | highest ("the most expensive way of the five") |
| E | 1–4. `slot_bindings` stays: `is` and `each` can be added and old documents still read | 5 + 7: dispatch of every node | triggers (`config: Value`), unions; nodes not | middle |

Not in any plan: whether *old versions* in `workflow_versions` are rewritten (they are tied to a frozen plan by id) or read through an adapter; the check `record_format = 'graph_v1_json'` in `executable_plan_revisions`; hit 15.

| Work already merged | A | B | C | E |
|---|---|---|---|---|
| **#1291** manifest, all missing at once | kept; the site must learn a path into calls | becomes a report of the bound record; resolver rewritten | same as B | **kept**; one more field, the member name |
| **#1292** upgrades (711 lines in `workflow`, 566 in `action`, 308 in `api`, 394 in `client`) | thrown away: new steps, no list of changes, taken values overwritten | rewritten; the report is kept; `ReplaceValue` and the care for secrets are missing | promised, no code | extended by four need steps; must take back "keep" |
| **#1256** `data` + `sources` | kept, one new source `hole` | becomes `Record`; no numbered address above a need; nested records | kept, one new source and `open`; its checks are bypassed in the prototype | **kept as it is**, one new source `model` |

## 5. The documents (1 two databases, 2 `http.api` with a key and then OAuth2, 3 agent, 4 computed fan-out, 5 trigger; ids shortened, some keys invented)

```jsonc
// ── A ──
{"verb":"pg/copy_table","v":2,"with":{"on":{"res":"r1"},"into":{"res":"r2"}},"args":{"data":{"table":"orders"}}}                                                         // 1
{"kind":"http.api","v":2,"with":{"sign_in":{"is":"key","with":{"by":{"cred":"c1"}},"args":{"data":{"header":"X-Acme"}}}},"args":{"data":{"base_url":"https://a"}}}          // 2
{"kind":"http.api","v":2,"with":{"sign_in":{"is":"signed","with":{"by":{"cred":"oauth"}}}},"args":{"data":{"base_url":"https://a"}}}                                       // 2, OAuth2
{"verb":"ai/agent","v":1,"with":{"model":{"call":{..}},"tools":[{"as":"find","call":{..}},{"as":"stats","call":{..}},{"as":"refund","approve":"role:ops","call":{"verb":"stripe/refund","v":1,"with":{"on":{"res":"r3"}},"args":{"data":{"order":7},"sources":[{"at":"/cents","hole":"cents"}]}}}]}}  // 3
{"verb":"more/each","v":1,"with":{"act":[{"as":"eu","call":{"verb":"pg/execute",..}},{"as":"us","call":{"verb":"pg/execute",..}}]},"args":{"data":{"items":null,"at_once":2},"sources":[{"at":"/items","node":"list","take":"/rows"}]}}  // 4: `us` is never called
{"verb":"gmail/new_mail","v":1,"with":{"on":{"res":"r4"}},"args":{"data":{"label":"INBOX"}},"every":"1m"}                                                                   // 5
// ── B ──
{"use":"pg.copy","v":1,"data":{"from":null,"to":null,"table":"orders"},"sources":[{"kind":"use","path":"/from","id":"r1","of":"postgres.database"},{"kind":"use","path":"/to","id":"r2","of":"postgres.database"}]}
{"use":"http.api","v":2,"data":{"base_url":"https://a","auth":{"key":{"header":"X-Acme","key":null}}},"sources":[{"kind":"use","path":"/auth/key/key","id":"c1","of":"core.api_key"}]}
{"use":"http.api","v":2,"data":{"base_url":"https://a","auth":{"account":{"account":null}}},"sources":[{"kind":"use","path":"/auth/account/account","id":"oauth","of":"github.oauth2"}]}
{"use":"ai.agent","v":1,"data":{"model":null,"goal":"g","tools":null},"sources":[{"kind":"use","path":"/model",..},{"kind":"rows","path":"/tools","rows":[{"name":"refund","data":{"approve":true,"call":null},"sources":[{"kind":"call","path":"/call","call":{"use":"stripe.refund","v":1,"data":{"api":null,"order":7,"cents":null},"sources":[{"kind":"use","path":"/api",..},{"kind":"model","path":"/cents","about":"how much"}]}}]}, ..]}]}
{"use":"pg.fan","v":1,"data":{"to":null},"sources":[{"kind":"each","path":"/to","over":"$node.list.rows","name":"$row.id","row":{"data":{"db":null,"sql":null},"sources":[{"kind":"expression","path":"/sql","text":"$row.sql"},{"kind":"pick","path":"/db","by":"$row.db","among":{"eu":{..},"us":{..}}}]}}]}
{"use":"gmail.new_mail","v":2,"every":"1m","data":{"gmail":null,"label":"INBOX"},"sources":[{"kind":"use","path":"/gmail","id":"r4","of":"http.api"}]}
// ── C ──
{"component":"pg.copy","v":1,"data":{"from":null,"to":null,"table":"orders"},"sources":[{"path":"/from","connection":"r1"},{"path":"/to","connection":"r2"}]}
{"component":"http.api","v":2,"data":{"base_url":"https://a","auth":{"header":{"name":"X-Acme","key":null}}},"sources":[{"path":"/auth/header/key","connection":"c1"}]}
{"component":"http.api","v":2,"data":{"base_url":"https://a","auth":{"account":{"account":null}}},"sources":[{"path":"/auth/account/account","connection":"oauth"}]}
{"component":"ai.agent","v":1,"data":{"model":null,"goal":"g","turns":5,"tools":{"find":{..},"stats":{..},"refund":{"component":"stripe.refund","v":1,"form":{"connection":null,"order":7},"open":["/cents"],"approver":"role:ops"}}},"sources":[{"path":"/model",..},{"path":"/tools/refund/form/connection","connection":"r3"}, ..]}
{"component":"pg.fan","v":1,"data":{"dbs":{"eu":null,"us":null},"rows":null},"sources":[{"path":"/dbs/eu","connection":"r1"},{"path":"/dbs/us","connection":"r2"},{"path":"/rows","from":"list./rows"}]}
{"component":"gmail.new_mail","v":1,"data":{"connection":null,"label":"INBOX","every":60},"sources":[{"path":"/connection","connection":"r4"}]}      // `connection` and `every` are taken names in every form
// ── E ──
{"action_key":"pg.copy","parameters":{"data":{"table":"orders"}},"slot_bindings":{"from":{"to":"resource","id":"r1","is":"postgres.database"},"to":{"to":"resource","id":"r2","is":"postgres.database"}}}
{"uses":"http.api","form_version":"2.0.0","data":{"base_url":"https://a"},"slot_bindings":{"login":{"to":"credential","id":"c1","is":"http.header_key"}}}   // `X-Acme` is inside c1, sealed; OAuth2: only `login` changes
{"id":"help","action_key":"ai.agent",..}, {"id":"find","in":"help",..}, {"id":"stats","in":"help",..}, {"id":"refund","in":"help","action_key":"stripe.refund","tool":{"about":"..","approve":true},"parameters":{"data":{"order":7,"cents":null},"sources":[{"kind":"model","path":"/cents","about":".."}]},"slot_bindings":{..}}
{"action_key":"pg.fan","parameters":{"data":{"rows":null},"sources":[{"kind":"reference","path":"/rows","node":"list","output":"/rows"}]},"slot_bindings":{"dbs":{"each":{"eu":{..},"us":{..}}}}}
{"action_key":"gmail.new_mail","form_version":"2.0.0","parameters":{"data":{"label":"INBOX"}},"slot_bindings":{"service":{"to":"resource","id":"r4","is":"gmail.account"}}}   // no place is shown for the poll interval
```
A filter on the *event* (not a parameter of the request, like `label`) has no stored place in any of the four.

## 6. Attacked and not broken (by my tests or by their own suites, which I ran again: all pass)
- **All:** an id or an expression written into `data` never becomes a connection; an id that does not exist is refused.
- **A:** moving, copying and nesting whole calls; `used_by` finds ids in variants and in tools; a hole cannot reach a pinned value; each tool is upgraded by its own steps, holes included.
- **B:** double row names, sources without a place, a left-over need, a deleted credential two levels down, a taken name in an upgrade; 0 wrong rows in 100,000 documents.
- **C:** a request that is already committed does not depend on the edited document; a text that looks like a choice stays a text.
- **E:** unknown slots, wrong `is`, unknown names in computed rows (refused before anything is sent), reordered rows, two groups of one type (compile error), a login of another kind in a split.

## 7. What this means for D and G (my view)
D: B and E are close. B is the safest against edits, E the easiest to read, query and import; both fail real upgrades, and B's repairs are the larger ones. A is good after four cheap checks. C has to take B's rows before it can be compared. G: E, then a gap, A and B, then C.
