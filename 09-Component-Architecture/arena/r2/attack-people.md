# Attack, round 2: the people who live with it for years

Copies, plugins and tests: `/tmp/people/{A,B,E}/gcal` (`src/lib.rs`, `tests/{live,evolve,ai,kinds}.rs`, B also `edit.rs`). Originals untouched.
Marks: **[run]** a test printed it, **[rustc]** the compiler said it, **[read]** seen in code or text only. S = SERIOUS, M = MINOR, ok = attacked and held.
No hit is FATAL. The entrants' own suites still pass in the copies with my patches of section 3 (A 49, B 67; for E I ran the 49 engine tests, not `foreign`).

**Limits of this report.** I wrote A's plugin from the document alone. Before B's and E's first compile I had already read their library code, so the compiler round trips are not comparable between entrants.
All servers are fakes. E's fake network cannot answer with JSON, so I added a 20-line parser in my copy (test harness only).

## 1. One table

| # | Attack | A | B | E |
|---|---|---|---|---|
| 1 | Google Calendar plugin, lines (rustfmt 140, one form field per line) | **221** | 356 | 282 |
| 2 | Components that a plugin author cannot make right without a change of the contract (in brackets: if he uses the shared HTTP client) | **2 of 8** (3) S | **2 of 8** (3) S | **1 of 8** (1): row 5 |
| 3 | Real answer with fields the author did not list | ok | **S** refused | ok |
| 4 | Webhook that is proved by a plain token, forged letter | **S** starts a run | **S** starts a run | ok, refused |
| 5 | Push channel that ends after 7 days | S, no word for it | S, no word for it | S, no word for it |
| 6 | Sync token refused with 410 | ok, but known only by text: M | the same: M | the same: M |
| 7 | A person edits a poll trigger that is on | M: ignored without a word until off and on | **S** ignored for ever, "off" fails | **S** old cursor is sent to the new calendar |
| 8 | v2 changes the cursor from a text to a record | **S** trigger held for ever, also after off and on | ok, moved | **S** every poll fails; `held()` said nothing |
| 9 | v1 document under v3 | ok [read] | ok [read] | **S** stamped 3.0, second upgrade skipped |
| 10 | One need becomes two, both with the old connection | S, no step for it | S | S |
| 11 | A component is renamed (its key) | S, no alias; document and trigger stop, with a clear text | S, the same | S, the same; the resting trigger is not in `held()` |
| 12 | New kind `cached` plus a mode `shadow run`: lines, crates | 12 lines, 3 crates | **7**, 1 crate | 18, 4 crates |
| 13 | Does the shadow report show what would be sent? | ok, the whole request | **M** `POST /calendars/c/events (37 bytes)` | ok, the operation |
| 14 | Typical mistakes of an AI agent that are accepted (section 4) | **8 of 13** | 5 of 13 | **4 of 10** |
| 15 | Misspelt `approve` on a deleting tool | **S** accepted, `DELETE` was sent | ok, refused | not testable: no JSON is ever parsed |
| 16 | Does the catalog say which components write? | ok, each write with name and class | **S** no, and it follows from the core | S no; repairable for operations |
| 17 | Does the catalog say what a component gives back? | ok | S no | ok (`Node::output`) |

**Admitted and not repaired, by their own words:** A 4, B 1, E 3 plus 2 "not run". By my judgement SERIOUS: A 2 (10,000 results in one row; a model that writes ids), B 1 (a ticket does not know its address), E 2 (`reqwest` inside a `Call`; rotated base and foreign host not run).

## 2. The plugin: eight components for Google Calendar

Account with OAuth2 and connection; list events; create event; new or changed event (sync token); push channel; free/busy over several calendars and accounts; approval before a series is deleted; `find_slot` as an agent tool.

| | A | B | E |
|---|---:|---:|---:|
| lines, width 140 / 100, one form field per line | 221 / 296 | 356 / 427 | 282 / 325 |
| files | 1 | 1 | 1 |
| public names used (script, some noise) | 57 | 52 | 55 |
| compiler round trips | 2, seven errors (document only) | 1, plus one refusal at bind | 1 |
| things I had to look up in the code | 6 | 5 | 4 |

**Where the document is silent.** I searched all three documents for these names and found none of them.
- A: how a secret is declared (`#[derive(Secret)]`, `Sealed`), what `OAuthApp` is (used, never defined), `post_that_only_reads`, the fields of `Letter`, the `PLUGIN` constant, and how a signature is checked. All seven errors come from this.
- B: how an entry gets into the catalog, `effect_sealed`, `Raw::unsigned`, that answers are read strictly, and that a host-bound login needs an address *field*. The derives of the text do not exist in the crate (it says so).
- E: `json!`, `net::wire`, `Verified::unsigned`, how a plugin registers its nodes.
- All three: how a field called `nextSyncToken` is read into a Rust field. I wrote `#[allow(non_snake_case)]` three times.

**What Google asked for and the contract could not say**
| Google needs | A | B | E |
|---|---|---|---|
| my own event id in the **body** (its form of an idempotency key) | not with the `http` wire: `once_in` writes a *header* [run]; Google does not look there, so a lost answer would mean a second event. Yes with an own wire (79 lines for S3 in A.md) | not with `http.api`; yes with an own client behind a `Gate` | yes, `cx.once()` in `send`, but signing is written by hand |
| compare the plain token in `X-Goog-Channel-Token` | no: `hear` gets neither the secret nor a pass | no: `Raw` keeps the secret; only `unsigned("why")` is left | yes, then one has to call `Verified::unsigned` for something that *was* checked |
| ask a person, then delete, in one component | no: the answer is the output, the body does not go on. Two nodes, and the `if` between them is up to whoever builds the workflow | no, the same | yes, `Wait::woke` |
| `POST /freeBusy`, which changes nothing | yes, not in the document | only as a write with `Repeats::Same` | only as `PostOnce` |

**Hits, all [run] unless said**
- **B, S: one unknown field in an answer is an error.** `B t1 a real answer: Err no field 'kind'`. The macro in B.md section 3 ends with `at.done()?`, and B's own N15 reads the answer of the provider with it.
  Google's list has `kind`, `etag`, `timeZone` and more that nobody writes down. On the day a provider adds one, each trigger that reads it stops. *Repair:* a lenient `read` for answers beside the strict one for forms, one method; the choice must be the default, or authors will get it wrong.
- **A, S: nobody can check a webhook.** `Letter` has a field `signed: bool`. Only tests set it; no code in the crate computes it, and the contract has no place to say which header and which scheme (GitHub, Stripe, Slack and Google differ).
  An author who does not look at `signed` compiles, and the forged letter started a run: `A t3 forged letter starts runs: Ok(1)`. A.md calls `hear` "verify". *Repair:* a constant `PROOF` on `Hears`, required by the compiler, with four or five schemes; a change of the contract, small.
- **B, S: the same letter starts a run in B**, but the author had to write a reason in `unsigned("..")`, so a reviewer sees it. *Repair:* `raw.token(header)`, one function.
- **All, S: seven days.** No hook has a renewal: A `Ends + Hears`, B `accept, detach`, E `register, verify, receive, unregister` [read]. Google channels, Microsoft Graph and Gmail `watch` all end by themselves.
  The trigger then stays "on" and hears nothing. No document mentions it. *Repair:* `fn until(..) -> Option<time>` and the engine registers anew before it; about ten lines each.
- **B, M: a service with a fixed address cannot use a login that is bound to a host.** `acme.login serves only api.acme.io, and this form does not say where it goes`. I had to add a field `base_url` that a person must fill with a constant. Found at bind, not by rustc.
- **E, M: a method that only refuses.** A credential with a sign-in page must still write `obtain`, and the only sensible body is `bad("a person signs in first")`. E.md does the same.
- **A, B, E, M: 410 is a text.** "The cursor has expired" is found with `t.contains("410")`. *Repair:* a status in the refusal, or a `Miss::Expired`.

## 3. Evolution, and a maintainer's new kind

**What the author writes, and what he learns only at run time** [run]
| Change | A | B | E |
|---|---|---|---|
| cursor `String` to a record | `.kept("", "/sync")` compiles and does nothing: *"an object is needed, found "s7""*. Off and on do not help, because the old mark is found again | `.kept(&[Move{"/mark" -> "/mark/sync"}, Set ..])`: the next poll sends `sync=s7` | no step exists. `held []`, then each poll: `/quiet: yes or no expected, got null` |
| one need into two with the same connection | no step. After `need("on","writer")` the saved node waits for `reader` | the same | the same. `split_need` chooses *one* of the two by type |
| old name misspelt in the upgrade | compiles, found with the first real document | the same | the same |
| v1, v2, v3 with one upgrade each | steps run one after another [read] | the same [read] | only the first runs: `version (3, 0) data {"title":"s"} kept []` |
| the component gets another key | `no verb 'gcal/create' in this build` | `no component 'gcal.create'` | the same |

- **E, S: upgrades do not chain.** `upgrade()` takes the first entry whose major version fits and then writes the newest version into the record. Two correct upgrades are accepted at registration, nothing is reported, and the document is wrong.
  E.md does not say that an author must rewrite all old upgrades with every release. After ten versions that is ten lists that all have to be right. *Repair:* a loop, about five lines, and a rule for minor versions.
- **E, S: `held()` does not look at poll triggers.** Rule 6 of E.md says it lists "everything at rest". It reads nodes and webhook registrations, not cursors, and it does not report a poll trigger whose component is gone. *Repair:* five lines, plus an upgrade for cursors, which is new contract.
- **E, S: an edited trigger keeps its cursor.** `GET /calendars/home/events?syncToken=WORK9`. With a number as cursor (Gmail, a table id) nothing would refuse it, and events would be skipped without a word (reasoned, not run). *Repair:* A's rule: keep the settings beside the mark and compare.
- **B, S: a poll trigger can never be edited.** The first filled record is kept, later ones are ignored, and the only "off" answers `no hook`. *Repair:* an activation for polls as for hooks, about five lines.
- **All, S: nobody can rename a component.** In ten years names change (a company is renamed, a verb was wrong). *Repair:* `WAS: &[&str]` in the contract and one lookup.
- **All, M: nobody keeps the old shape.** A wrong *old* name in an upgrade is found by a user. *Repair:* a snapshot of the catalog in the repository and a test over it; no change of any contract.

**New kind.** I added a return type / kind `cached` (same call, same answer for N seconds, in all runs) and a mode `shadow run` (everything but writes; recorded answers of the real run are used).
All three needed **no change in any plugin**, and both features ran in all three. Lines in the prototype: A engine 6, core 5, sdk 1. B gate 1, kind 5, engine 1. E resource 2, action 11, engine 4, sdk 1. The lines are long; compare them, do not add them up.
- E's claim "a new kind changes nothing in the engine" holds only for kinds that fit into `Step`. `cached` did not: it needed a new variant.
- A and E stop a shadow run with the full request in the message. B has only a line, a size and a digest, because a request is not data there. That follows from its core, so an operator will never see what would have been sent.

## 4. An AI agent that knows only the catalog

Task: an agent with three tools (find a slot, create an event, delete a series) and a fan-out over the calendars of several people.

**Facts it needs that the catalog does not tell**
| Fact | A | B | E |
|---|---|---|---|
| where connection, data and sources stand in a record; how a tool row and its approval look; how a hole for the model is written | missing (3) | missing (3) | missing (3) |
| which connections exist | missing | missing | missing |
| that `{{ .. }}` in data stays text | missing | missing | missing |
| which components can be a tool | missing | missing | missing |
| how rows choose a connection by name | missing | missing | missing |
| does this component write? | told | **missing** | **missing** |
| what a field means (label, comment) | told, if the author wrote it | no place in `Shape` | no place in `Shape` |
| what comes out; which ports | told | **missing** | told |
| that the model is a *call* with holes named exactly `talk` and `tools` | **missing** | told (a need) | told (a need) |
| **sum** | **8** | **11** | **9** |

B and E say that the real schema crate has labels; main has them. The gap "what a field means" is then a gap of the prototype, not of the design.
In A the *model* does not see the labels either: the tool card says `series: Data(Text)`, and the record has no place for a description of a hole. B and E store an `about` per hole.

**Its mistakes** [run]. "accepted" means the check before the run says nothing.
| Mistake | A | B | E |
|---|---|---|---|
| misspelt optional field in a row of a list | **accepted** | refused with place | refused with place |
| the *id* of a connection where its *name* belongs | **accepted**, refused in the run | **accepted**, refused in the run | refused |
| a hole below a text field (`/series/id`) | **accepted** | refused | **accepted** |
| a writing tool without approval (E: `create_event`, because its delete asks by itself) | **accepted** | **accepted** | **accepted** |
| a trigger as a tool | **accepted** | **accepted** | **accepted** |
| a question as a tool | **accepted** | **accepted** | not run |
| a webhook as a tool | **accepted** | **accepted** | **accepted** |
| `aprove` instead of `approve` | **accepted, and Google saw the DELETE** | refused | cannot be run |
| wrong type of connection; forgotten field; same tool twice; hole at no field; text for a number | refused (5) | refused (5) | refused (4, the last not run) |

Not counted, because no crate has a graph or expressions: a reference to a node that does not exist, and `{{ .. }}` as text. All three accept both.
- **A, S: the record is not closed.** A.md says "an unknown key in `with` is refused". True for needs and for the first level of `data`, false for rows in `data` and for the tool row itself. A misspelt approval is the worst place for it. *Repair:* two checks, a few lines.
- **E, S: E's stored JSON exists only in the document.** There is no JSON parser and no reader for `uses`, `form_version`, `slot_bindings`, `members` in the crate; every test builds Rust structs. So nobody has tested that a document as printed in section 5 of E.md is read, or that a misspelt key in it is refused. *Repair:* a day of work, but it is the part that lives longest.
- **B, S: the catalog does not say what a node gives.** `Entry` has the form and the kept state, not the output. An editor cannot check a reference. *Repair:* one constant.

## 5. The public API as a reviewer reads it

| | A | B | E |
|---|---|---|---|
| exported names | 91 | 99 | 75 + 23 (kinds and HTTP requests) |
| one word, several things | `once`: a class of write, a way to send a key, the id of an event. `Kept`: an open thing; `kept`: an upgrade step; "kept": a word in the report. `Ask` is a request to a service, not to a person | `Call`: a field of a form *and* the stored record. `Step`: an upgrade step, while the text calls nodes steps. `use` in JSON: the component *and* the kind of a connection. `Open`: a kind *and* a source that is not filled | `Operation`: a trait *and* a kind. `Asked`, `Ask`, `Until::Answer` |
| names that mislead | `Step<Again>` (sounds like a loop; it means "may be sent twice"); `Since` for the state of an agent and for a refresh token | `New` is a poll, `Feed` is a poll with an ack | `Only<T>` is not a restriction, it is "one slot called `on`" |
| overlap, could go | `Hold`/`Kept` and `Ticket` both keep an open thing that `Ends` closes | `New` and `Feed` | a node with one request can be written as `Operation` or as `Call`; `Batch` and `Repeat` |

A reviewer of A sees every write in the signature. In B he looks for `cx.op(` in bodies, in E for `.run(` and then for the type of the operation, perhaps in another crate.

## 6. What I could not break
- A: an answer with more fields; the 410 path; a search by POST; a shadow run writes nothing; a wrong connection two levels down in a tool.
- B: moving a cursor to another shape; all strict checks of a document, with the place; `/tools` with two rows of one name; a new kind in seven lines.
- E: seven of eight components are right without touching anything outside the plugin; the forged letter; a name that is not among the bound ones; a member of the wrong type; one crate per plugin with the sdk only.
- All: no repair of round 2 broke in my plugin. A lost answer was asked for again under the same key in all three, and a restart never sent a write twice under a new key.

## 7. Whom I would work with for ten years

**E.** In it a stranger got seven of eight components right without asking the core team for a change, and the eighth (a channel that must be renewed) fails in all three. In A and B a checked Google webhook and "ask, then delete" need a change of the contract as well. E's hits here (cursor after an edit, chain of upgrades, `held()`, closed JSON) are checks and loops, not claims.
It also accepts the fewest mistakes of a machine.

**The strongest argument against my choice:** in E nobody can see what a `Call` writes until it has run: not a reviewer, not an operator, not a model that has to decide whether a tool needs approval. A has this in the signature, for every component, and needs a fifth fewer lines for it.
Putting `Does` into E's catalog repairs it only for single operations. And A's gaps are one constant (how a webhook is proved), one function of the http wire (key in the body) and one more way to go on after a question. If A closes them, and closes its record, I would have to think again.
The second argument: E's stored documents, the thing that really lasts ten years, have never been read by any code.
