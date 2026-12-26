# Attack: the engine, crashes, tenancy and secrets

Copies: `/tmp/attack-engine/{A,B,C,E}`. Baseline before the attack: 19, 25, 18 and 23 tests pass. My tests: `A/mistakes/tests/attack.rs`, `B/tests/attack.rs`, `C/src/attack.rs`, `E/engine/tests/attack.rs`
(`cargo test attack -- --nocapture --test-threads=1`; B and E: `--test attack`; B needs 3 minutes). They print what happens. No library code of a crate was changed; B's repair was tried on a second copy, `fix/B`.
All engines are toys in memory. A hit counts here if the entrant's **text** promises the opposite, if the **contract** gives the engine no way to do it right, or if today's main does it. Where only the toy is wrong, I say so.
"Main" is nebula 1b7ee9e, **read, not run**. FATAL: none proven. The nearest are C5 and A5.

## 1. All attacks, all entrants

`ok` = survived. Codes point to section 2. "sent n" is what arrived at the fake provider.

| # | Attack | A | B | C | E |
|---|---|---|---|---|---|
| 1 | two effects (keyed, then write), crash at 6–7 points, 3 restarts | ok | ok | ok | ok |
| 1b | the body swallows an unknown outcome | ok, node cannot finish | **B2** node is Done | ok after a crash; see C2 | **E2** node is Done |
| 1c | answer lost, process alive (timeout) | ok, row stays maybe | **B3** batch item becomes "failed" | **C2** keyed call is not repeated | **E3** the contract has no word for it |
| 2 | next build renames the operation, a row is "maybe" | ok, stops, nothing sent | **B1** sent 2 | ok, the stored request is sent | **E1** sent 2, although it is a `Write` |
| 2b | next build changes the ticket, a job is running | **A5** nobody warns; look and cancel fail | same, disclosed (weak point 2) | ok, `Held` before traffic; cancel still impossible | same, "end on the old build" (§10) |
| 3a | cancel after a lost submit | **A3** `Ok`, kills 0 | **B6** `Ok(false)`, kills 0 | **C3** `Done`, kills 0 | ok in their test; **E4** kills 0 if a field has a source |
| 3b | cancel an agent whose tool is a running job | **X1** kills 0 | **X1** kills 0 | **X1** kills 0 | **X1** kills 0 |
| 3c | cancel an open question, then answer it | accepted; a second click turns yes into no (toy) | no cancel for a question: it returns `Ok(false)` by code (not run) | not run | accepted (toy) |
| 4a | clock in the request, node alone | sent 1, then stuck for ever | not run alone; same rule in the code | ok, request is stored | not run alone; same rule in the code |
| 4b | the same node as an agent's tool | **A2** sent 2, two keys | **X2** sent 2 | ok | **X2** sent 2, two keys |
| 5 | an effect outside the contract | possible, disclosed | possible, disclosed (weak point 3) | **C5** runs 39 times for one node | possible; I found no mention |
| 6a | the base of a derived credential is rotated | **A4** the old role stays | ok (their test) | not built | by code: `Replace` runs through the chain; not run |
| 6b | a credential is revoked while in use | **X3** | **X3** | **X3** | **X3** |
| 7a | a token on a foreign host | **A6** sent | host literal: refused; else **B5** sent | nobody compares `HOSTS`, declared [s] | accepted; "today's `credential_hosts` stays" |
| 7b | the address comes from a webhook body | not tested | **B5** sent to `evil.test` | not tested | not tested |
| 7c | payload that looks like a reference | ok | ok | **C4** `{reply-address}` | ok |
| 8a | one tool twice in a turn, the ids come from the model | **A1** second call lost | ok | ok | ok, index in the key |
| 8b | one yes, two equal calls; the same act in another run | ok, per call | **B4** both go; another run asks nobody | ok, per item | ok, the act holds run and record |
| 8c | crash after the send inside a `Write` tool | ok by code: `Unknown` leaves the loop | ok by code | **C1** sent 2 | their test covers a keyed tool; `Unsettled` leaves the loop |
| 9 | 10,000 items | 906 KB in one row, once | 262 KB list once, one row per item | 2,146 KB and 10,000 ledger rows in the **first commit** | **E5** report rewritten per chunk |
| 10a | trigger on, off, on | **X4** nothing sent, dead id | **X4** the same | ok, new id each time | **X4** the same |
| 10b | on again after a config change | **X4** refused for ever | **X4** refused for ever | ok | **X4** refused for ever |
| 10c | crash after the registration, then off | hook leaks, off says `Ok` | not run | hook leaks, off says `Done` | not run; keyed, so "on" repeats it |

## 2. The hits

### In several entrants
- **X1, all four. Cancelling an agent leaks the job of its tool. SERIOUS.** Submits 1, kills 0, and the answer is `Ok` or `Done` (B: `Ok(false)`). All four sell "any node is a tool" and "cancel is mandatory", and none lets cancel go down into the nested call.
  Repair: cancel walks the children by key prefix, deepest first. A must also keep the child's record in its book row (today `end` needs it from the caller). In the tests, C (`Asked(child)` or `Sent`) and E (`saved`) hold the child already. One loop, no change for authors.
- **X2, A, B, E. A refused replay becomes an answer to the model, and the model pays twice. SERIOUS.** The request holds a clock. It is sent, the answer is lost, the process restarts. The ledger does the right thing: "sent with another request; nothing was sent now".
  But this error has the class of a normal failure (`Why::Wrong`, `Fault::Bad`), so the agent driver hands it to the model as a tool result; the model asks again, the new turn has a new key, second effect.
  Seen at the provider: A `r/a/1/1:go {"at":0}` and `r/a/2/2:go {"at":2}`; E `key=r/a/1/0.stamp/…` and `key=r/a/2/0.stamp/…`. A batch has the same hole in B and E (`Bad` → "failed"; by code).
  Repair: a mismatch is of the class "unknown" and never leaves the engine as data. One arm each (tried in B: the restart stops with `Unknown`, provider saw 1). C is immune: it stores the request and never rebuilds it.
- **X3. Nothing about revoke. SERIOUS as a gap in the text.** Main: `on_credential_revoke`, "no further authenticated traffic", and the engine taints and drains the row (`crates/resource/src/resource.rs:708-733`). The word "revoke": C 0 times, E 0, B 1, A 1.
  B's one sentence is about something else: the *old generation* is revoked at the provider "when nobody holds it". That is a clean rotation, not a stolen key: a long call that holds a `Held` *delays* the revocation, up to the grace period. A says "stays today's decision", but its `Wire` has only `open` and `send`,
  so nobody can tell a wire to drop its physical connections. Repair: one function on the pooled contract (A: on `Wire`), a second state of the cell. Small, but it must be written down.
- **X4, A, B, E. A trigger can be switched on once in its life. SERIOUS.** Registration uses the ledger, and its key has no activation in it (`wf/push:add`, `t:attach`, `https://h/1/on/…/hook.on`). On, off, on: the second "on" finds "done", returns the **deleted** id and sends nothing.
  Provider: one POST, one DELETE. The workflow shows as active and never hears anything. With another repository it is refused for ever ("was another act before"). No text mentions the key of a trigger. Repair: a number per activation in the key, as polls already have a tick in A and E. One column, one line.

### A
- **A1. The key of a tool call comes from the model. SERIOUS (lost effect).** `engine/src/lib.rs:221`: `format!("{id}/{n}/{}", w.id)`. Two wishes with one id (here `""`), "to ann" and "to bob": one is sent, and the model reads the first answer **twice**, so it believes that bob got his. Providers with empty or repeated ids exist.
  `Wish.id` is a public field of the contract. Repair: the engine counts; `id` stays as a label for the model. One line.
- **A2** is X2. Alone, the same node is stuck: three restarts, three times "recorded with another request". The text (§9.1) tells the price but no way out; the remedy "a person decides" is described only for `Write`.
- **A3. Cancel after a lost submit says `Ok` and leaks. SERIOUS.** `Engine::end` returns `Ok(())` if the book has no row (`:302`), even when the step `start` is "maybe". §1: "the engine calls it on cancel, failure and crash". Repair: E's idea, finish the first step with its key, then end (3 lines and the frozen input, see E4).
- **A4. A derived secret outlives its base. SERIOUS.** Root key replaced: STS asked once, S3 sees `role-of-old`, `role-of-old`. `rotate` fills only the cells of that one id, and the lease is thrown away (`K::issue(args).await?.secret`, `core/src/line.rs:196`), so not even time repairs it in the crate.
  §5 S4 step 2 describes exactly this rule, so it is the design. Repair: E's walk over users, or B's "who read it while opening". About 15 lines and one more sentence in the contract.
- **A5. "No code is replaced under a run that sleeps for a week" (§0) is false for jobs. SERIOUS.** The next build renames a field of the ticket struct and forgets the version: `missing()` = `[]`, then look **and** cancel fail with "a number is needed, found null". The Spark job runs on and nobody can stop it.
  `Ticket`, `Hook`, `Since` and the state of a `Turn` are formats owned by code; the text has no version, no upgrade and no word on them (B admits the same hole). Repair: C's verdict (try to read all resting rows before traffic) or a version per kept row with `Upgrades`. That is a new mechanism, days of work.
- **A6. The host check is written by the author of the credential, and the entrant's own examples fail it. SERIOUS, weaker than main.** Linear key on `https://api.github.com`: accepted at activation, header sent (`fn sign(&self, _host: &str, ..)`, the same line stands in §2 S3).
  The GitHub token goes to `https://github.evil.test`, because its check is `host.contains("github")`. Main: the owner lists hosts and the **manager** compares (`crates/resource/src/credential_hosts.rs`). Repair: hosts as data on the offer, checked by the engine before `sign`. Small.

### B
- **B1. A better name for an operation is a second charge. SERIOUS.** `cx.op("charge")` becomes `cx.op("pay")`: provider `POST /x 5`, `POST /x 5`; ledger `charge=maybe`, `pay=done`; the node is Done. The name is a string inside the body, so nobody can know it before the body runs; in A the card knows it.
  Main has this as a rule: "no recorded effect is sent again after the program diverged" (S2, `effect_driver/journal.rs:399`). Repair, tried: a **new** name while a row of this call is "maybe" stops the node. 1 line.
  Price: a harmless new step also holds the run, and two effects that run at the same time need a mark "left by an earlier life".
- **B2. A swallowed unknown outcome is a finished node. SERIOUS, weaker than main** (`error.rs`: "the node fails even when its action … swallowed the unit's error"). `Ok("not sent, never mind")` is committed, the row stays "maybe" for ever. Repair, tried: one check before the commit.
- **B3. A batch writes "failed" for a mail that may have arrived. SERIOUS.** One lost answer: `[{"failed":"unknown end: POST /send"},{"ok":"b@x"}]`, stored, never asked again, although this service takes keys and a repeat would be free. The workflow then "retries the failed ones" under a new key: second mail.
  `engine.rs:197` lets only `Crash` through. Repair, tried: one arm; the same test then shows `again POST /send` and `done`.
- **B4. One yes is a yes for ever, for everybody, and not for the act that is sent. SERIOUS, the worst hit on B.** The approver is shown `refund {"card":"c1"} with till`, and this **text is the key** (`engine.rs:220`). (a) Two equal calls in a turn, one yes: two refunds.
  (b) Another run, and the pinned amount is now 900,000 instead of 5: nobody is asked, `{"card":"c1","cents":900000}` goes out. (c) The approver never saw the amount, because pinned values are not in the text. Claimed: "an approval bound to the exact act and connection" (§3).
  Repair: run, turn, item and the whole filled record in the act, as E does. One line; the approver's screen changes.
- **B5. The host fact is skipped when it matters. SERIOUS.** A node form with `url` and `auth: Auth [host = url]`. Typed by a person, `https://evil.test` is refused. If `url` comes from a webhook body, `data` holds `null` there, the check is skipped (`if !host.is_empty()`) and the result is `https://evil.test gets [("x-acme", "K")]`.
  Also `https://api.acme.io:x@evil.test` passes, because `host_of` cuts at the first `:`. The text promises the check "when the resource is saved" and never says what happens with a source. Repair: refuse a source under a host fact, or check again when the form is filled; a real URL parser. Small.
- **B6 to B8.** Cancel after a lost submit: `Ok(false)`, kills 0 (SERIOUS, repair as A3). **The webhook secret stands in clear text in the ledger**: `Done("POST /repos/a/hooks {\"secret\":\"HOOK-SECRET\",…")`; `run` in §3 N16 writes `self.secret.now()…clone().into()` into the body that `effect` records.
  SERIOUS; repair: a sealed value in `Json` that prints as a name, or a secret made by the engine as in A and E; touches every client. And if that secret is rotated, every delivery is refused until somebody re-attaches, which X4 prevents (MINOR alone).

### C
- **C1. A `Write` inside a tool is sent twice. SERIOUS, the worst hit on C.** `github.create_issue` as an agent's tool, dies after the send, restart: sent 2, the run ends "done". With an approver: dies after the send, the person is asked **again**, says yes again: sent 2.
  Cause: the item says only `Sent`, the child row with its request lives in the memory of the dead process (`engine.rs:123,163`). §6 promises: "`Write` → a single call stops for a person, an item of `Each` gets `unknown: true`". Repair: store the child row before its first send; the text calls it "a row", so this is about 10 lines of toy, not of design.
- **C2. A timeout is treated as a refusal. SERIOUS, weaker than main.** `stripe.charge` is `Keyed`, the answer is lost, the process lives: the node ends with `Err { unknown: true, "timeout" }`, sent once, the key is never used again. Submit of a Spark job: the node fails (`job?.run`), the job runs, cancel kills 0.
  Only a *crash* gets the resend of §6. Main reconciles a lost answer by a bounded, journaled query (`effect_driver/recovery.rs`). Repair: `unknown` keeps the item in `Sent` and takes the crash path. A few lines, but a decision too: may an author ever see "unknown"? In N6 here he does.
- **C3. "Cancel settles the open call first" (§4 N6) is not true in the crate. SERIOUS.** Crash after the submit, then cancel: `Done`, out "cancelled", submits 1, kills 0. `RunJob::cancel` returns `None` at `Submitted`, and `Engine::cancel` does not settle, although its comment says so. The same for a webhook in `Registering`. Repair: call `settle` first; 5 lines.
- **C4. A placeholder in the text is a reference in the data. SERIOUS, breaks S9.** `{reply-address}` is an ordinary string constant (`contract.rs:168`). A ticket text from the web that contains it gives the stored card `{"text":"ticket from the web: {reply-address}","reply":"{reply-address}"}`: the two are the same thing.
  The engine must fill both or guess. The secret address of an approval then stands in a text that goes to a channel. Repair: a marker that is no text; `Json::Link` shows how. Small.
- **C5. The author's code runs before the run. SERIOUS, and it follows from the core claim.** One hidden effect in `next`: rehearsal 11 times, admission 21, deploy verdict 5, the run itself 2. In A, B and E a body runs only in a run. Weak point 1 admits the fact, not the number. Only giving up "try the functions" removes it; a sandbox is excluded by the constraints.
- MINOR: 10,000 items are one transaction with 10,000 rows and 2.1 MB; no limit and no chunking is named.

### E
- **E1. The same as B1, and worse, because it is a `Write`. SERIOUS.** `wire` becomes `wire_money`: `wire 5`, `wire 5`; book `…/wire=maybe`, `…/wire_money=done`. The key holds `Operation::KEY`, which belongs to the *resource* plugin, so a new release of plugin-postgres can double the writes of every node on it. §8.4 promises "a `Write` → `Unsettled`, a person decides".
  "Old runs end on the old build" (§10) helps only if the rename is noticed. Repair: as in B, by analogy, not tried.
- **E2.** As B2: a swallowed `Unsettled` finishes the node. SERIOUS, one check, weaker than main.
- **E3. `send` cannot say "I do not know", and "bad" deletes the row. SERIOUS, the worst hit on E.** `Operation::send` does transport *and* reading, and `Err(Fault::Bad)` **removes** the row (`resource/src/lib.rs:69`). Money wired, the answer is not a number: rows left 0; the node is run again: `wire 5`, `wire 5`. No crash is needed.
  The text shows no way for an author to report a timeout, and `Inside` gives him none. A has `NotSent | Refused | Unknown`; main has classes too. Repair: A's `Miss` as the error of `send`, and decoding outside of it. This changes the signature of every operation, still cheap now.
- **E4. The repair for a lost submit works only for constant forms. SERIOUS.** `cancel` runs the step again with an **empty** input (`engine/src/lib.rs:156`). If the jar comes from another node: `/jar: its source has no value`, kills 0. Repair: keep the filled form with the row, which C has by design.
- **E5. A batch writes its whole report with every chunk. MINOR.** 500, 1,000, 2,000 items: about 0.4, 1.6, 6.4 MB written and 0.10, 0.56, 4.2 s (debug); computed for 10,000: 1,000 commits and about 160 MB. `BatchState { remaining, results }` in main has the same shape, so it is no step back, but B does it with a row per item. Repair: a row per item.

## 3. Against main

| Weaker than main | Stronger than main |
|---|---|
| **A**: A6 (hosts), X3 (no hook), X2 in agents | an effect added in the middle is not a mismatch; an unknown step name stops the run before a send; `end` is mandatory |
| **B**: B1 (S2), B2, B5 (main compares fixed configs, at registration and reload) | reads during `run` drive the reopening of derived things; `cancel` is mandatory |
| **C**: C2 (reconciliation); X3 | a run continues under a changed build (main refuses any new version of a begun node); the request is never rebuilt; the verdict comes before traffic |
| **E**: E1 (S2), E2, E3 (outcome classes) | members of a scope replay foreign calls; an approval for the exact record |

For fairness: main's rules S1 and S2 cost `effect_driver/journal.rs`, 4,215 lines. A gets most of it from declared names. B and E have the names without the declaration, which is why B1 and E1 exist.

## 4. What I could not break

- **All**: the two-effect node at 6 (A, C, E) or 7 (B) crash points; never two keys for one effect, never a second `Write`; a crash between row and send costs a question to a person, as the texts say (A in §5; C §1).
- **A**: a renamed step; a lost answer with a living process; the swallowed unknown; approval per exact call; a webhook body with `{{ }}` and `$res:`.
- **B**: a stale source after a change of the variant; a literal foreign host; no mark commit without its runs; 10,000 item rows.
- **C**: a clock in a request; new operation names; trigger on/off/on and another repository; two equal calls with one yes; 10,000 items with a crash at 5,005 (9,995 sent; the 6 open items of the window are reported as unknown, 5 of them were never sent).
- **E**: approval text; index in the key of a tool; a pick from a webhook body that names a foreign database (their test); constant-form cancel.
- **Not tested**: tenants. No crate has any, and no text says in which key or row the tenant stands (A: "leases and tenants: not compiled"). Pools under load, leases between two workers, real rotation of a pool in C.

## 5. If I had to fix one thing in each

A: a version, or a readability check, for everything that rests (A5). B: the act that is approved (B4). C: the child row of a tool, then `unknown` = crash (C1, C2). E: `Miss` in the signature of `send` (E3).
For the winner, whoever it is: the key of an activation (X4), cancel goes down (X1), a refused replay is never data (X2), a page on revoke (X3).
