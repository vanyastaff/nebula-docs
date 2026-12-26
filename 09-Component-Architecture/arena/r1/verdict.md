# Verdict of round 1

**C leaves.** A, B and E stay; the distance between those three is inside my noise and I claim no order.

Read: FACTS, TRIAL, the four entrants, the three attack reports, the crates. My copies, logs and repairs: `/tmp/judge-r1` (`x/` = changed copies). No original was touched.
Marks: **[ran]** I ran it, **[read]** I read the code or text, **[tried]** I made the repair or graft in a copy and ran the suites. *Core* = follows from what the design claims. *Check* = a check or a few lines are missing.

## 1. What I verified

I ran all 12 attack suites and the four original suites (19, 25, 18, 23 tests pass). Every printed output I compared matches the reports. The attackers' library code is unmodified except one disclosed function in C.

| Finding that decides something | Result | Kind |
|---|---|---|
| C: 475 of 1,834 accepted documents give a row another row's connection | [ran] true | core of its stored form; the repair is B's rows |
| A: 1,426 of 11,227, printed in the same table row | [ran] true, but **not the same defect**: all are two calls with one name. One uniqueness check: 9,801 accepted, **0 wrong** [tried] | check |
| C: nothing can make a `Wire::Live` | [read] true: `type Live` and `&Self::Live` exist, no function returns one, every wire says `()` | missing piece of the contract, dear |
| C: author code runs before the run | [ran] 11 + 21 + 5 times against 2 in the run. The number is a detail of the toy; "before the run" is the point | core |
| C: a `Write` tool is sent twice after a crash | [ran] true, but only because the child row is in memory; the text calls it a row | check |
| C: `Held` before traffic, stored request never rebuilt, trigger on/off/on works | [ran] true, and only C has them | core, in its favour |
| A, B, E: a clock in a tool's request, lost answer: the model pays twice (X2) | [ran] true | check, see section 5 |
| A: rotated key never reaches a vendor SDK; a derived role outlives its base; a ticket on a second connection is orphaned | [ran] all three true | rule missing in the contract, middle |
| A: the documented crate layout | [ran] E0119; an own `Maybe<On<T>>` compiles | check |
| B: raw SDK behind `Open<L>`, sent twice with 0 ledger rows | [ran] true | **core**: the author holds the live client |
| B: one yes is good for two calls, for another run, and for another amount | [ran] true, 900,000 went out | check |
| B: main's `http.api` documents, 1 of 4 survives; list to rows is refused; import sends both tenants to one database | [ran] true | step language too small, middle |
| B: the attacker's three repairs | [ran] they work; one test of B then fails, because it asserts the old error text | – |
| E: cancel performs the writes; a renamed operation wires twice; a swallowed unknown is "done" | [ran] true. All three closed with 16 changed lines [tried]. Price: one of 23 tests fails, because rows of a dead scope session need a rule of their own | check |
| E: `Bad` from `send` deletes the row, money is wired twice without a crash | [ran] true | signature of `send` |
| E: `Repeat` loses everything when one item fails, and holds one item | [ran] and [read] | signature of `Repeat` |

**New, found by me, on B** [ran, `x/B/tests/judge.rs`]. The frozen list of a computed fan-out is kept under its *address* (`{who}/rows{at}`, `engine.rs:277`). Run: `a -> eu`, `b -> us`, crash after `a`. The next build renames `/to` to `/targets` with a legal `Step::Move`.
The frozen list is not found, the source is asked again, `b` is written to **eu**, and `c`, which was never in the list, is written to us. The same crash without the rename is correct.
Two limits of this hit: it needs a source that answers differently the second time (B's own premise for freezing), and B's text does not say whether a *running* run gets the upgraded record. It is a check, but it stands exactly on B's core claim.

**Where the attackers were unfair or loose**
- E's 133 lines for the upsert contain a whole GitHub resource (25 of 83 raw lines). Without it the raw files are A 20, B 27, E 58, C 79. E and C pay for a named type per request; A and B do not.
- "C5 runs 39 times" counts probes. One run would be as bad.
- The row test was written by B for B: its editor knows nothing of connections. It is still fair to use, because git, import and scripts are such editors.

## 2. Scores

Cheap repairs applied, dear ones priced.

| Criterion (weight) | A | B | C | E |
|---|---:|---:|---:|---:|
| A author (20) | 8 | 7 | 5 | 6 |
| B caught early (15) | 8 | 7 | 8 | 7 |
| C coverage (20) | 8 | 7.5 | 6 | 8 |
| D stored data (15) | 7 | 7.5 | 5.5 | 7.5 |
| E durability, secrets (15) | 7.5 | 6.5 | 8 | 6.5 |
| F Rust reality (10) | 7 | 8 | 6 | 9 |
| G cost (5) | 4 | 4.5 | 2.5 | 6.5 |
| **Total / 100** | **74.8** | **70.8** | **61.5** | **71.8** |

**A, Connection with methods**
- Author 8: 264 lines for the six foreign components, the least; the second use of a right to write is E0382 at the author's line. Real forms (labels, conditions) on function arguments are not shown.
- Early 8: number, name and class of writes stand in the signature; POST as read is E0308. Unknown needs are ignored today (check).
- Coverage 8: N1–N7, N9, N13, N15, N16, N18 run. N8, N10, N11, N12, N14, N17, C1 are sketches; N17 is weak by its own words.
- Stored 7: a row is a whole call, so nothing is joined. But the SQL of a fan-out over N databases stands N times, and there is no step from one need to many.
- Durability 7.5: declared step names stop a renamed write before it is sent. Minus: rotation into SDKs and derived roles, kept tickets without a version.
- Rust 7: real proc macros, foreign verbs work; the layout needs `Maybe<On<T>>`; the macro carries the design.
- Cost 4: steps 4–6 are one release, and it says so.

**B, One form**
- Author 7: one trait, one derive, eight concepts; 338 lines. Requests are read by hand from JSON.
- Early 7: 12 mistakes with good text; but the names of effects are strings inside a body, and nothing asks for a gate around an SDK.
- Coverage 7.5: S13 with `each` and `pick` is the most complete of all. N8, N10, N11, N12, N14, N17, C1 are not compiled.
- Stored 7.5: 0 wrong rows in 48,906 accepted documents. Minus: it fails 3 of 4 real `http.api` documents, forbids one-to-many, and "who uses it" needs a parser.
- Durability 6.5: rotation is the best of the four (reads are recorded, chains work). Approval, batch, host fact and the raw client are holes; the last one is core.
- Rust 8: `impl Component` is touched by no macro, the two-crate check of abilities compiles.
- Cost 4.5: every node, trigger, resource and union changes in the database.

**C, Named Stops**
- Author 5: the one-request node is as short as A's, and `Send` or lifetime errors cannot happen. But 458 lines for the six, and the abort of an upload is written in 9 places (core).
- Early 8: every operation, wait and undo is listed from the types, and a new build is judged before traffic. Minus: POST as read is silent.
- Coverage 6: N7 loops, N11, N12, N14, N17, N18 are sketches; R1, R3, C2, S6, N8 only types; no pool or SDK client can be opened.
- Stored 5.5: rows are the form that B disproved; their order is not kept by JSONB; no upgrade was built although the rules ask for it.
- Durability 8: best of the four in principle: the committed request is never rebuilt. Minus: a timeout is taken for a refusal, rotation is not built, author code runs early.
- Rust 6: E0210 and E0116 in its layout (cheap); purity cannot be enforced (core).
- Cost 2.5: "the most expensive way of the five", its own words.

**E, Thin base**
- Author 6: 17 concepts for a plugin, 29 for all; N1 and N15 are the longest of the four; shortest for SDK, loop and two roles.
- Early 7: a job without `cancel` is E0046; 11 mistakes. Names of operations and POST as read are seen late or not at all.
- Coverage 8: all but C1 compiled, most of it tested, N17 and N18 included. Minus: `Repeat`.
- Stored 7.5: old node documents still read, one flat query for "who uses it", 0 wrong rows. Minus: the header of an API key moves into a sealed credential (core); an agent is four nodes.
- Durability 6.5: after the small repairs still the signature of `send` and the frozen form for cancel.
- Rust 9: 13 real crates, plugins see only the sdk.
- Cost 6.5: four green steps, `slot_bindings` stays; dispatch of every node is one big step.

## 3. Who leaves, and how sure that is

C is 9.3 points behind the next. My noise is about 3, so **this is not a close call**. To survive it would need +2 on author, +1.5 on coverage and +1 on stored data, and the first follows from its core claim. Reasons in order of weight:
1. **Its dear repairs are other entrants' answers.** Rows from B, opening and rotation of a client from A, B or E, two request types from A. What is then its own is the style of the body.
2. **That style costs the author 1.7 times A and buys less than it seems.** A, B and E re-run the body, and at 6–7 crash points nobody ever used two keys for one effect or sent a second `Write` (T01 [ran]).
3. **Its real advantage can be moved.** I moved the main piece into A and E (section 5). In qualifying the reason to keep C was that it dies completely if it goes. That is no longer true.

**What is lost, honestly.** (a) Nobody else can show the *arguments* of a node before the run; a body that awaits cannot be tried with holes. (b) The decision "progress is a stored place, not a body run again" is closed for good.
C has the best answer to a new build under a sleeping run, and main refuses that case today. If the survivors do not show grafts 1 and 2 in round 2, this verdict was wrong on durability.

## 4. What the four agree on

This is probably right whoever wins.
1. One stored shape for nodes, triggers, resources and credentials; a trigger is an ordinary component with needs and upgrades.
2. One declarative list of upgrade steps moves values *and* needs; a tool is moved by the steps of its own component.
3. An id never stands in `data`. Data may choose *by name* among connections that a person bound before the run, never by id.
4. A row is committed before the send and is found by a **name**, not a position. After a crash: same key, or a person decides.
5. A need names a type or an **ability** (`dyn SignHttp`). One alternative of a login, never eight optional slots. A foreign plugin offers the ability without touching plugin-http.
6. The agent returns wishes as data; state and wishes are one commit; a tool is any stored component with pinned connections and open places; a yes belongs to the exact act.
7. The kind is a type with required phases (`cancel`, `unregister`, `verify`). `ActionResult`, the seven handles, the factories and the string-keyed webhook factory go.
8. An answer is checked against its type when it is sent. Cursor and new runs are one commit; an ack comes after it.
9. A credential is not a leaf; a connection may stand on another (`dyn Dial`). Holders keep a handle to the secret, not the secret.
10. An option list is a question to the connection chosen in the same form.
11. Merge is a rule of the graph, not a component. A transaction lives in memory, is repeated as a whole and may not wait.

**All four forgot the same things.** These are duties for every survivor and decide nothing: cancel goes down into the tools of an agent (X1); an activation number in the key of a trigger (X4); what happens on *revoke* (X3); a refused replay never becomes an answer to a model (X2);
the identity of a shared resource contains slot *names* in main (`dedup.rs:59` [read]), so renaming a need is more than a document change; tenants in every key; large bodies by reference.

## 5. What still separates A, B and E

**Decision 1: who holds the live client, and what is a write?** This is the biggest one.
- A: nobody but a wire. A request is data, a write needs a right declared in the signature. Known before the run, cannot be bypassed; each protocol needs a wire.
- B: the author. He gets the client itself and is asked to pass an `Op`. Least ceremony, best with SDKs; the ledger holds only as far as the client's author is careful.
- E: the resource. Every write is a named operation type, `send` is code. Works with any SDK; more lines, and the name belongs to another plugin.

**Decision 2: where does a chosen connection stand in the document?**
- A: beside the data, in a tree of the same form; a row is a whole call. B: at its address inside the form, rows are records. E: in a flat table of names; a row carries a name.
- Evidence: B is the only one that says a computed fan-out once and without a dangling name; E is the easiest to read, query and migrate; A has no join but repeats the call.
- The test case is `http.api` with a header name beside the key: A and B keep it in the resource, E cannot.

**Decision 3: how is a kind said?** A: return type of a function. B: `type Gives` and required phases on one trait. E: one trait per kind. The guarantees are now equal. What differs is length, dependence on a macro, and what happens when two kinds meet.

## 6. Grafts from C

| # | Piece | Into | Fits because | Evidence and price |
|---|---|---|---|---|
| 1 | **The committed request wins**: after a crash the stored request is sent, never a rebuilt one | **A** | a request is already data and printed into the row | [tried] 15 changed lines, one method `parse` on `Ask`. The clock case sends the same bytes under one key, the node is no longer stuck. One of 19 tests fails: the one that asserts the replaced rule |
| 1 | the same | **E** | an operation is already a `Form` | [tried] 8 changed lines, 23 of 23 pass. Limit: E stores the operation, not the bytes; a new `send` can still print them differently |
| 1 | the same | *not* B | its row is a text and its send a closure; requests as data would make B's client A's wire | B takes only: a mismatch is "unknown" and stops |
| 2 | **Verdict before traffic**: a starting build reads everything that rests (tickets, marks, turn state, registrations) and says `Held` or `GoesOn` | **A, B, E** | the type of each kept thing is known to the component | the readable-or-not half is one walk; not tried |
| 2b | the other half, "new steps ahead / passed by" | **A** only | only A's card lists the steps before the run | not tried |
| 3 | **The operation is the node**: one request with one connection needs no second component | **E** | E's N3 node is one line that calls `run` | removes most of E's extra lines for everyday nodes; one blanket impl or attribute, not tried |
| 4 | **A row per item** with its own state, a window, and `unknown` as a third outcome next to ok and failed | **E, B** | E rewrites its whole report per chunk; B calls an unknown mail "failed" | one column; a change of the report type |

Not to be grafted: trying a body with holes (needs pure functions), stops and `past.step` (turns the host into C), named rows in `data` with addresses beside them (disproved twice).

## 7. Round 2

### A must show
1. **Life of a connection.** `open` and `issue` record which cells they read; a change opens them again (from B). The test: SDK client, derived role, long call in flight, and `revoke` on the wire. A ticket carries the name of its connection.
2. **What rests has an owner across builds.** Grafts 1 and 2: rename a ticket field and add a step under a sleeping job; it is reported before traffic and cancel still kills. Cancel after a lost submit kills too.
3. **The stored record is closed.** Unknown needs and double names are refused, connections are checked when saved, a step can choose a variant and turn one need into many, the report says what was kept. The four real `http.api` documents pass. A fan-out over N databases states its SQL once.

*Attack nobody tried:* **three services that are not "one JSON request, one JSON answer"**: a Kafka consumer group with a rebalance (N17), a 5 GB streamed upload through the S3 SDK, a browser session with a hundred methods. `Ask::print` returns `Json`, `Answer` is a `Form`, `Follows` is a sketch.
If each needs its own wire trait or a raw client, "about a dozen wires" and "no request can miss the ledger" fall together.

### B must show
1. **A gate around the live thing.** `type Gives = Open<RawSdk>` does not compile; reads of a writing body are kept, so the branch does not flip; the client's author must say what a repeat does. And it must say what is then still different from A's wire, with attribution.
2. **The exact act.** Run, turn, item and the whole filled record in the yes; unknown is never "failed"; the host is checked again when it comes from a source, with a real URL parser; no secret in the ledger.
3. **Upgrades for real documents.** Main's four `http.api` records, one database to many for fixed *and* computed rows, import that keeps the names of a `pick`. State how large the step language has become.

*Attack nobody tried before me:* **a new build in the middle of a computed fan-out.** My first probe already hits (section 1). Go on: rename `db` inside the row, change `among`, turn one need into rows while the list is frozen.
If what is frozen must be joined to the new form by address, "there is nothing to join" is true for documents and false for runs.

### E must show
1. **`send` can say "I do not know".** A's three outcomes in the signature, reading the answer apart from sending, POST as read refused. The unreadable-answer case sends once.
2. **Cancel and replay.** The filled form is kept with the row; cancel finishes what began and starts nothing; a new name beside an unsettled row stops. My 16 lines are a start; the scope needs its own rule.
3. **The documents that grow.** One database to many when the rows have no name; a header name beside a key without opening the sealed credential; an agent that is copied, renamed and deleted as one thing.

*Attack nobody tried:* **two kinds at once.** Start 200 Spark jobs, ten at a time, three fail, cancel kills the running ones. `Batch::one` cannot give a ticket, `Repeat` holds one item (both [read]). The same for an approval per item, and for pages of a webhook backlog.
If every pair of kinds needs a new trait, the central claim of E is gone, while A and B must show that `Turn` over nested calls really does it.

## 8. What I did not check

Compile times and sizes (S15), pools under load, leases and tenants (no crate has them), grafts 2, 3 and 4, and most counts of the data report about main; I counted 302 implementations of its twelve kind traits with a plain grep, against 286 there, so the order of magnitude holds.
The repairs marked [tried] were tried on toy engines in memory; they show the size of a change, not that it is finished.
