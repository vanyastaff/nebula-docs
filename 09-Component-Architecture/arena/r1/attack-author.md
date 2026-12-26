# Attack: the plugin author and the Rust compiler (criteria A, B, C, F)

## Method

Each crate was copied to `/tmp/author/<L>`; the originals were not touched. In each copy an extra crate `author` holds the same six components, written with the
entrant's document in front of me. Run-time attacks are in `/tmp/author/<L>/author/tests/t.rs`, author mistakes in `/tmp/author/<L>/author/examples/m*.rs`,
crate-split checks in `/tmp/author/split`. The entrants' own tests pass in the copies (A 19, B 25, C 18, E 23).

The six: (1) GitHub upsert: search, create or update, comment; (2) upload in N parts, N unknown, abort on failure; (3) paged read that is a node, a trigger and a tool;
(4) S3 through a vendor SDK that owns its transport and takes the keys when it is built; (5) while loop over a body; (6) `memory`, a sink and a lookup.

Marks: **[run]** a test printed it; **[rustc]** the compiler said it; **[read]** seen in code or text, not run.

**All six components can be written in all four entrants, and all compiled at the first attempt.** No hit below is FATAL.

## 1. The table

S = SERIOUS, M = MINOR, ok = attacked and held, n/a = the shape does not exist there.

| # | Attack | A | B | C | E |
|---|---|---|---|---|---|
| 1 | Wrong return type | ok, E0308 | ok, E0308 | ok, E0308 | ok, E0308 |
| 2 | `Rc` held across an await | ok | ok | ok (no async in author code) | ok |
| 3 | A POST declared as a read | ok, refused | ok, refused | **S** compiles, sent twice after a crash | **S** compiles |
| 4 | Effect class wrong or missing for a creating POST | M `Step<Again>` compiles | **S** the node author has no word for it | ok for `Keyed` (admission) | M `Idempotent` compiles |
| 5 | One step name used in a loop | ok, E0382 | **S** equal acts dropped silently | M run-time error | M run-time error |
| 6 | Upsert, crash after the create: does the branch flip? | M flips only on a refused read (404) | **S** flips always | ok | ok if the author chose `RecordedRead` |
| 7 | Cancel in the middle of several writes | **S** nothing is undone | **S** nothing is undone | ok with `Node` | **S** cancel *sends the remaining writes* |
| 8 | Vendor SDK: can it be opened? | ok | ok | **S** no function makes `Wire::Live` | ok |
| 9 | Vendor SDK: does a rotated key arrive? | **S** never | ok | open (follows from 8) | ok |
| 10 | Vendor SDK: can a node write past the ledger? | ok | **S** yes, by the shortest way | ok | M only inside `Operation::send` |
| 11 | A parked or failed answer swallowed with `.ok()` | ok | ok | **S** creates without searching | ok |
| 12 | Paged read as node + trigger + tool | ok, 2 verbs | ok, 2 components | **S** one key for two nodes; the tool gets a count | ok, 2 components |
| 13 | Long-running thing on a second connection | **S** the job is orphaned | ok [read] | ok [read] | ok [read] |
| 14 | Loop: an item fails | ok [read] | ok [read]; `Call` alone is a dead field: M | ok [read] | **S** the loop ends, earlier results are lost |
| 15 | More than 100 pages or parts | not run | not run | not run | M `MAX_PAGES = 100`, not in E.md |
| 16 | The crate layout as the document draws it | **S** E0119 | ok; M an engine type in `schema` | **S** E0210, E0116 | ok (real crates) |
| 17 | A nested call of the wrong shape | M accepted at activation | not attacked | not attacked | not attacked |
| 18 | Two-role `memory` | ok, 52 lines | ok, 61 | ok, 69 | ok, 51 |

## 2. Size

Lines after `rustfmt` at width 140, without blanks, comments and `use`. In brackets: how many different public names of the entrant's crates the file uses,
counted by script. The bracket count has noise (`Ok`, `at`, `text`), and A's name list also includes its plugin crates, so A is slightly overcounted. Compare it roughly.

| | A | B | C | E |
|---|---:|---:|---:|---:|
| 1 upsert | 34 (25) | 48 (23) | 112 (33) | 133 (26) * |
| 2 upload | 43 (25) | 61 (24) | 123 (41) | 82 (19) |
| 3 paged + trigger | 29 (22) | 48 (22) | **29 (21)** | 60 (26) |
| 4 vendor SDK | 86 (39) | 87 (23) | 91 (40) ** | **51 (20)** |
| 5 while | 20 (19) | 33 (20) | 34 (31) | **19 (12)** |
| 6 memory | 52 (30) | 61 (23) | 69 (31) | **51 (19)** |
| sum | **264** | 338 | 458 | 396 |

\* E's upsert includes a whole GitHub resource: the only operation of its `http.api` prototype (`Send`) has no body. A, B and C reuse an existing connection. With a shared one E would be shorter.
\** C's version compiles but cannot run: see C1.

What had to be bent:
- **A**: `plug_http` has no PATCH (prototype gap; I used `put`). `create` and `update` are two rights in the signature, so the signature lists every write. Nothing else.
- **B**: requests and answers are read by hand from JSON; the while loop has to borrow the agent's `Rows<Tool>`, because a plain `Call` field can do nothing (B3).
- **C**: every request is a named `Operation`: 4 for the upsert, 5 for the upload. The upload cannot be `Steps` (no cancel), so it is a `Node`, and the abort is written in 9 places
  (3 in `stops!`, 3 error arms, 3 `undo` arms) against 1 in A, B and E. In return, C is the only one whose cancel really aborts.
- **E**: every request is an `Operation`; loops need `run_as("part-n")`. The upload and the C version both made me write a private `op!` macro against the boilerplate.

## 3. What the compiler said

| Mistake | A | B | C | E |
|---|---|---|---|---|
| m1 wrong return type | E0308, author's line, 25 lines | E0308, 24 lines | E0308: expected `Got`, found `Result<Got, Fault>` (one `?` missing) | E0308, 11 lines |
| m3 POST as read | E0308: expected `HttpRead`, found `HttpWrite` | E0308: expected `Get`, found `Send_` | **silent** | **silent** |
| m4 `Rc` across await | "cannot be sent between threads safely", names the variable, 20 lines | the same, 21 | cannot be written | the same, 20 |
| m5 same write in a loop | E0382 use of moved value | **silent** | **silent** | **silent** |
| m6 two requests at once in one body | compiles (`both`) | compiles | n/a (`Each`) | compiles |
| m7 two `#[verbs]` impls with a verb `get` in one module | **E0428** `get` is defined multiple times | n/a | n/a | n/a |

A forgotten need is an ordinary E0609 or E0425 in all four; I did not run it as an example.

## 4. Hits on A

**A3. A rotated key never reaches a vendor SDK. SERIOUS.** [run] `Wire::open` builds the client once and rotation only changes cells. After `rotate` to `NEW`:
`["PUT eu/b/one 1 by OLD", "PUT eu/b/two 1 by OLD"]`. A.md line 349 says "Nobody is reopened"; that is right for clients that sign per request, wrong for every SDK that takes keys at construction.
Nothing is reported. B and E pass the same test (`OLD`, then `NEW`).
*Repair:* remember which cells `open` read and reopen when one of them changes (B's rule). *Cost:* a drain rule for calls in flight, and the "nobody is reopened" simplification goes.

**A2. A ticket for a job on any connection but `on` can be neither checked nor cancelled. SERIOUS.** [run] `core/src/reply.rs` lines 68 and 71 take the connection by the literal name `"on"`.
A verb on `Github` that starts a job on `Store`, and a free `#[verb] fn free(store: On<Store>, ..) -> Result<Ticket<Remote>>`, both compile, `missing` is `[]`, `POST /jobs` is sent, then:
`look Err("`on` needs a `author.store`")`, and `cancel` gives the same error. The remote job runs on without an owner.
*Repair:* the ticket carries the slot name (`Ticket::of(&store, job)`). *Cost:* one argument and one stored field.

**A5. Cancel in the middle of several writes undoes nothing. SERIOUS.** [run] Upload stopped after part 1, then `end`: `Ok(())`, and no `DELETE` is sent. `Job::check` has no `Step`, so an upload cannot be a `Job` either.
*Repair:* let a verb leave a `Ticket`-like "open thing" in the middle of the body. *Cost:* a new word, and rows for it. The same hit on B.

**A1. The stated crate layout does not compile. SERIOUS, cheap.** [rustc] A.md lines 125-126 keep `Form` in `nebula-schema` and put the contract into `nebula-component`. Then `impl<T: Form> Arg for T` and `impl<T> Arg for Option<On<T>>` give
`E0119 conflicting implementations of trait Arg for type Option<On<_>>: upstream crates may add a new impl of trait Form`. The prototype hides it by having one crate `core`.
*Repair, checked:* an own `Maybe<On<T>>` compiles. *Cost:* the documented `Option<On<T>>` (lines 78, 253) is lost, or `Form` moves out of `nebula-schema`.

**A7. A refused read is not kept. MINOR.** [run] Get-or-create where 404 means "create", crash after the create: `GET, POST, GET, PUT`. The second life sees 200 and takes the other branch.
Line 386 says reads are kept so that "a second run sees the same". *Repair:* also keep `Refused`. *Cost:* a few lines.

**A4. `Act<I, O>` is not checked at activation. MINOR.** [run] A call to `http/get` in the place of a model that must answer `Said`: `missing []`, and the run fails with "a text is needed, found null". `engine/src/lib.rs:125` only recurses.
*Repair:* compare the two shapes. *Cost:* a rule for compatible shapes.

**A6. MINOR.** `Step<Again>` on a creating POST compiles [rustc]; the entrant admits it. m7 (E0428) forces one module per `#[verbs]` impl when verb names repeat; *repair:* a prefix in the macro.

## 5. Hits on B

**B4. A vendor SDK behind `Open<L>` walks past the ledger. SERIOUS.** [run] The shortest way is `type Gives = Open<S3Client>`; it compiles without a warning. A node then calls `s3.now().await?.put_object(..)` with no `Op`.
Crash before the commit: the PUT is sent twice, ledger rows: 0. A safe version needs a hand-written gate with hand-written `act` strings (that is my 87-line version), and nothing asks for it.
*Repair:* a bound on `L` that only a gate type satisfies. *Cost:* in effect A's `Wire`: one more trait for whoever wraps an SDK.

**B2. The same op name twice: equal acts are dropped silently. SERIOUS, cheap.** [run] `cx.op("comment")` in a loop. Notes `["a","b"]`: `Bad("operation r:comment was another act before")` after the first was sent.
Notes `["ping","ping","ping"]`: `Ok(Done)`, and **one** POST. The run is green and two writes are missing. The ledger cannot tell a second use from a replay.
*Repair:* refuse a name used twice in one life (C and E do). *Cost:* a set in `Cx`. `op` by value, as A does it, would catch it at compile time, but loops then need `Steps`.

**B1. The node author cannot say "this service does not know my key". SERIOUS, cheap.** [run] `HttpClient::effect` (`src/nodes.rs:98`) always passes `Repeats::SameKey`. Upsert, answer of the create lost: the log shows `again POST /repos/r/issues`.
The fake honours the key; a service that ignores it opens a second issue. B.md line 376 describes `Repeats::Never`, but no HTTP node can choose it.
*Repair:* a parameter without a default. *Cost:* one more word in every effect. C stops here for a person (`Unknown`) [run].

**B6. After a crash the branch flips. SERIOUS.** [run] Reads are not kept. Upsert, crash after the create: `GET, POST issue, POST comment, GET, PATCH issue`: the second life finds its own issue and takes the "update" branch.
Harmless here; for "exists: refuse" the run fails although it did the work. The check for a different act does not help, because the other branch has another name.
*Repair:* keep reads of bodies that write. *Cost:* a row per read, with its bytes.

**B5. Cancel undoes nothing. SERIOUS.** [run] Same as A5: `cancel -> Ok(false)`, no abort. `Job::look` gets no `Ops`, so the upload cannot be a `Job`.

**B3. `Call` as an ordinary field is dead. MINOR.** [run] It compiles, binds and is stored, but has no public method; only `Rows<Tool>` can make a `Wish`. *Repair:* a method on `Call`.

**B7. MINOR.** [read] `Filled::Call(..)` in the schema crate holds a plan type of the engine; it needs an opaque handle when split. The two-crate check of `Ability` with a foreign `dyn SignHttp` compiles [rustc].

## 6. Hits on C

**C1. Nothing can make a `Wire::Live`. SERIOUS, the dearest repair.** [read, and rustc by absence] `contract.rs:24` has `type Live`, `send` takes `&Self::Live`, and no function of the contract returns one. All wires of the prototype say `type Live = ()` (`nodes.rs:28`).
So no pool, session or SDK client can be opened; `send` does not see the `Address` either, and `Opening` means nothing for an SDK that signs itself. Line 314 says a pool "opens new connections with 8": no function does that.
My S3 file compiles and could never be called. *Repair:* `open(address, signer) -> Live` plus a rule for rotation and reuse. *Cost:* the whole lifetime question A, B and E already answered, and C's rotation claim has to be proved again.

**C2. Parking travels as an `Err`, so `.ok()` swallows it. SERIOUS, cheap.** [run] "If the search fails, just create": `past.step::<Looked>(..).ok().and_then(Result::ok)`. It compiles. Sent: only `create_issue2`; the search is **never** sent, the run ends `Done`,
and every run opens a new issue. The guard "this build has a new step" is an `Err` too, so it is swallowed as well. Admission does say "no probe reaches the stop `looked`" and the rehearsal marks it "(not met by a probe)", without a reason.
*Repair, checked:* one line in `Past::named`: if something is already parked, return `Parked`. Then the search is sent first, admission is clean, and C's 18 tests pass. *Cost:* none seen.

**C3. One `Listing` as node, trigger and tool. SERIOUS.** [run] `.list::<L>().watch::<L>()` registers two nodes with one key (`["..", "github.list_rows", "github.list_rows", ".."]`); `Engine::node` finds the first, so the trigger is unreachable, and nobody complains.
The entrant's own plugin never registers one listing both ways (`nodes.rs:474`). And the output of the list node is `{"count": 2}`; `child()` passes only `out`, so an agent that calls it as a tool learns a number and no rows [read].
*Repair:* two keys, a check for double keys, rows in the tool answer up to a limit. *Cost:* a second name per listing in stored data.

**C6. A POST may call itself a read. SERIOUS.** [run] `EFFECT = Read` with `HttpRequest::post("/charge")` compiles, `admit` gives `[]`, and after a crash `/charge` is sent twice.
*Repair:* two request types per wire (as A). *Cost:* `Wire` gets a second associated type and `EFFECT` partly follows from the request.

**C4. The stated crate layout does not compile. SERIOUS, cheap.** [rustc] C.md lines 139-155 put `Use<T>` into `nebula-schema`. The blanket `Needed for C: Component` in the next crate gives E0210; `Use::call` beside `Operation` in `nebula-resource` gives E0116.
*Repair:* `Use` moves to `nebula-component` and `.call` becomes an extension trait. *Cost:* one import in every plugin, or a prelude.

**C5. Length. MINOR as a defect, but it is the author's daily price.** 112 and 123 lines for the two everyday multi-request nodes against 34 and 43 in A. The `#[operation]` attribute that would shorten them does not exist (C.md says so).

## 7. Hits on E

**E4. Cancel performs the writes. SERIOUS, and the worst effect I saw.** [run] The worker dies during the *search* of the upsert; nothing was written. A person cancels. `cancel` answers `Ok(())` and sends:
`GET search, POST /repos/r/issues, POST /repos/r/issues/7/comments`. `World::cancel` finishes a step that has rows but no checkpoint, so that a `Job` gets its ticket (E.md line 333), and does this for every kind.
*Repair:* a finishing mode in which the desk may replay known rows and refuses new names; or only for kinds that have an end. *Cost:* one flag in `Desk`, one more outcome. Beyond that, a `Call` has no undo at all (as A5, B5).

**E3. A POST may call itself a read. SERIOUS.** [rustc] `Effect::Read` around a POST compiles; a `Read` is not recorded, so a repeat is sent again [read]. The same repair as C6, but dearer: E's client is a free struct, so its methods must take a proof of the effect class.

**E1. `Repeat` cannot survive a failing item. SERIOUS.** [run] For-each over `[1, 2, 3]` where item 2 fails: `Err(Bad("item 2 is bad"))`. The author's `round` is never told: the driver returns the error (`action/src/lib.rs:175`), the result of item 1 is lost.
`Round::Body` holds one item, so a parallel for-each cannot be written either [read]. A, B and C hand the failure to the author.
*Repair:* `last: Option<Result<Json, String>>` and a list of items in `Round::Body`. *Cost:* a change of the trait; every existing `Repeat` is touched.

**E2. `Paged` stops at 100 pages. MINOR.** [run] 150 pages: `Err(Bad("more than 100 pages"))` after 100 requests, all rows thrown away. E.md line 162 recommends `Paged` for upload parts and never mentions `MAX_PAGES`; there is also no abort in `Paged`.
*Repair:* document it, and stop with the cursor instead of an error.

**E5. MINOR.** A name used twice in a loop is a run-time error ("ran twice in one step"), as E.md says. One kind per type means two components for list + trigger, and for `memory` three components and two operations.

## 8. On all of A, B, E

**File bytes land in the ledger. MINOR.** [run] Rows that contain the bytes: A 3 for 3 parts, B 2 for 2, E 4 for 2 (the recorded read and the request). C's `Node` keeps only the current step [read]. *Repair:* store a digest of large requests, and pass files by reference.

## 9. Attacked and not broken

- **A**: `Step` cannot be used twice or in a loop (E0382); a node cannot reach the SDK client past the ledger; a foreign crate can add verbs to `On<Github>`; `dyn SignHttp` beside the blanket `Reach` compiles across crates.
- **A**: upsert with a crash after the create: one search, one create, one comment. A failed part sends the abort exactly once.
- **B**: a secret kept past its call does not compile; rotation reopens a vendor client; blanket `Ability` and foreign abilities pass a two-crate check; joined effects in one body stay `Send`.
- **C**: no `Send` or lifetime error is possible in author code; crash after the create stops for a person; cancel of a `Node` sends the abort; `Steps` with an undo is refused at compile time; branches never flip.
- **E**: 13 real crates, so layers and coherence are proved, not claimed; rotation reopens a vendor client; best size for SDK, loop and two roles; upsert and upload with a failed part are correct.
- **All**: wrong return types and `Rc` across await are reported at the author's line in at most 25 lines.
- **Not checked**: the compile-time and size figures (S15) of all four were not measured again.
