# Attack, round 2: the machine (engine, crash, concurrency, secrets, stored data, main)

**Result.** No hit is FATAL. I would trust **B** with money, on condition of the repair of row 1. All three share one new money hole that their own tests do not show (row 1).

Tests: `/tmp/attack-machine/A2/mistakes/tests/attack.rs`, `B2/tests/attack.rs`, `E2/engine/tests/attack.rs`. Repairs I tried: `/tmp/attack-machine/fix/`. Originals and the nebula repo are untouched.
Marks: **[run]** a test printed it, **[rustc]** the compiler said it, **[read]** seen in code or text only. S = SERIOUS, M = MINOR, ok = attacked and held.

**Limits.** Every service is a fake, a crash is a returned error, "two workers" are two engines over one store in one process. Wrong keys, lost answers and refusals are scripted by me; how often they happen in real life I did not measure.

## 1. One table

| # | Attack | A | B | E |
|---|---|---|---|---|
| 1 | Answer lost, then the **repeat** is refused (401 after a mistyped key) | **S** "refused", cancel says all is clean | **S** the same | **S** the same |
| 2 | Answer lost, connection edited to another address, run goes on | **S** the stored payment is sent to the new address | ok, asks a person | ok, asks a person |
| 3 | Answer lost, the repeat never left the house | **S** the row is deleted, cancel says Ok | ok | ok |
| 4 | Kill of a job is refused (403, 429) | **S** cancel says Ok, the job is forgotten | **S** said honestly, but the kill can never be sent again | M said honestly; a person can clear the row |
| 5 | Approved, then the connection is edited, then sent | **S** sent to the new address | ok, asked again (its own test) | **S** sent to the new address |
| 6 | Unknown item in a fan-out that is a tool of an agent | ok, stops | ok, stops | **S** the model is told and pays again |
| 7 | Cancel on a build that lacks the plugin | ok, kills by the stored request | ok, "unknown" | **S** says all is clean, the job runs for ever |
| 8 | Revoke, cancel, new build, new key | ok, listed all the time | M the job is missing in `resting()`; a second cancel works | S, by row 7 |
| 9 | A person must decide about an unknown row | **S** the engine has no function for it | ok, `settle` with three answers | ok, `decide` |
| 10 | Two workers on one job after a lost lease; the second may not use the login | **S** by row 3: job runs, cancel says Ok | ok, row kept | ok, row kept |
| 11 | `join(read then a, b)`, died with b open and a not begun | ok, both sent | M a person, only when the read before b is over 16 KB | M a person, always, although b may be repeated |
| 12 | Credential rotated to **another account** under an open keyed write | S sent again under the same key | S | S |
| 13 | The service has forgotten the key (after its window) | S second charge | S | S, admitted (its §11) |
| 14 | 429 on a write | M "refused" for ever | M | M, `retry` exists |
| 15 | Poll trigger edited while it is on | M needs off and on | S ignored for ever, off fails | S old cursor, new label |
| 16 | An old poll commits after "off" | M one run starts, the mark moves | no "off" to test | no "off" to test |
| 17 | Token in the answer of a write | S in clear in the ledger | M `effect_sealed` exists, the default stores it | S in clear |
| 18 | Password in the body of a request | S in clear in the ledger | M digest in the ledger, but the filled form in the journal has it in clear | S in clear, **also in the approval text** |
| 19 | Author prints a secret by ordinary code | ok, prints dots | M `{body:?}` prints it, `{body}` does not | S `{setup:?}` prints the password |
| | **Rows with S** | **11** | **5** | **11** |

All cells are [run], except [read]: B in row 5, A in row 19, `retry` in row 14, E in row 16, and "admitted". Row 15 was found by `attack-people.md` as well.

## 2. The shared hole: a refused repeat is not a refusal (row 1)

A keyed `POST /pay` arrives, the answer is lost. Somebody rotates the credential and mistypes it. The run goes on, the repeat gets 401.
- A: row becomes `Refused("401")`, `cancel` gives `Ok([])`. With the right key again the row still says refused.
- B: row becomes `Refused`, `cancel` gives `ended: [], unknown: []`. This breaks its own rule 5: "Unknown never becomes data: not for a model, not for a batch, not for a cancel".
- E: `State::Refused("401")`, `cancel` gives `ended: [], open: []`. This breaks its rule 5: "what nobody can end is named, not hidden".

A refusal is data for a model, so an agent may pay again under a new name. For a job the same thing leaves a running cluster that nobody lists.
**Repair, tried in all three:** a refusal of a *repeat* leaves the row open. A: a flag and 2 lines. B: 1 line. E: 1 line. Their own suites stay green (A `nb-mistakes`, B all, E `engine`), and with the right key the run goes on.
**Price:** a real refusal of a repeat (400) now waits for a person.
**Main:** a 401 that is being renewed and a 429 are recorded as "not crossed", so they do not settle the row (`crates/resource/src/call/owned.rs:381`). A plain 4xx settles it as rejected there too (`:382`), so main shares a part of this [read].

## 3. Hits per entrant

**A**
1. **S, row 2, worst.** `Host::open` compares the id of the connection, the wire and the class, not the address. [run]: `POST /pay 5` went to `old.t` and then to `new.t` with the same bearer token. `arrive()` had said `GoesOn`. Cancel of a job started a *second* job at the new address, killed that one and answered `Ok(["j"])`. Main guards this: a configuration fingerprint is bound to the row (`call/journal.rs:303-309`). Repair: a digest of the place in the row, one comparison. Price: A gets the weakness of B and E, an edit wakes a person.
2. **S, rows 3 and 10.** `NotSent` deletes the row, also after a repeat. Then cancel gives `Ok([])` with the job alive. (In both tests the owner had narrowed the host list of the login; by the code a failed connect deletes the row in the same way.) Repair: one line, tried, suites green, row 10 is healed too.
3. **S, row 4.** `close()` reads every refusal as "was gone already", takes the job out of the book and says `Ok([])`. Repair: only 404 and 410 mean gone; `Miss::Refused` holds a text, so wires need a code. Price: one field in every wire.
4. **S, row 9.** Five places in its code say "a person decides"; the engine has no call for the decision. Main has columns for it (`adjudication_evidence`, `adjudicated_at`). Repair: B's `settle`, about 5 lines.
5. **S, row 5.** The yes is compared with the call as JSON, which holds only ids. The person never sees the address. Repair: B's text with the address.

**B**
1. **S, row 4, worst of its own.** The refused kill is a finished row. After the service allowed kills again, `cancel` still answered 429 without sending anything, and `settle` gives `false` because it takes only open rows. No call of the contract can kill the job. Repair: a number per attempt in the name of the kill, or `settle` for refused rows. Price: one line.
2. **S, row 15.** The filled form is frozen at the first poll; `Moment::Off` answers "no hook". Repair: the activation number that hooks have.
3. **M, row 8.** `{who}/ended` is written before the end is reached, and `resting()` skips it. Repair: two marks.
4. **M, row 19.** `Json` derives `Debug`, so `format!("{body:?}")` gives `Secret("HUNTER2")` although the file header promises `<secret>`. Repair: a hand-written `Debug`.
5. **M, row 11.** The neighbour in a `join` gets one turn; a long answer needs more.

**E**
1. **S, row 6, worst.** `Batch` turns the unknown item into `Report.unknown`, and the report becomes the answer of the tool. [run]: 3 amounts, 6 wires; the model read `"unknown":{"2":"r/1/0.all/1/2/0/f7/demo.wire"}` and called the tool again. (The model is scripted; the point is that it was told.) §7 calls "model pays twice" repaired. Repair: a batch inside a tool stops on unknown. Price: the third end of an item, which E is proud of, exists only outside of agents.
2. **S, row 7.** `cancel` asks `is_ok_and(ends)`; a missing plugin gives "no", and the node is finished as cancelled. `held()` had named it a moment before; afterwards nobody does. Repair: one line, tried, suite green.
3. **S, rows 5 and 18.** The act is key, form and ids. No address in it, but a password from the form in clear. `Shape` has no secret, so neither the editor nor the ledger can hide one. Main has `Property::Secret`. Repair: a secret shape, which touches form, ledger, approval and export.
4. **S, row 19.** `form!` derives `Debug` for credentials whose password is a `String`: `Bad("cannot sign in with Setup { user: "ann", password: "HUNTER2" }")`.
5. **S, row 15; M, row 11.**

**Shared, not repaired by anybody.** Row 12: a rotation to another account looks like a rotation of the same one; B says so on purpose ("a rotated secret is no new place"). Repair: the person says "same account" or not when rotating. Row 13: main has a window for this (24 h by default, `call/mod.rs:460`); a row needs its birth time and each keyed write a window.

**Admitted and not repaired, by my judgement SERIOUS.** A 3 (another branch writes a second time; a refresh token lost in a crash; never tested with two workers). B 3 (every edit of an open write ends at a person; `read` can POST and a hand-written `Gated` can lie; several workers only on paper). E 4 (`Idempotent` on any POST compiles; `reqwest` in a `Call`; no windows and no reconciliation; rotated base and foreign host not run).

## 4. What each contract does with main (1b7ee9e) [read, unless marked]

| | A | B | E |
|---|---|---|---|
| Reused | sealed `ActionFactory`, schema, ledger rows | ledger as it is (digest = `fingerprint`), schema | ledger rows, revoke hook, topology, `Interactive`, kinds |
| Built new | wires for all protocols, book, turns, marks, request store | gate, filled documents, one driver per output, place digest | driver for `Step`, request store, members, trigger rows |
| Lost guarantee | request is never stored; row bound to the configuration; decision by a person | none found of its own | request is never stored; secret fields |

**Lost by all three:** the window of a key, "throttled" as its own outcome, answers that are not recorded unless asked for (`RECORD_OUTPUT`), quota, the action version in the identity of a row.

Three facts that the "way from main" sections do not mention:
1. **Requests are not stored today, on purpose.** `call/journal.rs:334`: "digest it, never store it". `operation_ledger` has a 32-byte fingerprint and no request column. "The stored request is sent again" (A, E) needs a new column and a rule for secrets and retention. No step of A or E names it.
2. **The row identity contains the action version** (`effect_driver/journal.rs`, `derive()`). All three want a run to go on under a new version. In main that is a mismatch, so this identity must change first. No step says so.
3. **A's "`send` uses the existing journal" is not free.** The label `step/v1/{name}` is unknown to `Position::parse`, which returns nothing for it. Such a row then has no check for gaps, order or a changed kind (`journal.rs:1296-1317`).

**No contract fences.** Main gives every lease a fencing token (`storage-port/src/ids.rs:16`). None of the three texts says that a commit of an old worker is refused. Only A compares a number before the commit, and only for polls; everything else is left to the store.

### Is step 1 possible with main green?
Baseline of my copy: `cargo check --workspace --all-targets` is green (4 min 12 s).

| | What I did | Result |
|---|---|---|
| A | nothing to break: new types beside the old | possible [read] |
| B | three new variants in `Property` | possible, but not "only additions": 33 incomplete matches in `nebula-schema` [rustc]; the crates above were not reached |
| E | `type Needs` in `Component`, as the text shows it | **not beside the old**: 5 errors in the tests of `nebula-component`, 6 in `nebula-credential`, 20 in its tests, then the build stops [rustc]; about 200 impl lines by grep. Rust has no default for it, so all change in one request, or a second trait is needed |

For all three, step 1 is public surface that nothing honours yet. Canon §4.5 forbids that (`docs/PRODUCT_CANON.md:132`). Repair: keep it private until the first driver exists.

## 5. S15: 300 equal components, same machine, same profile [run]

One connection, five fields (text, number, yes/no, list, optional), one read, one keyed write. Check is the best of 3, the others were timed once. No incremental build, 4 cores. Growth is against the same program with 0 components.

| | A | B | E |
|---|---:|---:|---:|
| `cargo check` | 5.0 s | **3.5 s** | 4.2 s |
| debug build | 7.8 s | **7.2 s** | 9.5 s |
| debug growth per component | **27 KB** | 71 KB | 79 KB |
| release build | 27.8 s | 30.9 s | **25.3 s** |
| release growth per component | **6.9 KB** | 7.7 KB | 11.0 KB |
| `cargo check` with real serde derives | 9.2 s | 8.3 s | **8.2 s** |
| release growth with serde | **13.7 KB** | 14.6 KB | 17.8 KB |

Serde stands beside the entrant's macro, one struct with the five fields read and written per component, because no prototype uses serde itself. For B and E the serde growth is counted against their program without serde.
**Reading.** Serde costs about as much as each contract itself, and the differences between the entrants are small. S15 should not decide the tournament. A's own number (1000 verbs, check 3.4 s) holds for smaller verbs; mine take 5.0 s for 300.

## 6. Attacked and not broken
- **All:** cancel after a lost submit asks for the answer under the same key and kills the right job (their own tests). A second life never sends a non-repeatable write twice. A revoked credential sends nothing, also from another process.
- **A:** cancel works without the plugin, because the end is stored as a request; for this case it is the best cancel of the three. The unknown item in a fan-out in an agent. The `join`.
- **B:** the edited address, with an open row and after a yes. Two workers on one row. A repeat that never left. No secret of a request in the ledger rows.
- **E:** the edited address with an open row. Two workers on one row. A repeat that never left. A person can take any row back.
- **Not tested:** tunnel edited below an open write, two workers refreshing one OAuth token, real Postgres, real sockets.

## 7. Whom I would trust with money: B
In my tests B sent money twice, or called a payment refused that may have happened, only in the cases that hit everybody (rows 1, 12 and 13). When it does not know, it stops, and it says so. Its ledger is the one main already has.

**The strongest argument against my choice.** B moves the risk to a person and gives him too little. After a lost answer he reads `POST /charges (22 bytes)`: no amount, no card. A and E can show the whole request. With daily deploys and edited connections such questions come often (B's own weak point 1). A tired person who answers "never arrived" pays twice, and no rule of the engine catches it. Repair: a short text for people beside the digest, written by the author. Price: one more thing an author can get wrong, and one more place for a secret.
