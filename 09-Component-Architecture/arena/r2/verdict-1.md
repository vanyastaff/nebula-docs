# Verdict of round 2, judge 1

**A leaves. B and E go to the final.** The totals are a tie (72.3 / 71.8 / 71.5, noise about 3), so the table does not choose.
What chooses: A's best ideas can be moved into B and E for about ten to twenty lines each, and I moved two of them. A's worst limit cannot be moved out of A.

Read: FACTS, TRIAL, A.md, B.md, E.md, both attacks, verdict of round 1. My copies: `/tmp/judge2-one` (`people/`, `machine/`; experiments in `people/{A,B,E}.j` and `people/*/strange`). Originals untouched.
Marks: **[ran]** I ran it, **[read]** I read it in the code, **[tried]** I built the change in a copy and ran the suites. *Core* = follows from the claim. *Check* = a few lines are missing.
My lens: ten years of a plugin ecosystem. What can a stranger write correctly, what can change without breaking plugins and stored documents, what can the project afford to build and explain.

## 1. What I verified
I ran all 53 tests of the machine attack and all five or six test files per entrant of the people attack. Every line I compared agrees with the reports.

| Finding | Result | Kind |
|---|---|---|
| All: a repeat that gets 401 is written down as "refused", cancel says all is clean | [ran] true in all three. The tried repairs are 1 to 4 lines each [read, diffs] | check, separates nobody |
| A: a stored payment is sent to the new address after an edit; cancel starts a second job there | [ran] true. A digest of the place in the row: about 5 lines, both sent nothing, all suites green [tried] | check |
| A: "ask a person, then delete" needs two nodes | [ran] true today. A return type `Asks<F, T>` and `AnswerAt::said()`: 16 lines, survives a lost answer and a restart, refuses a late or misshapen answer, all suites green [tried] | **check, not core.** The people attacker counted it against the contract |
| A, B: a forged Google letter starts a run; E refuses it | [ran] true. A has no place for a proof; `Raw` of B lacks one function; E hands the secret to `verify` | A small piece of contract, B check |
| B: one unknown field in an answer is an error | [ran] true: `Err no field 'kind'` | check, one method, but the default must change |
| B: a refused kill can never be sent again; a poll trigger can never be edited | [ran] true | check |
| E: only the first upgrade runs, then the record is stamped 3.0 | [ran] and [read] `stored.rs:86-91` | check |
| E: an unknown item in a batch reaches the model, which pays again | [ran] true, six wires for three amounts | check, but it takes back a claim of its §7 |
| E: cancel without the plugin says clean, the job runs on | [ran] true | check, one line |
| E: passwords stand in clear in form, ledger, approval text and error | [ran] true. `Shape` has no secret | **missing piece**, touches four places; main has `Property::Secret` |
| E: no code has ever read the stored JSON of its §5 | [read] true: tests build `Placed` structs; the only parser is the attacker's | unproved claim about the part that lives longest |
| B: an operator cannot see what would be sent | [ran] true: `POST /calendars/c/events (37 bytes)` | said to be core; **it is not**, see below |
| E: nobody can see what a `Call` writes | [ran] true | said to be core; **it is not**, see below |

**New, run by me: a stranger adds an operation to somebody else's connection.** `copy_object`, in a crate of its own, on the S3 bucket connection of another plugin whose author offered only `put_object`.

| | A | B | E |
|---|---|---|---|
| Can he? | **No.** `self.send(copy, CopyTo {..})`: E0308, `expected Store, found CopyTo` | yes, a node of 6 lines with a closure over the SDK's own method | yes, `impl Operation<Bucket> for CopyTo`, 8 lines; lost answer repeated under its key |
| Other way | own wire, own connection (22 lines), and the *user* makes a second row for the same bucket. First try also fails: the login's fields are private, E0616 | – | – |

This is core in A: a wire lists every request as a closed type. It does not hurt for HTTP and SQL, where one wire carries any request. It hurts for every vendor SDK, and "add one operation to your connector" is the most common request an ecosystem gets.
It is also why Google's event id in the body cannot be sent through A's own HTTP wire.

**Second new one, on A** [ran]: names of function parameters are the stored field names and the names of writes. I renamed an unused `calendar` to `_calendar`, as rustc suggests to every Rust author. It compiles without a word and the form now has a field `_calendar`; by A's own check each saved workflow would then be refused (not run).
In B and E a form is a struct, and a Rust author knows that its fields are public.

**Two grafts I built, because the finalists' worst weakness hangs on them**

| | What | Size | Result |
|---|---|---|---|
| E takes A's visible writes | `const WRITES` on `Call`, filled with types: `writes::<Api, Patch<Issue>>()`. The catalog shows operation, connection, class; the book refuses an undeclared write before it is sent | 17 lines in E, one per node that writes | all suites green once 13 existing nodes had their line (the attacker's calendar crate left out). An omission is found in the first run, not by rustc |
| B takes "a request is data" from A and E | `Gate::send(op, line, ask, repeats, \|raw, line, ask, key\| ..)`: the row keeps the request unless it carries a secret; a second life sends the stored one | 12 lines | 66 of 67 own tests pass; the 67th asserts that a clock in a body wakes a person, and now the run just goes on. 17 machine tests: the edited address is still guarded. The shadow report shows the whole request |

**The two attackers' choices.** *People: E.* The count is right [ran], but one of A's two missing pieces is 16 lines, and the best reason for E is one the attacker did not run: the stranger's operation.
*Machine: B.* True [ran]: B stops where A and E went on to a new address. But A's fix is five lines, so B's lead in the table is one of care more than of design. What is B's own is that the ledger stays the one main has.

## 2. Scores
Missing checks count little; core limits count fully; my own repairs are not credited, they only tell me what is core.

| Criterion (weight) | A | B | E |
|---|---:|---:|---:|
| A author (20) | 7.5 | 6 | 7 |
| B caught early (15) | 8 | 7 | 7 |
| C coverage (20) | 7 | 7.5 | 8.5 |
| D stored data (15) | 7 | 8.5 | 6.5 |
| E durability, secrets (15) | 7.5 | 8 | 6.5 |
| F Rust reality (10) | 7 | 7.5 | 8 |
| G cost (5) | 3.5 | 5 | 5.5 |
| **Total / 100** | **71.5** | **72.3** | **71.8** |

**Noise: about 3 points on a total, 1 on a cell. This is a tie.**

**A**
- Author 7.5: 221 lines for the calendar plugin, the fewest; five everyday concepts. Minus: seven errors from the document alone, `_calendar`, a new wire for each SDK.
- Early 8: number, name and class of all writes are on the card without an instance; the only one of the three. Minus: 8 of 13 machine mistakes accepted, `aprove` sent a DELETE [ran].
- Coverage 7: Kafka, 5 GB and a browser run. Core minus: closed requests, no callbacks, no pipe between two connections.
- Stored 7: main's records move, tools are whole records. Minus: needs and data are two trees; rows are not closed; a text mark cannot become a record.
- Durability 7.5: best secrets (`Pass`, hidden names) and best cancel (the end is a stored request). Minus: place, refusal and `settle`, all checks.
- Rust 7: 27 KB per component in debug, the best. The macro *is* the contract.
- Cost 3.5: a wire for every protocol before plugins can move; a request column main refuses on purpose.

**B**
- Author 6: 356 lines, the most; 10 concepts, 15 for whoever wraps a client; the derives do not exist yet; one message comes three times.
- Early 7: 21 mistakes stopped by rustc, every document error has a place. Minus: writes are seen only when they happen.
- Coverage 7.5: `each` and `pick` say a computed fan-out once. N11 and N12 are paper; 2 of 8 calendar components fail.
- Stored 8.5: 11 of 11 records of main, upgrades move cursors too [ran] and run in a chain [read by the attacker], 3,000 random crashes with new builds and no wrong row (its test, part of the suite I ran).
- Durability 8: 5 rows with a serious hit against 11 and 11; stops when it does not know.
- Rust 7.5: a second crate works on a foreign gate [ran]. Minus: the ambient life is checked at run time.
- Cost 5: `use` is one more kind of source beside main's `sources` by address; the ledger stays. 33 matches in `nebula-schema` to complete.

**E**
- Author 7: 282 lines, an SDK operation in 8, traits a reader finds on docs.rs. Minus: 13 kinds, 34 names, two entries for one connection.
- Early 7: refuses an id where a name belongs, the only one. Minus: no writes in the catalog today.
- Coverage 8.5: 7 of 8; two kinds meet in `members` without a trait per pair; any crate adds operations.
- Stored 6.5: closest to main's documents, but never read from JSON; upgrades do not chain; cursors have none.
- Durability 6.5: requests as data, a person can take a row back. Minus: secrets in clear, the batch in an agent, 11 rows.
- Rust 8: 14 crates with the real layers. Minus: 150 s for 1,000 operations.
- Cost 5.5: the old action as one more kind is the best idea for the way. Minus: `type Needs` changes all impls in one request.

## 3. The three decisions, each on its own

**1. Who holds the client, and what is a write? E.** An operation is a type that says what it does, its request is data, and `send` is ordinary code beside the client.
Evidence: the stranger's test; the key in Google's body; the report of a shadow run. B passes the first test too, but its closure hides the request; A shows most and is closed.
E's answer is not complete without A's declared writes and B's digest of the place.

**2. Where does a chosen connection stand? B.** At its address inside the form; whatever a person can add or order is a record of its own.
Evidence: no wrong row in the random tests, one mechanism for values and connections, errors with a place, and one upgrade list that also moves what sleeps. It is the same idea that main already took in #1256.
E's flat names are easier to read and to migrate, but since tools are nested, its one-query "who uses this" is gone, by its own word. A's `with`/`args` pays for both and gets neither.

**3. How is a kind said? E, narrowly.** One trait per kind over a plain struct. Phases have names, a missing one is E0046, a new optional phase is a default method that breaks no plugin.
Against it: a new kind costs 18 lines in four crates, B's `type Gives` 7 in one. The clear result is only that A's answer is last: a function signature is the wrong place for names that must live for ten years.

## 4. Who leaves, and what must be taken from it
**A leaves.** Three reasons, in order of weight.
1. *Its limit is its claim.* Open the requests of a wire to strangers and the wire no longer knows what it sends; hand out the client and A is E.
2. *The project has to pay first.* No plugin with its own SDK exists until a wire does. A.md says it: without a dozen good wires written by us, authors will ask for the client, "and that would be the end of this design".
3. *What it does best can be carried away*, and part of it I carried.

What is really lost: brevity in the calendar plugin (22 percent fewer lines than E, 38 than B; on six other components E counts 178 against A's 266, each by its own author), and rustc stopping a second use of a right.
**How sure:** 65 to 70 percent. If plugins were only HTTP and SQL, A would stay. If the grafts below do not appear, this verdict was wrong.

| Graft from A | Into | State |
|---|---|---|
| Declared writes in the catalog: operation, connection, class; undeclared is refused | both | E [tried]; B not tried |
| What ends a thing is a stored request, so a cancel works without the plugin | both; E: `Job::cancel` as a stored operation | not tried |
| The request in the row, never with a secret in it | B | [tried] |
| Secrets as sealed names that only the sending side can open (`Sealed`, `Pass`) | E | not tried, not cheap |
| The owner's list of hosts for a login | E | main has it; E did not run it |
| A read that is a POST | both | small |

Both also owe: a refused repeat stays open; `until` for hooks that expire; a poll that notices an edit; an alias for a renamed component; a status instead of the text "410"; what a node gives in the catalog (B); a loop over upgrades and cursors in them (E).

## 5. The question for each finalist
- **B:** *Can a stranger write the calendar plugin in under 260 lines with real derives, unknown answer fields allowed, a checked token, and every write visible in the catalog before a run?* If it stays at 356, its better documents will be read by few authors.
- **E:** *Does your printed JSON live?* Read §5 from text; refuse a misspelt key at any depth; move v1 to v3 through two upgrades, with a cursor and a sleeping agent; keep a secret out of form, row and approval. If that needs addresses inside the form, B's decision 2 has won.

## 6. Is the best design one of the entrants?
**An entrant with one decision replaced: B with "a request is data" from A and E.** It is shown to fit: 12 lines, one test changed on purpose, the guard of the address intact.
**It is still B.** Its claim is one form with needs at their addresses, and "what rests is a document". A request in the ledger that a new build reads and sends again is that claim applied once more. It also removes much of B's own weak point 1.

Two limits. The full form of E's decision 1, named operation types on B's `Use`, was not built by anybody. Declared writes were shown in E, not in B.
The other hybrid, E with B's stored form, does not count: nobody showed it, and E would give up its one law, "nothing is found by where it stands". That would not be E.
I would not replace decision 3 in B: the margin is too thin to pay for it.
