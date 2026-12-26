# Verdict of round 2, judge 2

**E leaves. A and B go to the final.** The totals (A 74.5, B 72.3, E 70.0) lie inside my noise of about 3 points, so the totals do not decide this. Section 4 says what does.

My copies, probes and repairs: `/tmp/judge2-ops`. No original was touched. I saw that `verdict-1.md` exists and did not open it.
Marks: **[ran]** I ran it, **[read]** I read it in code or text, **[tried]** I made the repair in a copy and ran the entrant's own suites.
*Check* = a few lines are missing. *Core* = it follows from what the entrant claims.

## 1. What I verified

I ran all three suites and both attackers' tests. They pass, and what they print matches the reports. The attack copies differ from the originals only by the test files.

| Finding | Result | Kind |
|---|---|---|
| All: a refused *repeat* closes the row and cancel says "clean" | [ran] true. 3 lines in A, 1 in B [tried] | check |
| A: the stored payment goes to the edited address with the same token | [ran] true. With the address kept in the row nothing is sent | check |
| A: edited address after a yes; row lost on `NotSent`; refused kill forgotten; no `settle`; misspelt `approve` | [ran] all true, all closed | check |
| A and B: a forged letter starts a run | [ran] true. In A a required `const PROOF` refuses it and lets the real one in | check in A [tried]; one function in B, not tried |
| E: the model is told `unknown` and pays the fan-out again | [ran] true | check, but it removes E's "third end" inside agents |
| E: upgrades do not chain; `held()` is silent about a cursor | [ran] true | check |
| B: a real answer with one unlisted field is refused | [ran] true | check |
| B: "an operator will never see what would have been sent" | **too strong** [ran]. Before a yes he reads the whole filled call and the address. Only the ledger line after a lost answer is thin, and the filled form lies in the journal | partly core |

**A's repairs.** Seven of A's eleven S rows in `attack-machine.md` (1, 2, 3, 4, 5, 9, 10) are closed by 31 added lines, `PROOF` and the closed tool row included. All 49 of A's own tests pass.
S rows left in A: 12, 13, 17, 18. S rows left in B after its one line: 4, 12, 13, 15. So "11 against 5" counts checks that were missing that evening, not designs.
Limits: toy engine, HMAC is a stub, and I did not test a connection that is upgraded *between two builds* under an open row.

### New hits, found by me [ran] (`tests/judge.rs` in each copy)

**J2. The payment went through, but the answer cannot be read.** A tool charges a card, gets `200 {"charge":"ch_1"}`, and the author expected `id`.

| | Payments by one agent | What the model reads |
|---|---:|---|
| A | **6** (all its turns) | `typed -> a number is needed, found null` |
| B | **2** (all my script offered) | `{"refused":"/id: missing"}` |
| E | **1** | nothing; the node stops with `Unread` |

This breaks B's rule 5 ("unknown never becomes data") and A's rule that a refused replay is no answer. It is SERIOUS in both, and neither attacker reported it. E repaired it in this round, because the r1 judge had asked E for it.
Repair [tried]: B 2 lines, A 1 rule and a helper; then one payment each, suites green.
B's repair catches only answers that do not fit the type. When the body fails by its own words after the write, B still pays twice, and so does E, but E tells the model `already done: op.f`. A's rule stops there too; its price is that every failure after a finished write waits for a person.

**J1. A new build while a keyed write is open.** The first answer was lost; then the new build arrives.

| New build | A | B | E |
|---|---|---|---|
| renames a field with a legal upgrade | goes on, same bytes, same key | goes on, same bytes, same key | **stuck**; `held()` had said `[]` |
| the body adds `currency` | goes on, the stored bytes are sent | stops for a person | **goes on, sends other bytes under the old key** |

The reason lies in where each one cuts.
- A stores what the *wire* sends. That form belongs to few people and changes rarely.
- B stores the filled document, which moves by its upgrades, but the request is code.
- E stores the plugin's *operation*. That form changes with every release, no upgrade exists for it, and `send` is code that may print it differently.

E admits the second half ("a new `send` can still print them differently"), not the first. For E this is nearly core.

**J4. B stops when only the header name of an API key was edited** under an open write. The place digest covers the whole record. A with my repair does the same. Safe, but dear.

### The attackers' personal choices
- **People chose E** because a stranger got 7 of 8 components right. The count is true.
  Of A's three gaps one is closed by a constant [tried]. The key in the *body* needs one function of the `http` wire, and "ask, then delete" needs a change of the contract; I tried neither.
  What people did not weigh enough is their own counter-argument: nobody can see what a `Call` of E writes. I confirm it [ran]: a tool whose text says "Looks something up" charges, and the catalog entry shows a form and a slot, no write.
- **Machine chose B** for money. Right about behaviour: when B does not know, it stops. J2 is one more case where B did not know that it did not know.

## 2. Scores

| Criterion (weight) | A | B | E |
|---|---:|---:|---:|
| A author (20) | 8 | 6 | 7.5 |
| B caught early (15) | 8.5 | 7 | 6.5 |
| C coverage (20) | 7.5 | 7.5 | 8.5 |
| D stored data (15) | 7.5 | 8.5 | 5.5 |
| E durability, secrets (15) | 7 | 8 | 6.5 |
| F Rust reality (10) | 7 | 7.5 | 7.5 |
| G cost (5) | 4 | 5 | 5.5 |
| **Total / 100** | **74.5** | **72.3** | **70.0** |

**A**
- Author 8: 221 lines for the calendar, the least. The document is silent on secrets, letters and app logins, which cost seven errors.
- Early 8.5: number, name and class of writes, kind and output stand in the catalog. Minus: 8 of 13 typical mistakes accepted, two of them closed by 2 lines.
- Coverage 7.5: Kafka, 5 GB and a browser fit the wire. Callbacks and pipes between connections do not, by its own words.
- Stored 7.5: both cases of J1 go on. Minus: two trees, so no condition between a need and a field; a text cursor cannot become a record.
- Durability 7: best cancel, it works without the plugin. Minus: many missing checks, J2, and whole requests with their secrets in the ledger, which main forbids today (`call/journal.rs:335` "digest it, never store it").
- Rust 7: the macro carries the design, and a layer of wires has to exist. Cost 4: wires for every protocol and a new column for requests.

**B**
- Author 6: 356 lines; 10 concepts, 15 for whoever wraps a client.
- Early 7: the documents are closed, with the place of each error. Minus: the catalog names neither writes (core) nor outputs (one constant).
- Coverage 7.5: S13 is the best of the three. N11 and N12 are paper; a letter proved by a token cannot be checked.
- Stored 8.5: a cursor moved to a new shape, all 11 records in main's v1 shape moved, a resting step is a document with the same upgrades.
- Durability 8: fewest hits, secrets kept out of the ledger lines, two workers and edited addresses held. Minus: J2, a refused kill that can never be repeated, every changed body wakes a person.
- Rust 7.5: no macro touches `impl Component`. Cost 5: the ledger stays as it is.

**E**
- Author 7.5: 282 lines and a stranger's 7 of 8. Minus: 34 names in all.
- Early 6.5: accepts the fewest wrong documents, but writes of a `Call` are invisible and `held()` was silent in three cases.
- Coverage 8.5: the only one with "ask, then go on" and with a letter that must be proved; kinds meet without new traits.
- Stored 5.5: no code has ever read its JSON, a second upgrade is skipped in silence, and J1.
- Durability 6.5: the only one right on J2, and it says what was done. Minus: a job lost when the plugin is missing, secrets in clear in the approval text.
- Rust 7.5: clean crates, but `type Needs` cannot stand beside the old trait, and a node that is an operation costs 20 KB. Cost 5.5: `slot_bindings` stays.

**Noise.** About 3 points for one judge. J2 alone moves durability by a point in two entrants. I claim no order between A and B. B against E (2.3 points) is not proved by the numbers.

## 3. The three decisions, each on its own

**1. Who holds the client, and what is a write? A's answer.**
It is the only one where the question "what can this do to the outside?" has an answer before the run, made by the compiler: `Step<Once>` in the signature stands in the catalog. B's names are strings inside a body, and in E the operation is chosen inside a body.
It is also the only one that survives both cases of J1, because the stored thing is the request itself.
Two limits. `post_that_only_reads` and a socket of one's own still rest on the author's word, as in B and E. And the rule for *ends* is best in E: an answer that cannot be read is a stop, and a failure says what was already done.

**2. Where is a chosen connection stored? B's answer**: at its address in the form, lists of needs as named rows, the filled step as a document of the same kind.
Evidence: 0 wrong rows in r1; closed by its parser, with the place of the error; the same steps move saved records, tickets and cursors, where A holds the cursor for ever and E notices nothing.
Price: "who uses it" needs an index table, and B's place digest is too coarse (J4).

**3. How is a kind stated? By what comes back**, as in A and B, with the phases required.
The guarantees are equal in all three. A new kind cost 7 lines in one crate in B, 12 in three in A, 18 in four in E. E's real advantage here, `woke`, comes from the shape of its question and not from a trait per kind.
Between a return type (A) and `type Gives` (B) the evidence is thin: A is shorter for authors, B needs no macro. I lean to A because the signature then says needs, writes and kind in one place.

## 4. Who leaves: E

1. **Its answer to decision 1 is the weakest place to cut.** It is as strict as A for the author, but the stored thing ages fastest (J1), and a `Call` still hides its writes.
2. **What is best in it can be moved, and I moved two pieces.** The rule for unreadable answers fits A and B, the proof of a letter fits A [tried].
3. **What cannot be moved, a trait per kind, carries no guarantee of its own.** `type Gives` forces the same phases.
4. Its stored form, the part that must live longest, has not been read by any code.

**What speaks against this.** E alone was right on J2, a stranger did best with it, and its path from main is the shortest. If the finalists do not take the grafts below, they are worse than E on exactly the money case.

### Grafts from E
| # | Piece | Into | Evidence and price |
|---|---|---|---|
| 1 | **Unread is not refused.** After a finished write, an answer that does not fit never becomes data; a better build reads it later | A, B | [tried] green in both |
| 2 | **`did`**: a failure names the writes that were already done, for the model, the person and the cancel | A, B | in E it is one field; not tried in A or B |
| 3 | **A letter must be proved** before the body sees it: token, signature, or a written reason why not | A, B | [tried] in A, about 10 lines; B: one function for a token |
| 4 | **`woke`**: after an answer or a timeout the same component goes on | A, B | contract change, not tried |
| 5 | **`decide`**: a person can take back every open or refused row | A, B | [tried] in A, for an open write and a refused kill; B's `settle` must accept refused rows |
| 6 | **The old action as one more kind** (`Old`), so that main moves without one big step | A, B | tested by E on a stand-in only |
| 7 | **The output shape in the catalog** | B | one constant |

Duties for both, from nobody's design: a refused repeat stays open; a window and a birth time for each key; a rotation says "same account" or not; the fencing number of main in every commit; renewal of a push channel; an old name for a renamed component; a rule for secrets in requests and answers.

## 5. The question for each finalist

**A: what does a stranger do on the day a wire cannot say his request?**
Give three strangers a service that does not fit today's `http` wire: the key in the body, a push channel that ends after 7 days, an answer that is a stream. Count how many must wait for a change in a crate that *we* own.
If more than one must wait, "about a dozen wires" is false, and authors will ask for the client, which A itself calls the end of the design. A must also name the column, the retention and the secret rule for stored requests in main.

**B: can the catalog name every write of a component before the run, checked by rustc and not by care, without making requests data?**
If B needs a list that the body is compared with while it runs, its guarantee is kept by care. If it needs typed requests, it has taken A's answer to the biggest decision.
Second, with a number: how many people are woken in a week with daily deploys, when every changed body and every edited header name stops an open write?

## 6. Is the best design one of the entrants?

**It is A with decision 2 replaced by B's answer. It would still be A.**

*Do the pieces fit?* I tried the part that could have failed. I wrote a translation between A's records and B's shape (`{use, v, data, sources}`, needs at addresses, tools as named rows, a choice as one key, `pick`), 39 dense lines, `A4/engine/src/bform.rs`.
I put it into A's engine, so that each record it starts or opens, or checks and finds in order, goes through B's shape and back. **12,149 passes, 780 distinct records, 1 difference, A's suites green.** The one difference is a record with a need that its component does not have. No verb, wire, macro or signature changed.

*What this does not show.* Only the shape fits. B's upgrade steps, its closed parser and conditions between a need and a field were not run on A's cards. The way back needs the component's card, so a record whose plugin is missing cannot be turned back into A's form.

*Why it is still A.* A names its core in its section 7: nobody but a wire holds a client, a write needs a right in the signature, a request is data, a verb is a function. The place of a connection in JSON is not in that list.
The other way round is not true: B with A's decision 1 loses its gate and its closures, which B's section 11 names as the difference from A.

*What follows for the final.* The hybrid is not an entrant yet. A has to show it in its own crate, with B's steps on A's cards. If it cannot, A and B are to be judged as they stand, and then I would not call a winner from my numbers.

## 7. What I did not check

Step 1 on main, the S15 numbers, the line counts of the calendar plugins, B's 3,000 random runs beyond seeing them pass, real sockets, Postgres, two real workers. Grafts 2, 4, 6 and 7 are not tried.
All repairs marked [tried] ran on toy engines in memory. They show the size of a change, not that it is finished.
