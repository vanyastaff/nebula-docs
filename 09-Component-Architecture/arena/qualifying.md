# Qualifying verdict

Independent judge. Read: FACTS, TRIAL, FIVE, all source ideas, the prototypes `rehearsal*`, `world*`, `stops`; checked Nebula where a score hung on it.
I also attacked the two inventions with small tests of my own (`/tmp/judge/src/judge.rs`, `judge_d.rs`; the 14 original tests still pass there).
Scores are for the potential after strengthening: a missing feature that can be added counts lightly, a limit that follows from the core claim counts fully.

## 1. Scores

| Criterion (weight) | A Connection | B One form | C Rehearsal | D Owned things | E Thin base |
|---|---:|---:|---:|---:|---:|
| A author (20) | 8 | 7 | 5 | 4 | 6 |
| B caught early (15) | 7 | 7 | 8 | 7 | 6 |
| C coverage (20) | 7 | 8 | 5 | 5 | 6 |
| D stored data (15) | 8 | 8 | 6 | 6 | 7 |
| E durability, secrets (15) | 7 | 7 | 8 | 8 | 6 |
| F Rust reality (10) | 7 | 8 | 5 | 5 | 9 |
| G cost (5) | 4 | 6 | 3 | 3 | 9 |
| **Total / 100** | **72.0** | **74.0** | **59.5** | **56.0** | **66.0** |

Order: B, A, E, C, D. B–A (2.0) is inside the noise of one judge. C–D (3.5) is close: +2 for D on coverage would turn it. So D does not leave on the number alone, see section 2.

### A — Connection with methods
- **Author 8.** Shortest of all: N1 12, N2 18, N15 13, R2 21 lines (author.md table); 90 % of 11,383 Pipedream actions hold exactly one `await`. Minus: type errors land in macro output.
- **Early 7.** `Ticket<J>` without `cancel` does not build (durability.md §2, checked). But everything longer than one call is a block or fragment in JSON that `rustc` never sees.
- **Coverage 7.** One protocol per return type covers N2–N6, N9–N17; N18 is the block `scope`. N1/N7/N8 have no connection, so the central idea says nothing about them; a need in a union is missing (author.md, S13).
- **Stored 8.** `{on, verb, version, args}`: addresses are local to a call, so a new row moves nothing; the main need has no name to rename; where-used is one column. Minus: the header name of a login moves to another record (editor.md, S5 weak).
- **Durability 7.** Crash tests once per protocol, author never holds progress. But the author stands inside the live client: three requests in one method are one ledger row. That is *less* than today's `Operation<R>` (`crates/resource/src/call/mod.rs:443`).
- **Rust 7.** Compiles, one boxed future per verb. The whole-`impl` macro carries the design; a foreign crate cannot add methods (E0116) and needs a second spelling.
- **Cost 4.** The Rust side shrinks, the document, plan compiler and editor grow a lot (blocks).

### B — One form, needs at addresses
- **Author 7.** One concept (a struct) for four families; N1 15, N2 28, N15 19, R2 22 lines. Longer than A for the common node.
- **Early 7.** Needs, loaders and login alternatives are typed at any depth. But the author of the idea showed its worst bug himself: a row inserted in front of `data`, `sources` left alone, was *accepted*, and table `a` went to the database of table `b` (editor.md A).
- **Coverage 8.** The only entrant where S1, S2, S13, R3, C2 are not features but what a struct already says; today's derive reads only the top-level named fields (`crates/action/macros/src/field_slots.rs:59-107`). N18 is weak; webhook and remote job need a second shape beside `run`.
- **Stored 8.** One record and one set of upgrade steps for nodes, triggers, resources, credentials; `move_value` moves a need. Minus: moving a field is now a binding migration, and it needs a new list type (`Keyed`).
- **Durability 7.** Journaled handle as today, ids only in `sources`, S9 holds. Minus: an address confers authority.
- **Rust 8.** The opaque grip has a precedent (protected text in `crates/schema/src/validated/typed.rs:23-33`). Known limits are loud: `flatten`, and a union with content before tag.
- **Cost 6.** Shortest way of the new designs: new source kinds, one decoder leaf; slots move into forms.

### C — Rehearsal
- **Author 5.** N2 is as short as B, but `Later<T>` enters every form, request and result; only `fn` pointers may touch a value.
- **Early 8.** Best of the five: effects, waits and arguments before the run; a missing case does not compile; two builds can be compared. Not 9, because the seal is not a seal (tests below).
- **Coverage 5.** N5 and N13 are not in the prototype, and I could not write them: a list that exists only at run time cannot be walked (`Vec<String>: Cases` is not satisfied, E0277). `Vec<Wish>` of an agent is the same case. Streams (N12, N17) and scopes (N18) are not said at all.
- **Stored 6.** The document is B's form. But the journal row is matched by *ordinal and shown text*, so the text of every request is a stored format that nobody declared.
- **Durability 8.** Row before send, same once-key after a crash (tested), approval can show the exact request, a new build is checked against sleeping runs without sending.
- **Rust 5.** `cx.call(&mut self)`: two calls at once are E0499. A blocking side effect in a body runs *for real* at activation.
- **Cost 3.** Every body, request and vendor client is rewritten.

What I ran against C:

| Test | Result |
|---|---|
| fan-out to 12 / 13 targets, failures collected instead of propagated | 13 distinct paths, 4,096 walks / `Err(TooManyPaths)`: the work is 2ⁿ |
| fan-out to 64 / 65 / 500 targets, failure propagated | complete / `unbounded: true` / `unbounded: true` |
| `map(\|c\| { STATIC.store(c); c })`, then branch on the static | rehearsal says `may: {}`, the run inserted a row |
| non-awaiting side effect in the body | rehearsal reports nothing, the effect happened once |

The limits 64 and 4096 are constants and may be raised; the growth, the missing list and the ambient side effects are not constants.

### D — Owned things
- **Author 4.** `Thing`, `In`, `place()`, `Ends`, `Settles` and four ways to hold; `Query<'w>` with `impl Component for Query<'static>`. Most nodes are one GET or POST and own nothing, but pay for all of it.
- **Early 7.** Use after give-away, unordered writes and a missing undo are seen before the run, by nobody else. But see the tests: silent where it matters, loud where it should not be.
- **Coverage 5.** Strong for N3, N6, N9, N16 (what must be ended). "What is left behind and who owns it" says nothing about N4, N5, N7, N12, N13; none of them is in the source or the code.
- **Stored 6.** Fields at any depth as in B, plus the book; `place()` strings become permanent identities built by hand by each plugin author.
- **Durability 8.** The only entrant that ends what is left after cancel or crash; limits counted in the ledger. Minus: see the ambiguous close.
- **Rust 5.** GAT over the form lifetime, `Args<'w>` with `dyn Any` lent mutably. It compiles; its errors will be lifetime errors.
- **Cost 3.** Things, places and ends for every service first.

What I ran against D:

| Test | Result |
|---|---|
| two parallel writes, both sheet ids are expressions | `check() = []`, no warning |
| two parallel inserts into one database, which says `ORDER = Itself` | reported as a conflict; `ORDER` is declared and never read (prototype gap) |
| capture sent and accepted, answer lost, run ends | log: `hold`, `CAPTURED`, `void pi_1`: the engine undoes what may have happened |

The check also sees one run only; two runs of the same workflow, the usual race, are not ordered by it.

### E — Thin base, a trait per kind, separate slots
- **Author 6.** Ten or more author traits, chosen by hand; but each has named, required methods and good messages. Boilerplate (P4) goes.
- **Early 6.** A trait per kind makes illegal results unwritable if `ActionResult` is really split; a flat slot name cannot point at the wrong row.
- **Coverage 6.** The list in FIVE.md has no trait for a human answer, a callback, a token stream or a scope. Today a resolved wait goes straight to `Completed` (`crates/engine/src/engine/frontier/heaps.rs:345-349`), so N9 cannot return a typed form. S13 cannot be said with flat slots.
- **Stored 7.** Separate named slots are the simplest where-used index and are immune to reordered lists. Two places to upgrade.
- **Durability 6.** The ledger works in production code. Progress stays a position in author code with a contract in prose (`crates/action/src/agent.rs`, "Determinism contract"; `journal.rs` is 4,215 lines).
- **Rust 9.** It exists.
- **Cost 9.** Incremental.

## 2. Who leaves: D, Owned Things

1. **It is a layer, not a contract.** It asks what a component leaves behind. For a page, a batch, a branch, a stream and an agent the answer is "nothing", and then it has no more to say. Strengthened, it would have to borrow the form from B and the kinds from A or B. What is then its own is the book.
2. **It loses the least by leaving.** The book, `Ends` and the limits live at the journaled handle and need no `&'w mut At<T>` in the author's form. C is the opposite: a body that reads plain values can never be rehearsed, so C dies completely if it goes. That is why D leaves and not C, 3.5 points away.
3. **Its most original part is its weakest.** The borrow check compares strings; it is silent for an id from an expression and blind across runs.

**The one graft: the book of open things, into A.** A row "maybe" before the call, the identity after it, an owner, and `Ends` required from the type; at failure, cancel or crash the engine ends what is still open, last made first, and shows this list before the run.
A is the right host: `Ticket<J>`, `Question<F>` and `Hook<E>` are already engine rows with an end of their own. `Ends` becomes their common supertrait, and "a hold on a card" gets a protocol that A lacks today.
Condition: a thing whose last call has an unknown result is settled by the ledger first and never ended blindly.
Do not graft the borrow check or the borrowed form fields.

## 3. Objections

### A seat: yes, Named Stops deserves C's seat
FIVE.md excludes Named Stops because "every `await` becomes a public storage format". C has the same storage format, and hides it: ordinal plus request text. A visible, versioned row that a starting server can compare with the binary is better than an invisible one.

- It knows every operation and wait of a node *from the type* (`StopSet::CARDS` in `proto/durability-src/stops.rs`), with no path limit, no sealed values and no dry run of real code. It does not know the arguments; that is C's true advantage.
- It writes N5 and N13 today (`All<RunTool>`), which C cannot, and concurrency is declared.
- The commit comes before the send and nothing is replayed by position. C is the replayed async function that durability.md rejected; it answers objection 3 (the catalog sees inside) and half of 1, not 2 (a redeploy replaces the code under a sleeping run: C *reports* the break) nor 4 (a week of steps is replayed).
- The "five calls in one operation" escape exists in every entrant: in A in any method, in C in any `Request::send`.

My score: author 5, early 8, coverage 8, stored 5, durability 9, Rust 8, cost 3 = **68.5**, against 59.5 for C. The author price is real (N15 is two stops, a saga is ten structs); the one-call derive covers the 90 %.
**Remedy:** put Named Stops in seat C, with the rehearsal as its graft (walk the stops, show the first requests with holes). If the organiser keeps the seat as it is, C must answer the question below, or it is only a preview tool.
None of the other four deserves a seat; I agree with the reasons given.

### Merges
- **Dishonest: Solved Warrants inside D.** Its core claim was that nobody names a connection: a solver finds the one that can do this act *for this host*, writes the reason into a lock, and an approval is a missing grant. D kept only the cut and the counter, which the source itself calls "about 30 lines at the handle" for any design. The merge weakened Warrants and flattered D.
  It should not vanish with D. Free for every survivor, with attribution to invent-foreign.md #1: `within` counted in the ledger, a yes bound to the exact act, and *facts in the need* (`Use<dyn SignHttp>` plus the host of the form), which stops a Slack token on a GitHub API, a hole of B.
- **Half dishonest: Wire Exchange inside C.** "Requests as data" was already in Rehearsal. What was special was lost: two pure functions, no `async` in plugins, signing owned by the engine, tests without a runtime. Its fit for one-call nodes was never tried.
- **A took the closed reading of its sources.** editor.md B has an agent as a verb and foreign verbs as free types; operations.md #2 has open packs. FIVE.md says "`impl` methods" and "agents are blocks". Its champion may take the open reading back.
- **B** lost versioned abilities (`http.auth@1` with a bridge) from Contract Exchange. Its champion should restore them.

## 4. The question each champion must answer

- **A.** What exactly is `&self`? Show create issue → add labels → add assignees with a crash after the second call, written by a crate that does not own the GitHub connection, so that no request can miss the ledger.
- **B.** What makes it impossible, not just unlikely, that a reorder, a copy, an upgrade or a model's edit gives a row the connection of another row? Show the stored form for an agent with N tools and for a fan-out whose rows are computed at run time.
- **C.** A list of 500 mails exists only at run time, 3 fail, ten go out at once, and a new build with one more call arrives after mail 250: what does the rehearsal say before the run, and what happens to the sleeping run?
- **E.** Why are you not B? Name one trial scenario where flat slots and a trait per kind beat needs in the form, and solve S13 without inventing addresses.
