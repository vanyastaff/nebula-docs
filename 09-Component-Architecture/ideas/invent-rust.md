# Two inventions from what Rust and a journaled single binary make possible

The inventor's text was lost; its code was not. This file was written by the organiser from the scratch crate
(`prototypes/invent-rust-src/{rehearsal,rehearsal_nodes,world,world_nodes}.rs`, 14 tests pass on rustc 1.100, std only,
stubs for JSON/HTTP/SQL/storage, derive output written by hand). Everything quoted as output is real output.

## 15. Rehearsal
**Core claim.** A component is an ordinary `async fn` over *sealed* values. Before the workflow is switched on, the engine runs the same body with
holes in place of run-time values and walks every path; the result is a complete list of what this node can do, on which connection, with which
arguments. The run executes the same body with the values filled in.

- `Later<T>`: a value that exists only while the workflow runs. No `Deref`, `PartialEq`, `Debug`. `map(fn)` takes a `fn` pointer, so nothing leaks out
  (E0308 checked). Comparing it does not compile (E0369 checked). A plain `String` in the form means "must be known before the run"; an expression there
  is a type error (E0308 checked).
- `cx.call(&self.db, Request)`: the only way to do I/O. `Request::show()` is what the rehearsal and the journal record. `EFFECT = Read | Write | Once`.
- `cx.open(later).await`: look inside. The type must be `Cases` (an enum); the body must handle every case (E0004 checked), and the rehearsal walks each one.
- What `run` gives: `Later<T>` (in a run), `Found<E, M>` (in front of runs: a trigger with events and a mark), `Live<L>` (under runs: a resource or credential).
- Needs are fields `On<S>` at any depth, also in lists and enum variants; an alternative login is an enum and a plain `match`.

Real output, before any run:
```
stripe.charge      [Once] stripe.charges.create on res_stripe: {customer: ⟨order./customer⟩, cents: ⟨computed from order./total⟩, currency: "eur"}
                   → fails, the call was refused | fails: card declined | gives ⟨answer of stripe.charges.create./id⟩
slack.approve      [Write] slack.post on res_slack: #ops ⟨draft./text⟩ … → [Wait] wait for a person on decision: up to 72 h
postgres.fan_out   [Write] postgres.insert on res_eu … [Write] postgres.insert on res_us …
http.api           opens https://api.acme.io signed by cred_acme
a loop without a bound   paths 64, unbounded = true, may: {postgres.select on res_shop}
a new build        new in this build: slack.post on res_slack      (the diff of two rehearsals)
```
Also tested: a crash between send and commit leaves one charge (same once-key); a new binary reads the ledger of a sleeping run without sending anything
and reports where it diverges (`still_fits`); a body that awaits something the engine did not make (`reqwest`, `sleep`) is found (`WaitsForSomethingElse`).

**Prior art outside.** Pulumi's `Output<T>` that is unknown in a preview; Terraform's unknown values in a plan; `loom`, which walks all schedules; applicative
effects (Haxl). No workflow rival does it for a node: they show parameters, never what the node will do.
**Class of bug removed.** Surprise effects; undeclared waits; "the declaration says one thing, the code does another" (needs, effects and waits are observed,
not declared); determinism errors found at deploy instead of on resume.
**Weaknesses seen in the code.** Progress is still the position in the author's code (the journal matches by ordinal). `Later<T>` spreads through every body and
every request type. A vendor SDK must be wrapped in requests. Many cases multiply paths (limit 4096); the unknown length of a list needs a rule. A failed call is
explored as one anonymous refusal.

## 16. Owned Things
**Core claim.** A component declares, in Rust's own terms, what it does to the things outside: `&At<Sheet>` reads, `&mut At<Sheet>` changes, `Own<Hold>` takes over
and must end or pass on, `Held<Login>` keeps. The engine keeps a book of every open thing and its owner, and runs a borrow check over the whole workflow.

- `Thing { KEY, In, place() }`: something outside that can be pointed at: a database, a table, a sheet, a card hold, a job, a question. `Ends` says how it is
  ended; without it nobody can own it (E0277 checked). `Settles` says how it is waited for (a job, a question, a timer, a child run are one thing).
- `At<T>::make(op)` writes "maybe" in the book before the call and the identity after it; the result is `Own<N>`. `Own::close(op)` uses it up (second use:
  E0382 checked). Dropped or crashed or cancelled: the engine ends what is still open, last made first. This is `Drop`, from a table, surviving a crash.
- A component's need is a field at any depth; the mode is read from the type of the field (`Field::HOW`). `HoldMoney<'w>` borrows for one step (GAT, the pattern of Bevy's `SystemParam`).
- What `run` returns says who owns it: plain data / the run / the switched-on trigger / its borrowers.

Real output of the check over a workflow, at activation:
```
`hold` is used after it was given away: `capture` takes it, then `void`
`write_stock` and `tidy` both use gsheets/1AbC/Stock, one of them changes it, and nothing puts them in order
gsheets/1AbC/Stock would be held from `read_stock` to `write_stock` while `ask` waits for a person: read it again, or change it with a version check
if write_stock fails: end the stripe.hold made by `hold`
if ask is cancelled:  end the slack.question made by `ask`, end the stripe.hold made by `hold`
```
**Prior art outside.** Rust ownership; Bevy's `SystemParam`; Terraform state; sagas (compensation), where the author writes the undo by hand per workflow.
**Class of bug removed.** Leaked holds, webhooks, jobs, sandboxes and temporary files after a cancel; two branches writing one sheet; a stale read written back
after an approval; a missing undo.
**Weaknesses seen in the code.** Most nodes are one GET or one POST and own nothing, so they pay concepts for nothing. Aliasing is a comparison of strings the plugin
author builds (`place()`); when the sheet id is an expression the check knows nothing. SQL text hides which tables it touches. `end()` is itself an effect that
can fail. `Holds` needs a lifetime on the form struct.
