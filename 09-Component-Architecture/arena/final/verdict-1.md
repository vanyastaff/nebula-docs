# Verdict of the final, judge 1

**The winner is A.** I am about 68 percent sure. Totals: A 76.5, B 71.5, with a noise of about 3 points for one judge.
A is not ready as delivered: main's own Slack, Stripe and generic webhooks cannot be written in it. I repaired that in a copy, in a few lines, so I count it as a hole and not as a limit.

My code: `/tmp/final-one`. `A3` and `B3` are copies with my crate `judge1` in each; `A4` and `B4` are copies with my repairs. No original and nothing in `nebula` was changed. I did not look for the other verdict.
Marks: **[ran]** I ran it. **[read]** I read it in the code. **[tried]** I built the change in a copy and ran the suites.

## 1. What I verified
| Claim | Result |
|---|---|
| A: 69 tests, 21 wrong programs refused | [ran] true, both |
| B: 88 tests, 28 wrong programs refused | [ran] true, both. `run.sh` fails if the target folder holds two builds of the macros; that is a fault of the script |
| B: 82.6 people a week | [ran] true, to the digit |
| A: "nobody waits for a crate that we own" | **false for one common case**, see 2 and 3 |
| Not checked | 221 and 257 lines of the calendar plugin, compile times and sizes, A's 27 broken rules, all of the plan for main |

## 2. My three components, written from the documents alone
1. **DNS record**: read, then create, change or do nothing.
2. **Slack mention**: the address is pasted by a person, so there is no registration call. Slack gives the secret and signs `v0:time:body`; it also sends a challenge.
3. **Canary release**: send a write, ask a person, then promote or roll back. A cancel or an hour of silence rolls back. No kind offers this directly.

| | A | B |
|---|---|---|
| Lines at width 100 (rustfmt, no blanks, no comments) | 54 + 52 + 51 = **157** | 67 + 46 + 80 = **193** |
| Compiler errors in the first round | 5 (three with one cause: A.md does not say how the constant of a set of verbs is called) | 2 |
| Compiles in round | 2 | 2 |
| DNS | right in all three cases; after a lost create a person is asked | the same |
| Canary | **right the first time**: yes, no, cancel and silence, each across a restart | **wrong without a word**: `POST /deploys` went out twice |
| Slack | **cannot be written honestly** | runs, but Slack's signature cannot be checked |

**The canary in B** [ran, read]. After an answer the body runs under a new ledger name (`who/woke/n`, `engine.rs:340`), and `Wait` keeps no state. Two things follow.
- A write that stands above `match cx.from()` is sent again under a new key. My small test charged a card twice in a run without any crash. Neither rustc, nor the catalog, nor B.md says so.
- The answer of that write (the id of the deploy) cannot be carried over the wait. The legal way is a `Turn` with a `Call` field that the *user* must fill with a second component. That is where the 80 lines come from.

I tried the obvious repair, the same ledger name after the answer: one line, and B's own suites stay green. But then the style of B's own document (`First` sends, `Said` sends something else) stops at a person with "`Tell` was begun by an earlier life". So B needs a decision about its contract here, not a line.

**Slack in A** [ran]. `Hears` requires `Ends`, so I had to invent a request, and "off" really sent my `DELETE /there-is-nothing-to-end`. The engine checks the letter with its own secret, so a genuine letter from Slack is refused.
Main serves `"slack" | "stripe" | "generic"` today (`crates/action/src/webhook/factory.rs`), so this is a step back from main.
Repair [tried]: `Hears` without `Ends`, and `door.listen(&login, "key", hook)`, about 7 lines in core and engine. A genuine letter starts one run, the same letter again none, a forged one is refused.

**Slack in B** [ran]. An own secret and "nothing to end" are there. `Proof::Hmac` signs only the body, and the letter reaches the author as parsed JSON, so he cannot check the original bytes either.

Small faults in A: a value with `&` in `.query(..)` changes the request (B encodes it), and an argument with the same name as its function does not compile, with a strange message.

## 3. Three attempts to break each claim
| | Attack | Result |
|---|---|---|
| A1 | **Names in the lock file.** 11 changes to a published plugin: argument, output, step, class, answer form, held thing, event, optional to needed, a new needed argument, version without upgrade, renamed component | **held, 11 of 11** [ran]: 9 are errors of rustc, 2 are refused at admission. A harmless new field in a private answer type passed |
| | The lines of one component are lost in a bad merge, then a rename | **broken**: compiles without a word [ran]. The lock must be compared with the last release |
| | Four of the same renames in B | all four compile without a word; the documents break later. A.md says this would help B, and it is right |
| A2 | **Foreign requests.** `Bring` with class `Read` whose `go` copies an object | **broken** [ran]: the card shows a connection and a text, no write. B refuses the same thing (`a pass of Looks does not open the client itself`) or lists it as `Claims`. `post_that_only_reads` has the same hole |
| A3 | **The stored form.** 15 hostile documents | 14 right [ran]. A value and a source at one place are accepted; B refuses that |
| B1 | **Declared writes.** Send without declaring; look with a write | held [ran] |
| | A component that takes a connection to a password and returns it as its output, or sends it to a host of its choice | **broken** [ran]: `u:p4ss` is the output, and the catalog says nothing. In A a body holds only the *name* of a secret, and the host list applies |
| | A write declared and never sent; one write in a loop | the first is silent; the second is found in the run, after one request went out. In A the second is E0382 |
| B2 | **Request as data.** 100 KB with a clock in it; a password in the body and one more field in the new build | a person is asked, both times [ran]. A repeats the stored request in the first case. It also repeats the password request, because it stores a name; I ran that with an unchanged build, and the simulation shows that A sends the stored request when the body has changed |
| B3 | **82.6 people a week.** The same dice on A | A wakes **129.2** [ran]. With more services without keys: B 217, A 296. Nothing was sent twice |

**B's best number can be moved.** I gave A's HTTP wire `found_at(..)`, B's idea [tried, about 12 lines]: 129.2 became **96.0**, and 296 became 228.
About 13 of the 96 are renamed steps, which A's lock forbids in a published version. Without them the two are level.

## 4. Scores
| Criterion (weight) | A | B | Evidence |
|---|---:|---:|---|
| A author (20) | 8 | 6.5 | 157 against 193 lines. A's body reads from top to bottom, also over a wait; B's correct canary needs two components and work by the user. Minus A: 17 concepts, an ugly `plugin!` list |
| B caught early (15) | 8.5 | 7.5 | A: a second use of a right and nine renames are errors of rustc. B: 28 of 28 and an honest view for reads, but it is silent on renames and on the double charge. Minus A: a hidden write behind `Read` |
| C coverage (20) | 7 | 7 | A cannot say main's three webhooks. B cannot write, wait and then use what it wrote. Each is a daily case |
| D stored data (15) | 8.5 | 8 | A's upgrades are checked against names that were really published. B's parser is stricter, its requests have versions, its random tests are the best |
| E durability, secrets (15) | 8 | 7 | A: no body sees a secret; requests with a secret or 100 KB are repeated. B: fewer people woken; but a double charge without a crash and passwords in clear |
| F Rust reality (10) | 7 | 8 | B is a plain trait on a plain struct and can be tested without an engine (S12). In A the macro is the contract, and I found no test without an engine |
| G cost (5) | 4 | 5.5 | B keeps `Component`, the derive and #1227. A closes #1227 and replaces the traits |
| **Total / 100** | **76.5** | **71.5** | Noise: about 3 on a total, 1 on a cell |

## 5. What this owner values
| Value | Who is nearer | Why |
|---|---|---|
| Right long-term design over compatibility | A | the lock is the only piece in this tournament that knows what was *published*. For documents that must be readable in ten years this weighs most for me |
| Nothing written twice | A | one signature is form, needs, writes and kind. In B the fields of my DNS record stand in the form and again in two requests. The lock is a second copy, but a generated one that rustc compares |
| Identity as an associated const | **B** | `const KEY` by hand. In A it is a text in an attribute, and the macro makes `Verb::ID` of it |
| `*Metadata` and `*Definition` | nobody | both dropped the words; `Meta` and `Card` are the same split under other names |
| No factories by hand | both | B's `entries![A, B]` is nicer than A's `<On<X> as Trait>::VERBS` |
| Fits main | **B** | but the difference is smaller than it looks: A now has the stored form of #1256 and a row per operation. Function arguments scale: main's 22 plugin and credential forms have a median of 2.5 fields, one has more than 7 |

**Why A, in one paragraph.** I think of a thousand plugin pull requests. In A the reviewer reads one signature and the changed lines of the lock, and knows what the component needs, what it may write, and which saved workflows it touches. What A could not do, it refused loudly.
In B a component that compiled and passed admission paid twice, and no line of the document warns of it. The holes of A that I found close with a few lines each. Three holes of B (waiting, secrets in the body, published names) are contract work, and two of them would be taken from A.

## 6. How sure, and what would change my mind
**68 percent.** B wins for me if one of these is true.
- The owner wants a component to be a *type* with a hand-written `const KEY`, and no macro between author and trait. Then: B, with A's lock, named secrets and a `Wait` that keeps state.
- B shows those three pieces in running code and stays near A in length.
- Ten real plugins ported inside `nebula` show that errors out of A's macros, or the editor, cost authors more than the 20 percent of lines they save.

## 7. From B into A: only what I saw fit
| Piece | State |
|---|---|
| `found`: ask the service before a person | [tried] about 12 lines, 33 to 68 fewer people a week, nothing sent twice |
| An own secret for a letter, and a hook with nothing to end | [tried] about 7 lines, real Slack signature accepted |
| A foreign read stands on the card (B's `Claims`), as an argument `Look<R>` | [tried] 3 lines and one per caller; the card then shows `Step(Read)`, and the lock noticed the new name by itself |
| A value and a source at one place are refused | [tried] 1 line |

With all four, 67 of A's 69 tests pass. The two others pin what changed: the digest of an HTTP request that has one more field, and the lock file of the crate that got `Look`.

**Wanted, but not tried by me:** versions and upgrades for a brought request (B's `Operation::VERSION`), a unit test without an engine (`Use::fake`), encoded values in queries. A must also replace `post_that_only_reads` by a declared read.

## 8. Three decisions for the owner before any code
1. **Is the function the contract, or only the way to write it?** I recommend the second: the macro writes `impl Component` with `const KEY`, and `Meta` and `Card` become `*Metadata` and `*Definition`. Then the owner's rule about identity holds, and a component can still be written by hand. This also decides whether #1227 is closed, as A wants, or serves as the target of the macro.
2. **May the ledger keep a request while its row is open?** Main says "digest it, never store it". Both finalists need the change. To settle: a sealed column, deletion in the same commit that closes the row, secrets only as names, and one release that can read such rows before any release writes them.
3. **Is `contract.lock` a gate for release?** It protects only if a plugin without it is refused and if CI compares it with the last *published* one, because a lost block is silent. To settle: who may change a published line, and whether main's present components get their first lines now.

## 9. Limits of this verdict
Both engines are toys in one process: no Postgres, no second worker, no socket. My repairs show the size of a change and not that it is finished. The mix behind "people a week" is B's assumption, and my second mix is mine.
I chose three components that wait, listen and write; three pure SQL nodes would have shown less difference. I scored the finalists as delivered. With the repairs, A gains more than B.
