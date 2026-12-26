# Verdict 2 of the final (a plugin author with three hundred integrations to write)

**Winner: B.** 79.0 to 75.7. I am 72 % sure. The noise is about ±3 points for each, so the margin alone would not decide it. Two things do: what I could not write on A, and that B is the shape main already has.

I did not open the other verdict. The judge before me in this seat left code and no text. I read it, ran it again, and used only what I saw run; I say below where a component or probe is his. One of his probes was wrong (§3, "no hang").
Everything ran in copies under `/tmp/final-two`. All of it is prototypes with fake servers in one process, and nothing here was tried inside `nebula`.

## 1. The suites
| | claimed | what I saw |
|---|---|---|
| A | 69 tests, 21 wrong programs | 69 pass (19 + 20 + 30), and 21 of 21 are refused; `cargo test` does not compile them, I did it one by one. I did not repeat the 27 broken rules |
| B | 88 tests, 28 wrong programs | 88 pass, and 28 of 28 are refused |
| 300 copies of one Jira component, 4 cores, best of 3 | A 5.5 s, B 3.8 s to check, each on its own example | same component on both: check A 1.47 s, B 1.45 s; debug build A 1.97 s, B 2.67 s |

So the claim that one of them is clearly cheaper to compile does not hold. B's debug build is about a third slower.

## 2. Three components of my own
None of the three names occurs anywhere in the tournament. I wrote them after reading the documents, and also the examples and public types in the crates, because neither document alone is enough for a hook or an SDK connection.
| Component | A: lines, errors | B: lines, errors | What happened when it ran |
|---|---|---|---|
| `jira.move_issue`: look up a transition, then a POST without a key, empty 204 | 24, 0 | 31, 0 | Same on both. After a lost answer both stop and ask a person, one POST |
| `airtable.on_change`: the letter only says "look", changes are read with a cursor, the hook ends after 7 days, the service makes the secret (**no kind offers this**) | 33, 0, **second design** | 44, 0 | **A cannot say it as a hook.** B can, with one gap |
| `rabbit.on_message`: blocking SDK, not `Sync`, an ack tag means something only on its own channel | 72, 0 | 70, 0 | Same on both: 7 messages, 7 runs, 7 acks, through a crash before the ack, a new channel and a lost ack. Also right after a crash before the commit |
| Sum | 129 | 145 | One compile round for each file; A needed a second design for Airtable |

**Airtable is the case that separates them.**
- On A, `Hears::hear(&self, &Letter)` is a plain function without a connection, so nobody can fetch the changes. My way out was a poll that registers the webhook in its first round.
  It compiles and starts the right runs, but it leaks: after six days and `off` the log has two `POST .../webhooks` and no `DELETE`, and the book is empty. The new webhook also starts at cursor 1, so what was unread on the old one is lost.
- On B, `Hook::accept` is async and has `cx.look`. The log shows: register, read two pages, a new webhook before the old one ends, both deleted.
- The gap in B: a delivery returns events with ids, but **the prototype stores no run and removes no duplicates for hooks**. The same letter twice gave the same two events twice and `run/` stayed empty. The document promises "one run for each id". Only polls do that. A does it for hooks too.
- Neither can check a letter with a secret that the service itself made and returned at registration. Both of mine say "nobody proves it".
Services that work this way are not rare: thin events, push channels and "something changed" letters are common.

The earlier judge's three, run again by me (Zendesk, Salesforce bulk load, SAP over a blocking SDK): A 28 + 46 + 69 lines, B 35 + 58 + 73. All three work on both, and SAP gets one document for each call through every crash tried. One difference: when the Salesforce job is **done**, B deletes it, because `look` may send. In A `check` has no `Step`, so the finished job stays at Salesforce.

## 3. Attacks
### A
1. **Names in a lock file: held, with one hole.** A renamed step, a changed class (`Write` to `Again`), a changed argument type, a changed output type, and a line deleted from the lock with a rename: all five are compile errors that name the address and the way out.
   A renamed key passes rustc, but admission refuses it and says what to write. A tightened rule (`#[must(..)]` on a published version) is noticed by nobody.
2. **Foreign request types: did not hold as a statement about writes** (probe by the earlier judge). A `Bring` with `Class::Read` that copies an object ran, left **0 rows** and nothing on the card. One `Step` whose `go` copies three times is one row. A.md admits both. Any stranger can do it, without the owner of the connection.
3. **B's stored form: mostly held.** Typed text that looks like a source stays text, a need written into `data` is refused, two sources at one address are refused. But a typed value **and** a source at the same address pass silently in A. B's parser refuses that.
4. **No hang.** The earlier judge's probe looked like an endless loop in A. It was a deadlock in the probe itself. Repaired, it shows a real limit: the clock can wake a body only once ("asked again after the time was over"), so a loop of "wait, look, clean up" cannot be one component. In B it can: mine woke three times and then cleaned up.

### B
1. **Declared writes: held for components, not for abilities.** Leaving out `#[sends(..)]` gives the best error of the final: it says what to write and why. Two ways around it (both probes by the earlier judge):
   an ability whose method writes (`dyn Mailer`) sent a mail while `may_send` said `[]`; and a hand-written `Write` can print `GET /harmless` over a `DELETE`. The first needs the owner of the connection to offer such an ability; a stranger alone cannot do it. That is why this hole is smaller than A's. B.md does not name the first one.
2. **A request as data: held, and better than A.** I renamed a field in a stored SDK request. With `VERSION = 2` and one `Move`, B moved it and sent it again without a person. In A the same change is `Held`; after "send again" it goes on, with one document at SAP. Without the version line B asks a person too.
3. **82.6 people a week: the number is right, the mix is kind.** I get 82.6, and 0 sent twice. The earlier judge threw the same dice at A's engine: **129.2**, also 0 twice. A loses because it cannot ask a service what became of a call, and because a renamed step is `Held`.
   With 35 % writes without a key (many SQL nodes) instead of 10 %, it is 252.7 for B and 296.0 for A. So B is better than A on both mixes, but 82.6 is no forecast.
4. **`found = ".."` is too easy.** Any 200 counts as "it arrived". I used it on "move this issue", the service answered `"status":"Open"`, and the component reported success. It is safe only for an address that exists because of the write.

### Both
- **A hostile issue key leaves its path.** `../../../admin/users?q=` as an issue key went out unescaped in the GET of both. In the POST, A sent it raw and B escaped it, because `#[http(POST "/a/{field}")]` escapes. With an agent filling that field this is a hole.
- **The same write twice in one body.** In A this is a compile error (moved value). In B it compiles, the first write goes out, and only then the run fails with "sent twice: use `send_each`". Here A is plainly better.

## 4. Scores
| Criterion (weight) | A | B | One line of evidence |
|---|---:|---:|---|
| A Author (20) | 8.0 | 7.3 | A is about 12 % shorter and has fewer things to learn; B explains its errors better |
| B Mistakes early (15) | 8.2 | 7.8 | A: lock file, double send does not compile. B: undeclared write, value and source together, upgrade to nowhere |
| C Coverage (20) | 7.2 | 8.2 | A: no hook that must read, no clean-up after a job, one clock wake. B: all three, but no duplicate check for hooks |
| D Stored data (15) | 8.0 | 8.5 | A: published names are protected. B: stored requests have versions too, and the parser is stricter |
| E Durability, secrets (15) | 7.5 | 8.2 | 129.2 against 82.6 people on the same dice; A's read that writes leaves no trace; B seals every answer, A only where the author names the place |
| F Rust (10) | 7.0 | 7.5 | B is a struct and a trait, which tools and people can read; A lives in attribute macros. B builds slower |
| G Way from main (5) | 5.5 | 7.5 | B keeps `Component` with `const KEY` and a derived form, and uses #1227; A closes #1227 and deletes the trait |
| **Total of 100** | **75.7** | **79.0** | noise about ±3 each |

## 5. Why B for this owner
- **Identity as an associated const** is what an author of B writes. In A it is a string inside an attribute, and the const exists only in generated code.
- **It fits what exists:** `Component`, a derived schema on a struct, `data` + `sources`, the ledger per operation. A replaces the first two for about 30 crates.
- **Three hundred integrations by other people and by models:** a struct, a `run`, and a list of requests with verb and path can be reviewed by reading. On A's card a write is a name and a class (`create: step write`); on B's it is `POST /jobs/ingest`.
- **Nothing written twice** speaks for A: in B a field often stands in the form and again in the request. I count that as B's real price, up to 12 lines for a component.

**What would change my mind:** if in A `hear` got a connection, `check` got steps and a lost write could be looked up, and the lock covered brought requests, the two would be level and A's shorter surface would win. Or if real authors in a trial make clearly more mistakes with B's request structs than with A's functions.

## 6. What must go from A into B
I put the first three into a copy of B (`/tmp/final-two/B3g`, 8 dense lines changed). All 103 tests there pass: B's 88 and those of both judges in this seat.
1. **The proof of a letter that says what is signed** (`header`, `prefix`, `over`) and a letter with its **raw text**. B compares the bare header with a hash of parsed JSON, so GitHub's `sha256=` and Slack's `v0:time:body` cannot be said today.
   With the graft a Slack-like letter passes and a forged one is refused. The prototype still rebuilds the raw text from JSON; the real one must keep the bytes.
2. **Runs of a hook stored by event id**, as in A's `letter`. Afterwards my Airtable hook started two runs for two letters, not four. The real one must do it in one commit.
3. **The lock file with published names.** Everything it needs is in B's catalog. A renamed field and a changed class of a write are both noticed. Seen as a function that admission can call; **not** tried as an error of rustc, which is where A has it.

Wanted, but I did not see it fit: A's error for a second send of the same write before the first one leaves. `Step` does not fit `cx.send` as it is.
New for both: escape every value that goes into a path, also in reads; and a place for a secret that the service returns at registration.

## 7. Three decisions for the owner, before any code
1. **May a request be stored?** Main says "digest it, never store it". The winner needs open requests in the ledger, without secrets, until the row is closed.
2. **What does the catalog promise about writes?** Either "every write" with abilities forbidden to write, or "every write we can know of" with the word "not known" shown for abilities, old actions and hand-made requests. I advise the first.
3. **Are published names frozen by a file that the build and the hub check,** and is a plugin without that file refused? It has to be decided before the first foreign plugin is published.
