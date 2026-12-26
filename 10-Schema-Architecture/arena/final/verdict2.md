# Final, judge `final2`
C.md was read before A.md. My copies and tests: `/tmp/final2/{A3,C3,M}`; tests `A3/app/tests/fj_{author,attack}.rs`, `C3/demo/tests/fj_{author,attack,flat}.rs`, `M/tests/rows.rs` (main's crate, commit 967160a).
Marks: **[run]** I ran it, **[read]** I read it in the code, **[claim]** the champion's word.

**Winner: A (Cases), 74.3 to 72.8. That is far inside the noise (±3.5), so the points do not decide.** What decides: A's worst fault, "no way back", is mostly not in its model (section 3), and C's worst fault, the conditional answer as an `Option`, is.

## 1. Rerun
| | A | C |
|---|---|---|
| tests | 120 green, 0 red [run] | 87 green, 0 red [run] |
| mistakes refused by rustc | 51 of 51 [run] | 32 of 32 [run] |
| q1 | same 175, told 25, silent 0; new nodes in the old build: 200 of 200 refused [run] | same 120, told 70, person asked 10, silent 0; back 200 of 200, with a pack [run] |
| q2 | prints S39 D4 W0 I5 [run] | prints S37 D3 W0 I8 [run] |
| q3, 300 forms with two editions | 4.7–5.8 s; 37.9 MB as built, 2.6 MB stripped; one file of 170 KB [run] | 8.3–8.5 s; 54 MB as built; 300 files [run], 1.35 MB [claim] |
| a new kind | 10 rustc errors in 6 files, 7 files in all [run] | 5 rustc errors in 3 files; `check` and `plan` silent for rustc [run / claim] |
| referee, seeds 424301, 909091, 616263 | 21 299 judged documents, 0 broken [run] | 12 699 judged, 0 broken [run]; about 40 % of the pairs did not translate into C's dialect (fault of the harness, not of C) |

The two q1 are **not the same question**. In A `format` is added as *optional* to `add`; in C it becomes *owed* for `parse`. A's "refused at the check 0" belongs to an easier release.
Not run: A's `before/run.sh` (it needs `proto/A2` beside it), C's `mutants.sh`, part `forms` of C's q3.

**The marks of q2 against the real crate** (30 of the 48 rows asked of main [run]). Most are right. Wrong:
| Row | Said | main really | Mark it should have |
|---|---|---|---|
| 22 time | both S | refuses `23:59` and `09:30` (`invalid_format`), wants `09:30:00` | **A and C: not S.** Both let `HH:MM` through to code that reads a `NaiveTime` |
| 47 `()` | both S | takes `null`, refuses `{}` (`type_mismatch`) | D for both |
| 17 null from an expression | C: S | refused in the run | C: D (it keeps, in silence). A is right |
| 4, 5 token of a nested struct | C: S | keeps the token of a `local` request | C: D (it goes aside); main's own form needs `within(.. must(..))`, which C lists as missing |
| 48 external tagging | A: S | my probe gives `/_nebula_union required` for plain data; I did not find out why | open |

Corrected: A about 37 S, C about 33 S. The order does not change.

## 2. The same new attacks for both [run]
| Attack | A | C |
|---|---|---|
| **Rollback**, a node created by the new build | refused, also when only an optional field was added; a label alone is no new release | the old build alone: refused too. With the table of forms and no moves: an added field comes back (`VALID`, the note is kept), a rename is refused loudly. With the new build's pack: all |
| The new build is gone | as above | **the pack must have been written before**: `pack_for` runs in the new build. The text does not say it |
| **Plugin away, another field edited, plugin back** | not valid while away, the edit stands with two warnings, the secret is kept, valid again | the same: `cannot_check`, saved with a warning, valid again |
| The foreign value edited while away | error at its place | error at its place |
| **Token beside `server: {url: <expression>}`**, other expression; other `Use` | `secret_for_another`, twice right | refused at save and at open, twice right |
| `given_for` **added in a later release** | rustc asks for `beyond(ask)`; then **every stored token is closed and the list of changes is empty** | the token is bound to the present address, all nodes go on |
| Advice for a secret in a neighbour record of the address | **silent** | named (`/login/token` beside `/server/url`) |
| **A secret field goes away, `sweep`, rollback** | gone, and said (`Gone`) | **the secret is lost**: `sweep` looks at `sources` and not at `kept`; "comes back" is not true for secrets |
| A draft that names release 1 goes to `check` of release 2 | **valid, and `tries` is 5 where it meant 3**: `check` never reads `form` | `open` says "another form" |
| **Tool forgotten** (a build went out without a lock or seal) | the next build refuses its nodes: "not in the lock" | without the table refused, with it all right |
| Condition changed without a word | named by rustc [`r_o3_becomes_o4`] | **rustc is silent**, `preflight` names both places |
| 18 odd values (`1e19`, `2^53+1` as float, `-0.0`, `"a\n"`, ..) | nothing wrong reached the code | the same |

Ordinary mistakes that compile:
- *Forgot that the answer is owed.* A: `#[when(..)] Option<T>` is owed as soon as it applies, so the mistake cannot be made. **C: `when` without `must` gives the code `None` with a proof**, and `admit` says nothing.
- *The broad arm stands before the narrow one* (`Bank` before `Bank && strict`): both silent, the narrow arm is never reached.
- *`ordered(max, min)` over defaults 0 and 10*, and *`at_least_one` with a required field*: both silent. The first form refuses `{}`.
- *`password: String`*: nobody says a word.

**I as the author**, two forms from the texts alone (calendar event with a repeat rule, mailbox trigger), 40 lines each:
- **A: 0 errors, right at the first try.** Nothing looked up.
- **C: 2 errors.** (1) rustc: "`weekdays` means `[]` when it is absent, and its own limit refuses that: add `must`", an excellent sentence. (2) Only my test said `one_key_two_questions`: `every` has other limits in two arms of a computed enum. That cannot be written; I renamed a stored key to please the tool.

**What this means for the shipped `core.datetime`.** main's Rust type is already a flattened enum (`#[serde(flatten)] op: DateTimeOp`). A keeps it, with the same JSON. C must turn it into **eight fields with seven `Option`s**: its computed enum lives one level deeper (`/args/input`; the flat JSON is refused), and `flat` with `case` is an error of the macro [run].

## 3. The experiment that decided
A says "There is no way back". I gave A's old build the *releases of the new build*, as a table in the database would hold them, and called `upgrade_from` **without changing a line of the crate** [run]:
- optional field added: `Ok({"to":"a"}, [Left /note])`, valid;
- `diff` without a `unit`: the new default is written down, valid; an offset that moved: valid, named as aside;
- renamed field: refused loudly, `/to required`. C without moves says the same.

So the way back for the usual release is one table, and the same table cures the forgotten lock (not run separately). What A lacks beyond that is C's `Kept` (A drops `/note` and says so) and marks read backwards for renames.
The other direction is dearer. In C a record has one slot per key; two arms that ask one key differently have no place in the form document. That is a base shape and not a missing word.

## 4. Scores
| | weight | main | A | C | Evidence |
|---|---:|---:|---:|---:|---|
| Author | 20 | 4 | **8.5** | 7 | A 0 errors and the enum; C 2 errors, 33 words, `Option`s; main 140 lines for datetime [read, round 2] |
| Caught early | 15 | 5 | **8** | 7.5 | A names a changed condition in rustc; C in `preflight`, but it warns better about secrets; both miss three mistakes above |
| Coverage | 20 | 7 | **8** | 7 | corrected rows 37 / 33; C lacks alias, external tagging, `within(must)` |
| Years | 15 | 4 | 6 | **8.5** | section 2, rollback, forgotten tool, `kept` |
| Safety | 15 | **8** | 7 | 7.5 | A: `check` ignores the form, `given_for` closes all; C: `sweep` |
| Growth, Rust | 10 | 3 | 7 | 7 | A compiles faster and names more places; C has a kind with an interface and formatted code |
| Cost, risk | 5 | **10** | 5.5 | 5 | sizes are nearly equal, see below |
| **total** | 100 | **55.5** | **74.3** | **72.8** | ±3.5 on a total, ±1 on a cell |

## 5. What each one costs this owner
**A, "no way back".** *First year:* little. One owner, few servers, pre-release: roll forward, or restore the database. *Fifth year:* a lot if nothing is done. Strangers' plugins go back a version often, and every node that was saved since is dead. The table of releases makes this small, **but only if it is written from the first release on**; the past cannot be written afterwards.
**C, "a shelf of old forms, 11.8k lines".** *First year:* a table no backup may forget, 300 files, moves in packs whose sender must be trusted, and the author's enums spelled as options. *Fifth year:* it pays back; upgrades, rollback and connections are one operation.
**The lines are no argument.** After rustfmt A has 9 206 + about 1 700 [claim] = 10.9k, C says 11.8k. A's source is written in lines of up to 900 characters (283 lines over 200): for the next reader that is worse than C's length.

## 6. The strongest argument against my choice
Stored data outlive every macro. C has the right foundation (a value names the document it was written under; one judge for two forms), and its faults are in the writing layer, which can be replaced later without touching a stored byte. A's faults sit in the layer that cannot be replaced later. Who thinks that strangers' plugins and hosted customers come in the first year should take C. My answer is section 3: A already names the content of its form in each draft, so the foundation is there and only the table is missing. **If the owner does not want to build item 1 below, C wins.**

## 7. Before the first pull request (A)
1. **Table `releases(id, rows)`**, written at each save, read by `upgrade_from` beside the lock. Proof: `t1`, `t6`, `t9` of `fj_attack.rs`; an old build opens a node with an added field.
2. **`check` refuses a draft that names another form** (one comparison). Today a forgotten `upgrade` changes a default in silence.
3. **`given_for` added later**: bind the stored secret to its present neighbours during `upgrade`, or name each one as a `Change`; `advice` looks into neighbour records.
4. **A real digest** (SHA-256 or BLAKE3 over `canonical_json_v1`) and random ids. The digest is written into every node, so it cannot be changed later.
5. **rustfmt, clippy and the owner's lints over the whole crate; split `walk.rs` and `history.rs`.** Nobody can review the present text.
6. **Three lints**: an arm that an earlier one covers, defaults that break the form's own rule, a rule that can never fail. And decide the `time` format and the field `data` of `core.datetime`.

**Leave out of the first version:** conditions and kinds by strangers inside of `Cond` (`Strange`); `nearest` and the value tables of `was`; `Loads` for fields (keep options; main's registry stays); the second language; generated `patch = ..` forms next to hand-written `Patch` (one of the two); `cases`/`recheck` until there is a second client.

## 8. One decision of the loser for the winner
**Yes: "what has no place any more is kept, with the name of its form"** (`Kept` in C, `core/src/tree.rs`). It fits: `upgrade_from` already produces `Left`, `Gone` and `WasAside` with addresses, and `Draft` can carry a list [read]. It needs C's repair too: `sweep` must look into it. Its plan and its packs should stay behind.

## 9. Wrong claims in the texts
**A.** "There is no way back" and "a way back: lost" are too dark (section 3). Rows 22 and 47 are no S. Its `core.datetime` has no field `data`: `{"op":"diff",..,"data":{}}` is refused with `unknown_field`, main takes it, and the text is silent. "Binary, stripped 2.6 MB" stands beside C's unstripped 54 MB; unstripped it is 37.9 MB.
**C.** Rows 4, 5, 17, 22, 47 are no S. "It comes back on the way back" is wrong for a secret after `sweep`. The q1 way back needs the new build to have written the pack. "Its name is the hash of its content", "a form is trusted by its hash": the hash is FNV-1a folded to 64 bits, anybody can make a second form with the same name; the code says "stand-in", the text does not. "`core.datetime` loses nothing" is true for the JSON and not for the Rust type.

**A side effect of mine.** C3 carries `.cargo/config.toml` with the absolute target folder `prototypes/C3/target`. My first C build therefore wrote there (up to 805 build files are newer than my copy) until I saw it and redirected my copy. No source file of the originals changed. I deleted nothing there, since another build may use it. All C results above come from the second run in my own folder.
