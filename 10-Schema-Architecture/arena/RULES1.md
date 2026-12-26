# Round 1, rules for champions (A, B, C, D). Dialogue (E) is out.
Read FACTS.md, TRIAL.md, arena/FIVE.md, arena/qualifying.md (your question, the hits on you, section 3 "what the others must take", section 7), and the idea file(s) of your entrant. Work for your entrant only.

## Rulings of the organiser
- S14/C4: main's rule becomes "no value that the code can see is unchecked". A value whose place does not apply is **aside**: it stays in the draft, never reaches the code, is not reported as wrong, but it is still counted against budgets, and it is promoted and redacted
  if ANY possible declaration of its address is a secret. The activated plan does not contain it.
- B follows growth #1 (a word is an annotation with laws; the field owns its label). "Id over a known base" is allowed.
- C must say which source rules: the type or the document.
- The server fills in defaults for everybody; `Option` means "may be absent and the code cares".
- Free grafts for all, with attribution: `Who` and verdict over remaining ways (Dialogue), `absent`/`start` (Permanent questions), last released form = type by rustc (Ledger), typed handles and `moved(old, new)` (Sheet), law test (One judge), balance: no proof unless every entry was accounted for (Balanced books).

## Deliver
1. `prototypes/<LETTER>1/`, a Cargo workspace (own `target`; serde, serde_json, syn, quote, proc-macro2, regex, chrono from the local registry are allowed; `rustc 1.101.0`, edition 2024). It must contain, compiled and tested:
   a. the core contract and a **real macro** (attribute or derive; only what the forms below need);
   b. the forms T1, T3 (secrets inside), T4 (condition through a nested struct), T7 (recursion), T8 (dictionary, list as root), T10, T13 (no Rust type), and one mixed form of your own with a union, list rows, a `Use`, a secret and two expressions;
   c. walks: check of data + sources with all errors at once and RFC 6901 paths; preparation (defaults, aliases, secret promotion); typed value for the code; editor document; JSON Schema (T15) that says what it could not express; compatibility old→new and output→input;
      upgrade of a stored document with expressions in it; disclosure (edit form of a stored thing with a secret);
   d. a third-party check and kind (IBAN, cron) from another crate of the workspace;
   e. tests for: three wrong rows give three findings; a reused name in an upgrade; expression in a deciding field, before and after; stale secret in a place that does not apply; `{{ }}`, `$expr`, `mode`, a fake component reference inside data (S6); old reader with a new kind (S7); default changed (S3); limit tightened (S2); forms that contain each other;
   f. at least six author mistakes with the real text of the compiler error (`mistakes/`), among them S16.
2. `./arena/r1/<LETTER>.md`, at most 420 lines, plain English, self-contained:
   - the answer to the judge's question first, with a pointer to the test;
   - the contract in Rust and what the macro emits for one form in full;
   - every row C1–C18: how, and compiled / paper / lost; every T and S one line, with code for T1 T3 T4 T7 T10 T13;
   - stored document and editor document for the mixed form;
   - price of a new kind, rule, widget, projection: inside the core and outside (files, compiler errors);
   - concepts an author must learn (counted list), lines for T1/T3/T4/T10 (rustfmt, width 100, no comments);
   - compile time for 300 forms of 8 fields, debug, against serde alone, with the command; keep any one measurement under a minute;
   - the way from main in steps with main green after each: which files go, what stored data changes, how the 26 matching files shrink;
   - your three weakest points.
Rules: no "the macro handles it"; nothing claimed that was not run is called run; if a claim turned out false, say so. Do not read other entrants' r1 files or protos. No sub-agents, no memory tools, no messages to the user, no claude.ai documents, no change to the nebula repo (read-only). Aim for about 60 tool calls; write the report early and extend it.
The machine has 4 cores shared by four champions: use `cargo test -j2`, and `CARGO_TARGET_DIR` inside your own proto folder.
