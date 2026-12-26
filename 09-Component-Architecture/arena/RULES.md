# Rules for champions (after the qualifying round)

D (Owned things) is out. C changed its seat: it is now **Named Stops with rehearsal as its graft** (a node is a pure function between named, serialisable stops; every request is
data; because of that the engine can rehearse a node before the run). Read qualifying.md: it holds the question you must answer.

Free grafts for everybody, with attribution (they decide nothing between designs):
- the book of open things: a "maybe" row before the call, an owner, a required `Ends`; the engine ends what is left (from D);
- `within` limits on a node or tool, counted in the operation ledger; an approval bound to the exact act; the host as a fact in a need (from Solved Warrants);
- adjectives `watch`, `all_pages`, `approve` over any operation that returns a page (from Rows and Facets).

## What a champion delivers
1. `arena/r1/<LETTER>.md`, at most 450 lines, English:
   - core contract in Rust (what lives in which crate/layer); what every macro emits, for one component in full;
   - answer to the judge's question, first;
   - code for N2, N3, N5, N6, N9, N13, N15, N16, N18, R2, R3, C2 and S6, S13; one line each for every other row of TRIAL §A — no row may be missing, a row that fits badly says so;
   - stored JSON of: node, trigger, resource, credential, agent with tools; the upgrade of S5 for all of them;
   - a table S1–S15: solved by what, checked when;
   - crash walk for S10; rotation walk for S4;
   - concepts an author must learn (a counted list) and lines for N1/N2/N15/R2;
   - the way from main 0.47.0: which crates change, in which order, what is deleted;
   - what you consider your three weakest points.
2. A crate `prototypes/<LETTER>` (std only plus stubs, edition 2024, rustc 1.100) in which the contract and at least N2, N3, N6, N9, N13, N15, R2, S13 compile, with tests for the
   decisive claims and at least three author mistakes shown as real compiler errors. Say exactly what was compiled and what was not.
Rules: no `unwrap` magic, no "the macro handles it"; no feature the engine would not honour. If a claim turned out false while you built it, say so: attackers will find it anyway.
Do not read other entrants' r1 files. No sub-agents, no changes to the nebula repo, no memory, no claude.ai documents. Be economical: aim to finish within about 40 tool calls.
