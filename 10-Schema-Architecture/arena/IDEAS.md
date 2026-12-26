# Rules for idea makers
Read ./FACTS.md, ./TRIAL.md, the rivals notes in ./rivals/*.md, and the parts of the nebula code you argue about. Think from *your* seat; other seats are taken by others.
An idea is an **architecture of nebula-schema**, not a feature: it answers (1) what is the schema — the unit and the one source of truth; (2) where shape, presence, value rules, presentation, conditions and stored form live and who owns each;
(3) how a new kind/rule/widget/projection is added; (4) how stored data moves over years; (5) what the author writes and what rustc checks. Two ideas of one author must differ in (1) or (2).
For each idea write:
- name and one-sentence core claim; which rival or field it comes from (path:line) and what is new;
- the contract in Rust (main traits/types, ≤ 60 lines) and what the derive emits for one struct;
- code for T1 (short), T3, T4, T7, T10 and T13; one line for each other T;
- the stored document and the document for the editor for one form;
- how it answers S1, S2, S3, S5, S8, S14, S16, S18 (one or two lines each);
- which rows of C1–C18 get better, which are lost;
- which pain it removes at the root; its two weakest points, honestly.
Compile the core trick of at least one idea on rustc (`rustc +1.101.0 --edition 2024`, std only or serde from the local cargo cache) in prototypes/<your-name>/ and paste real output. Say what was compiled and what was not.
Limits: ./ideas/<your-name>.md, at most 380 lines, plain English, no marketing. No sub-agents, no memory tools, no messages to the user, no claude.ai documents, no change to the nebula repo. About 40 tool calls. Start writing early.
