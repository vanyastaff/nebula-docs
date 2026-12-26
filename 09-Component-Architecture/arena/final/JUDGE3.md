# Rules for the judges of the final
Two finalists: arena/final/{A,B}.md, crates proto/{A3,B3}. Two judges work apart; do not look for the other's verdict. FACTS.md and TRIAL.md are the ground rules. RULES3.md says what the finalists had to deliver.
1. Do not trust the reports: run both suites. Then write, yourself, the same three small components on both crates from the documents alone, chosen by you and used by nobody before, one of which needs something the kinds do not offer directly. Count lines, errors, round trips.
2. Try to break each finalist three times where it claims the most (A: names in a lock file, foreign request types, stored form taken from B; B: declared writes, request as data, 82.6 people a week). Report honestly what held.
3. Score both on the seven criteria of TRIAL.md, one line of evidence each, totals, noise.
4. Weigh what this owner values: the right long-term design over compatibility; nothing written twice; identity as an associated const; breaking changes welcome, tech debt not; authors write `*Metadata`, the runtime admits `*Definition`; no factories by hand;
   the design must fit a codebase of about 30 Rust crates where `Component`, derive(Schema), `parameters = data + sources by address` and a per-operation ledger already exist.
5. Name ONE winner. A draw is not allowed. Say how sure you are in percent, and what would change your mind.
6. Name the pieces of the loser that must go into the winner, only if you saw that they fit, and the three things the owner must decide before any code is written.
At most 150 lines. No sub-agents, no memory, no claude.ai documents, no changes to the nebula repo; about 45 tool calls.
