# Round 1, rules of the attack
Entrants: A, B, C, D in ./arena/r1/*.md; runnable crates in prototypes/{A1,B1,C1,D1}. Ground rules: FACTS.md, TRIAL.md, arena/qualifying.md, arena/RULES1.md (rulings).
- Attack all four with the same effort and the same tests. Copy a crate to /tmp/<your-name>/<LETTER> (keep `target` there); never edit the originals.
- A hit counts only with evidence: a failing test, a program that compiles though it must not, a real compiler error that an author would meet, a stored document accepted and wrong, or an exact line of the entrant's text or of nebula's code. "Feels complex" does not count; counts of concepts, lines, steps, seconds do.
- For each hit: FATAL (follows from the core claim; the repair makes it another entrant), SERIOUS (repairable; say the price), MINOR. Do not repeat hits the entrant admits; count how many admitted holes are SERIOUS.
- Also list what you attacked and could not break.
- One table: rows = attacks, columns = A, B, C, D. At the end: which entrant you would build nebula on, and which you would throw out, with one reason each.
- No sub-agents, no memory tools, no messages to the user, no claude.ai documents, no change to the nebula repo. About 55 tool calls, at most 230 lines. Builds with `-j2`; keep any one command under two minutes.
