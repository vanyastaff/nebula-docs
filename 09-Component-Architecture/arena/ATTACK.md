# Rules of an attack (round 1)
Entrants: A, B, C, E in arena/r1/*.md; runnable crates in prototypes/{A,B,C,E}. FACTS.md, TRIAL.md, qualifying.md as before.
- Attack all four with the same effort and the same tests. Copy a crate to /tmp/<your-name>/<LETTER> before changing it (keep `target` there); never edit the originals.
- An attack counts only with evidence: a failing test, a program that compiles though it must not, a real compiler error an author would meet, a stored document that is accepted and wrong, or an exact
  line of the entrant's own text or of Nebula's code. "It feels complex" does not count; a count of concepts, lines or steps does.
- For each hit: severity (FATAL: follows from the core claim and cannot be repaired without becoming another entrant; SERIOUS: repairable, say at what cost; MINOR), the repair, and what the repair costs.
- Also write what you attacked and could not break, one line each.
- Do the same attack on each entrant even if you expect it to survive; put the results in one table (rows = attacks, columns = A, B, C, E).
- No sub-agents, no memory, no claude.ai documents, no changes to the nebula repo. Aim for at most about 45 tool calls. At most 220 lines of text.
