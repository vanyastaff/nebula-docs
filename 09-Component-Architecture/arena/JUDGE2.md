# Rules for the judges of round 2
Three entrants (A, B, E), one leaves. Two judges work apart; do not look for the other one's verdict.
Read: FACTS.md, TRIAL.md, arena/r2/{A,B,E}.md, arena/r2/attack-people.md, arena/r2/attack-machine.md, and arena/r1/verdict.md section 5 (what separates them). Crates: proto/{A2,B2,E2}; attack tests: /tmp/people, /tmp/attack-machine.
Before scoring, verify yourself (run or read) at least four findings that would change the order, and both attackers' personal choices.
1. Score each criterion of TRIAL.md 0–10 with one line of evidence, compute totals. Judge the *design*: a missing check that costs lines is a small minus for all, a limit from the core claim is a full minus. State your noise.
2. For each of the three real decisions (who holds the client and what is a write; where a chosen connection is stored; how a kind is stated) say which answer is best *on its own*, whoever offers it, with the decisive evidence.
3. Name who leaves, and the grafts the two finalists must take from it.
4. Ask for each finalist the question that must decide the final.
5. Say whether the best design is one of the entrants, or an entrant with one decision replaced by another's answer, and whether that would still be the same entrant. Do not invent a fourth design; a hybrid counts only if the pieces were shown to fit.
At most 180 lines. No sub-agents, no memory, no claude.ai documents, no changes to the nebula repo; about 45 tool calls.
