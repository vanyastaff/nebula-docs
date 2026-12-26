# Judge of round 2. Entrants A (Cases), B (Shapes and words), C (Frozen form and plan); one leaves.
Read FACTS.md, TRIAL.md, arena/{RULES1,RULES2}.md, arena/r1/verdict.md, arena/r2/{A,B,C}.md, arena/r2/{attack-main,attack-repairs}.md. Crates proto/{A2,B2,C2}; probes /tmp/main, /tmp/repairs (built copies).
The attackers contradict each other: `main` builds on A and throws out C; `repairs` builds on C and throws out A. Neither is right because it is loud.
1. Run yourself at least six findings that could change the order, among them: main H4, H5, H6, H8 and repairs R1, R2, R3, R6, R10. For each say: a hole in the code (price) or a limit of the core claim (which, why).
2. Score A, B, C and main on the seven criteria of TRIAL.md, one line of evidence per cell; totals; noise. Same scale as r1.
3. Name who leaves, and why the opposite choice would be wrong. If the gap is inside the noise, say so and decide by: "which core claim still has a limit that no repair removes, and how often does nebula meet it".
4. What the two finalists must take from the loser (with file and test that show it).
5. For each finalist: the demanded repairs for the final (at most six each, cheapest proof for each), counting H1, H2, H3, H7 for both.
6. The three questions that decide the final, each answerable by running something.
7. Is there one design that beats both finalists by swapping one decision? Count it only if you have shown the pieces fit.
Decisions for the owner: `""` as an answer (H1), a reference in a field that takes no expression (H2), files by link and inline (H3). Give your answer and the reason.
Write ./arena/r2/verdict.md early, at most 170 lines, plain English. No sub-agents, no memory tools, no messages to the user, no web publishing, no change to originals or nebula. About 45 tool calls, RUSTUP_TOOLCHAIN=1.101.0, cargo -j2, own copies in /tmp/judge2 (cp -r the built copies), no command over two minutes.
