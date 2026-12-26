# Extra time
The two judges of the final disagree: verdict-1.md A 76.5 : B 71.5 (68 % sure), verdict-2.md A 75.7 : B 79.0 (72 % sure). Sum A 152.2, B 150.5: a draw inside the noise.
Each judge wrote down what would change their mind. So both finalists get one more round to close exactly those holes, in code, with the judges' own components and probes as the exam (/tmp/final-one, /tmp/final-two; copy what you need, never change those folders).
Then a third judge, who reads both verdicts, runs both exams on both crates and names the winner by majority.

Both crates must pass, as tests written from the judges' texts:
 E1 canary: send a write, ask a person (or wait an hour), then promote or roll back using the id that came back; one component; across a restart; cancel and silence roll back; nothing goes twice. A write placed before the question is never repeated after the answer.
 E2 Slack: the user pastes the address, no registration, Slack's own secret, `v0:time:body` signed over the raw bytes, a challenge, a repeated letter gives no second run.
 E3 Airtable "something changed": the letter only says "look"; changes are read with a cursor through the connection; the hook ends after 7 days; the service makes the secret and returns it at registration, and letters are proved with it; off deletes; runs are stored once per event id.
 E4 Salesforce: a job that is done is deleted at the service, a cancelled one too.
 E5 a body cannot return or send a login's password in clear without the catalog or rustc saying so.
 E6 a request, ability or `Read`/`Looks` of a stranger that in truth writes: what the catalog says, what rustc stops, what stays a word of trust. Say it honestly.
 E7 names of a published version, fields of request types included: a rename is an error of rustc; a lost block of the lock is noticed against the last release.
 E8 a second send of the same write in one body: refused by rustc, or at least before the first request leaves.
 E9 `../../../admin/users?q=` as an issue key does not leave its path, in reads and writes; `&` in a query value is escaped.
 E10 a typed value and a source at one address are refused.
 E11 a lost write is looked up at the service before a person is asked, and "found" checks more than status 200 when the author says so. Rerun the simulation of the weeks: people woken, sent twice (both mixes).
 E12 wait, look, clean up: a body woken by the clock several times.
 E13 identity is an associated `const KEY` on a trait `Component` that a person could also write by hand; whoever uses a macro gets exactly that impl; authors write `*Metadata`, the runtime admits `*Definition`. Show the printed expansion for one component. Say what PR #1227 is then worth.
 E14 a component is tested without an engine.
Report the length (rustfmt width 100, no blanks, no comments) of: DNS upsert, canary, Slack, Jira transition, Airtable, RabbitMQ, and the calendar plugin.

You may take any piece of the other finalist. Say in one paragraph what is left of your own claim, and where the two designs have become the same thing.
Deliver: proto/<LETTER>4 (copy of <LETTER>3, all suites green) and arena/final/<LETTER>4.md (at most 160 lines: table E1–E14 with tested / compiled / paper / refused, the changed parts of the contract, lengths, what got worse). Start writing the report early.
Evidence and honesty as before; no sub-agents, no memory, no claude.ai documents, nebula repo read-only; about 60 tool calls.
