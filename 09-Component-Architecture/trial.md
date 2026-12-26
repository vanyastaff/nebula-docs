# TRIAL — fixed BEFORE any idea exists. Every design is judged against this, nothing else.

## A. Node and component kinds — each must be expressible, with code
| id | kind | example |
|---|---|---|
| N1 | pure transform | set fields |
| N2 | call through a shared resource | postgres.query, http.request |
| N3 | remote effect with operation identity | charge a card; never twice after a crash |
| N4 | paged read | list all issues, page by page, checkpoint per page |
| N5 | batch with per-item failure | send 500 mails, 3 fail |
| N6 | long remote job | start a Spark job, poll, survive a restart, cancel kills the remote job |
| N7 | flow control | if, switch, merge, for-each, while |
| N8 | timer wait | delay for / until |
| N9 | human answer | approval with a typed form answer |
| N10 | wait for a callback | give a URL out, resume on POST with a typed body |
| N11 | sub-workflow | call another workflow, typed result |
| N12 | stream output | LLM tokens to the UI, final value durable |
| N13 | agent with tools | any action as a tool, human approval on one tool, N tools |
| N14 | schedule trigger | cron |
| N15 | poll trigger | new Gmail messages, durable cursor, dedupe |
| N16 | webhook trigger | register at GitHub, verify signature, challenge, unregister |
| N17 | stream trigger | Kafka / Postgres LISTEN, ack only after the run is durably created |
| N18 | scope over nodes | several nodes in one DB transaction / browser session |
| R1 | pooled resource | postgres.database |
| R2 | resident resource with alternative auth | http.api |
| R3 | resource needs a resource | database through an SSH tunnel |
| C1 | OAuth2 credential | github.oauth2 |
| C2 | credential from a credential | AWS AssumeRole, GitHub App installation token |

## B. Stress scenarios
S1 auth chosen in the form (8 alternatives, exactly one). S2 two databases of one type on one node. S3 a third-party plugin brings its own credential
type and it works with `http.api` without touching plugin-http. S4 a rotated credential reaches a live pool; the running call is not broken.
S5 v1→v2 of a component renames a parameter, renames a need and splits one auth into two alternatives; saved workflows move. Same for a stored
resource config and a trigger. S6 dropdown "table" depends on the chosen database resource and chosen schema. S7 an action becomes an agent tool: the
model sees only what it may fill; the connection is pinned; one tool needs approval. S8 before a run: list everything missing at once; before deleting
a credential: list who uses it. S9 a webhook body contains text that looks like a reference or expression. S10 crash after the remote effect and before
the commit. S11 export a workflow and import it into another workspace (needs rebinding, secrets never leave). S12 unit test of one action without an
engine. S13 a need inside a list or a union variant (agent with N tools, fan-out to N databases). S14 a new kind of node appears in 2028; old plugins
still compile. S15 1000 components in one binary: compile time, binary size, startup.

## C. Criteria (weights fixed)
| | criterion | weight |
|---|---|---:|
| A | Author experience: concepts to learn, lines for N1/N2/N15/R2, quality of compile errors | 20 |
| B | Mistakes caught early: compile > plugin admission > activation > run | 15 |
| C | Coverage of all N/R/C kinds without escape hatches or methods that throw | 20 |
| D | Stored data: evolution, upgrades, where-used, export/import, readable diffs | 15 |
| E | Durability, secrets, tenancy, rotation, injection safety | 15 |
| F | Rust reality: coherence, object safety, async, erased dispatch, compile time | 10 |
| G | Cost and risk of getting there from main 0.47.0 | 5 |
Each criterion is scored 0–10 by the judges with evidence; total = Σ weight × score / 10.
A design may not claim "the macro handles it" without showing what the macro emits. A design may not borrow a mechanism in a later round without
saying from which rival design it came.
