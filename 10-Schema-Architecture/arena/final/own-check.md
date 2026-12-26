# Organiser's own check of the winner
proto/A4 = A3 + judge 3's `past.rs`, panic fix, and my `app/tests/own.rs`. 128 tests green before my own, 51/51 mistakes refused.
Four shipped forms nobody had ported (core.delay, core.array, core.sort, basic_auth), 35 documents, same documents through the real nebula-plugin-core / nebula-credential at 967160a (`app/tests/own_main.rs.txt`):
29 same; 3 pass main's form and are refused by serde at the run (chunk without size, take without count, sort key without field), the prototype refuses at the place;
1 typo `dta` accepted by main; 2 main is better: `core.array` without data is refused, the prototype reads an empty list (a word "the list must be given" is missing).
