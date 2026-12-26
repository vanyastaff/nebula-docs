# Attack `main`, round 2: what nebula can do today must not get lost
Copies in `/tmp/main/{A,B,C}`, originals untouched. main itself was run too: crate copied to `/tmp/main/neb`, probes in `/tmp/main/M/tests/{probe,more,ship}.rs`.
Marks: **[run]** I ran it, **[test]** the verdict is asserted in a test of main that I read, **[read]** read in the code.
Entrant programs: `port_forms.rs` (nine shipped forms), `port_behave.rs` (behaviours), `q1..q9.rs` (one question each), all in `<letter>/{app,forms,demo}/tests/`.

## 1. The shipped forms, ported [run]
Lines after rustfmt (width 100), without comments and blank lines, forms only. `main` counts the same declarations plus its `const DEFAULT_*`.

| Form (file) | main | A | B | C |
|---|---:|---:|---:|---:|
| `http.api` config (`plugin-http/src/api.rs`) | 38 | 17 | 31 | 18 |
| `postgres.database` config (`config.rs`) | 50 | 27 | 42 | 27 |
| statement input (`actions.rs`) | 19 | 12 | 17 | 7 |
| `core.datetime` (`actions/datetime.rs`) | 140 | 64 | 43 | 39 |
| `core.if`, `core.switch` with their condition | 52 + 266 for `condition.rs` | 46 | 47 | 46 |
| `oauth2`, `signing_key`, `shared_key` | 49 | 44 | 56 | 47 |
| **sum** | 348 (+266) | **210** | **236** | **184** |
| **Met on the way** | | no error | 17 rustc errors from 2 causes, then 3 lint faults | 1 word (`pattern` is called `matches`) |

(`http.request` is T1 of each entrant. The fields of the three limits that main checks by hand in `ResourceConfig::validate` are in the form now, in all three: a real gain.)

**What cannot be said, or changes**
| | A | B | C |
|---|---|---|---|
| `port: u16`, `tz_offset_seconds: Option<i32>` | yes | **no**: ``` `u16` is not a form ```, ``` `i32` is not a form ``` (has u8 u32 u64 i64) | yes |
| datetime: `format` is asked for `format` *and* `parse`, required only for `format` | yes, one arm each, code gets an enum | yes, two blocks, `Option` | **no**: `{"op":"format","input":".."}` without `format` gets a proof [run]; the computed enum is refused too (``` the key `input` of `a` is taken ```, q7) |
| statement: `parameters: [1, null, {"a": 1}]` | ok | ok | **refused**: `/parameters/1 required` |
| oauth2 stored today: `{"client_credentials": {..}}` | the same bytes (`outer`) | respelled | **no** such tagging (admitted) |
| `Body` of `http.request`: `{"mode":"json","value":{..}}` | same bytes | respelled (`{"mode":"json","json":..}`) | same bytes |
| `if` / `switch` stored today: `{"field":"status","op":"eq",..}`, `{"all":[..]}` | respelled | respelled | respelled |
| OAuth URLs (`validate(url)`) | a pattern | a pattern, and `lint` demands an `example` on each | a pattern |

Every `core.if` and `core.switch` node that is stored today is refused by all three (`/condition` wrong kind, or the tag is missing). The other choice is to take the condition as open JSON, which is what main does.
That is no loss against main, but nobody's way from main names these nodes. The recursive form (T7) is the better one; its price is one step for each stored `if`.

**Whole ports without a loss:** A 9 of 9 (with the respelled condition), B 7 of 9 until two integer types are added, C 6 of 9 (datetime, statement, oauth2).

## 2. Behaviours of main
S = same verdict · D = different, on purpose or defensible · W = wrong · I = impossible to say, or missing · `a` = the entrant's text admits it. All entrant cells [run] unless marked.
| # | C | Behaviour (source) | A | B | C |
|---|---|---|---|---|---|
| 1 | 5 | a condition reads its own row (`list_rows`) | S | S | S |
| 2 | 5 | a row in a row: `/sends/0/to/1/address`, `/sends/1/to/0/address` | S | S | S |
| 3 | 10 | one row's `kind` comes later, the other row is still judged | S | S | S |
| 4 | 5 | an outer record puts conditions on fields of a nested struct (`nested_conditions`) | S | S | S |
| 5 | 5 | the same when the struct is `Option<Options>`; left out = nothing is asked | S | I | I |
| 6 | 5 | every row reads the record around the list (`Campaign`) | S | S | S |
| 7 | 4 | required under a condition, **shown always** (`token` in `Request`) | S | S (two blocks) | I |
| 8 | 5 | `is_true`/`eq` on an `Option<bool>`, `Option<Enum>` | I (bool, text ok) | I | I |
| 9 | 5 | `n > 5` | S | S (`at_least(6)`) | I a |
| 10 | 6 | `at_least_one` counts `""` as nothing (`record_rules`) | W | W | I |
| 11 | 6 | `exactly_one` | D (enum) | I a | S |
| 12 | 6 | `at_most_one`, `rule(C, message)`, own message on a rule | I a | I a | I a |
| 13 | 6 | `at_least_one` is decided although `/url` is computed | S | S | I |
| 14 | 6 | a rule names a field that has another key in JSON (`body` → `text`) | W | S | I |
| 15 | 12 | a field is required when a secret is given | S | S | S |
| 16 | 8 | `{"title": null}` is no answer to a `Patch` (`patch_fields`) | W (it **clears**) | D (keeps) | D (keeps) |
| 17 | 8 | an expression that gives `null` never clears by accident | **W** | S [read] | S [read] |
| 18 | 8 | clearing alone is a change for `at_least_one` | **W** | S | I |
| 19 | 8 | `length(3..8)` on a `Patch<String>` holds for the new value | S | I (E0271) | I (E0080) |
| 20 | 7 | `2026-02-31`, an instant without offset, `12,5`, `1 January` refused at their address (`text_formats`) | S | S | S |
| 21 | 7 | `+03:00` and `12345678901234567.89` go through | S | S | S |
| 22 | 7 | formats `time`, `uuid`, `int64` as text, `url`, `email`, ISO duration | I (2 a) | I (2 a) | I a |
| 23 | 7 | `each(range(1..=9))`, error at `/scores/1` (`item_rules`) | S | I (E0277) | I (E0080) |
| 24 | 7 | `max_bytes` | I | I | I a |
| 25 | 1 | a file by link: `"https://example.com/two.pdf"` (`file_fields`) | I | I | I |
| 26 | 1 | a file inside the document: `{"$type":"file","name":..,"data":..}` | I | I | I |
| 27 | 1 | a select with own values beside the options (`option_sources`) | I a | I a | I |
| 28 | 1 | `null` as a value in a list of open values | S | S | **W** |
| 29 | 4 | **`""` for a required text is "required"** | **W** | **W** | **W** |
| 30 | 12 | **`""` for a required secret is "required"** | **W** | **W** | **W** |
| 31 | 4 | an absent or empty list is "required" | D | D | D |
| 32 | 4 | a required JSON field holds `null`: refused | D | D | S |
| 33 | 4 | a value that does not apply has the wrong kind: refused | D (aside) | D (aside) | D (aside) |
| 34 | 11 | `5.0` is `5`; `1e30`, `u64::MAX` into `i64` refused (`input_integer_normalization`) | S | S | S |
| 35 | 8 | an old name is read (`alias`) | S | S | I a |
| 36 | 8 | old and new name both there: the new one wins | D (error) | D (error) | I a |
| 37 | 8 | `emit_as`: another key on the way out | I | I | I |
| 38 | 10 | a ban on expressions covers what is below | S | S | S |
| 39 | 10 | **the ban lets data of another node through** (`partial_validation`) | **W** | **W** | **W** |
| 40 | 10 | "must be an expression" | I a | I a | I a |
| 41 | 10 | title wrong, count too large, `urgent` later: both told at once | S | S | S |
| 42 | 11 | transformers (`trim`, `lowercase`, `replace`, regex) | I | I a | I a |
| 43 | 12 | secrets, unknown keys and payloads of gone arms are withheld (`disclosure_tests`) | S | S | S |
| 44 | 12 | an object where a text belongs is withheld: `{"host": {"token": "s3cret"}}` | W | W | W |
| 45 | 1 | text like `{{ x }}` and `{"$expr": ..}` in data stay data | S | S | S |
| 46 | 2 | any JSON as root, a scalar as root | S | S | S |
| 47 | 2 | `()` as input or config | I | S | I |
| 48 | 2 | external tagging | S | D | I a |
| | | **S / D / W / I** | **23 / 5 / 9 / 11** | **23 / 6 / 5 / 14** | **17 / 3 / 5 / 23** |

`null` in place of an optional record or number: main refuses (`type_mismatch`), all three take it as "nothing". Better than main.

## 3. The hits
**H1. An empty text and an empty secret pass. All three. SERIOUS.** main: `{"sql":""}` → `/sql required`, `{"key":""}` → `required` [run]. A, B, C: `ok`, and A's code gets a `shared_key` of 0 characters [run]. The same for `base_url`, `client_id`, `client_secret`, every required text of every shipped form.
None of the three texts says it. An empty HMAC key is a signature that anybody can make. Nobody would notice during the port: the forms compile, the lints are empty, the old documents are valid.
Price: small in code (what "absent" means for text and secret, and a word for "empty is allowed", which `datetime.format` needs), but it is a decision about the meaning of every form, and `plan`/`fits`/lock must know it. It has to be taken before the first form moves.

**H2. "No expression" also stops data. All three. SERIOUS.** main tells apart a *program* and *data that comes from another node*: the field `sql` takes no expression, a reference to an output is data (`partial_validation.rs`: "a boolean takes no expression, but data from another node is data"; main probe: `ok, waits ["/sql"]`).
A `literal`, B `known`, C `fixed` refuse a `reference` source: `/sql takes_no_expression`, `known`, `no_expression` [run]. Workflows of today with such an edge stop. Price: one more state of one flag, in the walk, the editor document and the comparison (3–4 files each).

**H3. A file is neither a link nor in the document. All three. SERIOUS.** FACTS C1 says "≤ 512 KiB inline or http(s) link, accept, max_size, magic bytes". A and C take an id and look it up; B takes `{name, media, size, blob}`. A link and an inline file are refused by all [run].
`crates/action` (`MAX_INLINE_FILE_BYTES`) and `crates/engine` (`File`, `FileError`) work with exactly these two. All three say "file: compiled/run" and none says that the two forms of today are gone. Price: one kind with two spellings; about 100–200 lines, and `.pdf` (a suffix) in `accept`.

**H4. A: `null` clears. SERIOUS.** `Patch<T>` in A is: left out = keep, `null` = clear. main has a test with the name of the mistake: `an_expression_never_clears_by_accident`. In A a mistyped `$input.titel` gives `null`, and the code gets `Patch::Clear` with a proof [run, q9]: the title of the issue is deleted.
The same choice breaks A's own T5: `UpdateIssue` has `at_least_one(title, body, labels)`, and `{"number": 1, "body": null}` ("clear the body") answers `at_least_one` [run, q9]. So one cannot only clear.
Price: `Patch` needs a spelling of its own (`mode`/`value` as in B, C and main): node, walk, lock, `fits`, JSON Schema. Medium. The rule alone: one line in `words.rs`.

**H5. C: `null` in a list of open values is refused. SERIOUS.** `parameters: Vec<Value>` with SQL `NULL` is a shipped use (`plugin-postgres/src/codec.rs:144`). C: `/parameters/1 required`. `null` is C's sign for silence, and a list has no silence.
I tried the one-line repair in `check.rs:369` (not for `Shape::Open`): then `Ready`'s second judge says `not_accounted_for` [run]. So check, the account and the judge of the law change; `plan` and `drift` read the same. Small to medium. C's 299 990 random documents did not see it, because the judge was written from the same text.

**H6. C: "required when, shown always" cannot be said. SERIOUS.** `when(..)` puts the value aside when it does not hold: `{"model":"local","options":{"token":"S"}}` loses the token (main and A keep it) [run]. The shipped `core.datetime` needs it: `format` is required for one operation and possible for another.
The computed enum does not help, because one key in two arms is an error (known from round 1, not repaired). Price: `Absent` or `must` with its own condition, in form, check, audit, plan, derive, editor.
B can say it with two blocks on one place, which its text does not show; whoever writes one block loses the token silently into `aside`.

**H7. A condition on an optional field. SERIOUS for B and C, MINOR for A.** main's own doc and `Options.cached: Option<bool>` do it. B: no method `is_true` for `Place<_, Option<bool>>`, "a condition cannot ask for the value of a `Option<K>`" (even for a text or an enum). C: ``` `Option<bool>` cannot decide ```.
A: `Option<String> == ".."` and a bare `Option<bool>` work, `Option<u32> > 5` and `Option<Enum> is ..` do not (E0308, E0605). The way out is a default, which means "not said" disappears. Price: 20–60 lines each.

**H8. B, C: an optional nested struct cannot get conditions. SERIOUS.** ``` no field `token` on type `Option<Options>` ``` [run]. This is main's test case (`options: Option<Options>`). When it is made not optional, C asks for `/options/token` and `/options/cache_key` of a form in which nobody opened the options (4c, [run]); main and A ask for nothing. Price: the path step through `Option` in the macro and in the walk.

**H9. B, C: a limit on the new value or on the items needs a new type.** `length` on `Patch<String>` and `range` on `Vec<u32>` do not compile in B (E0271, E0277) nor in C (E0080). A has `each(..)` and looks through `Patch`. MINOR in B (a newtype), SERIOUS in C together with 24 and 27 of the table, because every limit in an update form is lost.

**H10. A: a rule cannot name a field with another key. MINOR.** `at_least_one(subject, body)` with `#[ask(key = "text")] body`: ``` `at_least_one` names `body`, and there is no such field ```; with `text`: ``` `Mail` has no field `text` ```. Neither compiles. main and B can. The macro has to map names: about 5 lines.
Beside it (admitted, but worse than it sounds): my struct `Recipient`, never released, was refused with a message about `orders.notify@1`, because another released form of the crate has a row type of that name.

**H11. An object where a text belongs stays in the clear. MINOR, all.** `{"host": {"token": "s3cret"}}` in a form that has secrets: main withholds `/host`; A and B write it into the stored document, C keeps it in the draft [run]. No proof is given, so it is a leak of a draft. Price: a few lines in each `hides`/`seal`.

**H12. C has no `at_least_one`. SERIOUS (half admitted).** C6 of C says "ordered, exactly_one, unique_by: run; at_most_one, own words: paper". `at_least_one` is not in the list and not in the code (`kinds.rs` has 6 rules). It is the rule that every update form of main uses. One `impl Kind`, about 50 lines.

**H13. `()` is no form in A and C. MINOR.** Triggers, `Config = ()` (11 places in `crates/*/src`, also in test modules) and unit inputs. One impl. And `Input = serde_json::Value` (over 70 places) needs a newtype with an id in B and C.

**Losses that no text names:** `emit_as` (all), transformers (A), file link and inline (all), empty text (all), data into a forbidden field (all), `max_bytes` (A, B), `hidden`, the literal view (section 4, all).

**Admitted holes that are SERIOUS in my field:** A 3 (select with own values, `rule(C, message)`, async loaders with budgets) · B 4 (the same three, `contains`/`matches`) · C 5 (own rules, `<`/`contains`, aliases, external tagging, transformers).
Reading the stored definitions v1–v4: lost in A, paper in B and C.

## 4. Consumers [read]
| Who uses what | A | B | C |
|---|---|---|---|
| `action/input.rs`, `credential/service/ops.rs`: wire → values → proof → type | yes | yes | yes |
| `action/factory.rs`, `resource/factory.rs`: `loaders_of::<Input>()`, `check_loaders` at admission | **no** list "this form names these sources, are they installed?" | **no**; answer `NoSource` when asked | **no**; `Nothing(id)`, admitted |
| `engine/form_sources.rs`: `load_field_options` async, `with_grant`, budgets | sync, typed connection | sync, id of the login only | sync, typed connection |
| `credential/form_source.rs`: `SourceAccess`, `SourceGrant` (the grant for one login) | `Cx::open` | the host does it | `Live::of` |
| `action/upgrade.rs`, `workflow/upgrade.rs`: steps over `*` rows with sources | yes | yes | yes |
| `workflow/validate.rs`: producer → consumer, `Unknown` is an error only in strict mode | yes | yes | yes |
| `workflow/validate.rs`, `plugin/plan.rs`: `PathWalk`, field into field (`explain_field_assignable`) | `reach`, `fits` | `reach`, `fits` | `reach`, `plan(Connect)` |
| `plugin/plan.rs:3074`: `declaration_at`, `validate_partial` with *reference* places | H2 | H2 | H2 |
| `plugin/plan.rs:50–61`: stored evidence of schema wire 1–4 is read and compared | **no** (lost) | paper | paper |
| `plugin/succession.rs`: the successor of an *output*, `may_lack_a_field` | yes | yes | yes |
| `workflow/parameters.rs`: tree with `Use`, expression, template, reference | yes | yes | yes |
| `engine/resolver.rs`: `ExpressionContext`, `CompiledProgram` checked at save | results come in, **no syntax check at save** | same, admitted | same, admitted |
| `resource`, `api/domain/resource`: `disclose_config` + list of withheld places with a reason | draft with ids | draft with ids | draft with ids |
| `api/domain/catalog/handler.rs:284`: `form().literal_only()` for resources and logins, where no expression works | **no** | **no** | **no** |
| `api/ports/credential_schema_registry.rs`: `json_schema()` | yes | yes | yes |
| `action`, `engine`: `File`, `MAX_INLINE_FILE_BYTES` | H3 | H3 | H3 |
| `action`, `resource`: `HasSchema for ()`, `impl_empty_has_schema` | no | yes | no |

`literal_only`: main takes one form and shows it without the expression switch for a credential or a resource. In A, B and C the ban is a property of the type, so either every field of every config gets the word, or the editor offers expressions that the server never computes. In C the word `fixed` is even in the name of the form. Small to repair as a view (A, B) or as an argument of `editor` (C), MINOR.

## 5. What held
Conditions in rows and across records, one unknown row beside a decided one, exact numbers and `5.0`, dates with offsets, data that looks like code, all errors at once, the ban below an open value, withheld secrets at every depth and under gone arms, `u64::MAX`: 14 rows are S for all three, without a word of help from me. That is more than the winner of the earlier tournament could show.
P3 is really solved by all: `http.api` loses five constants and five `unwrap_or`.
A's `core.datetime` is the best port of the day: 140 lines by hand with JSON fields, "nullable" rules and serde beside them become an enum with five arms, over the same stored bytes.

## 6. Attacks × entrants
| Attack | A | B | C |
|---|---|---|---|
| shipped forms without loss | 9/9 | 7/9 | 6/9 |
| lines of the ports | 210 | 236 | 184 |
| stored bytes of `oauth2` / `Body` | same / same | new / new | new / same |
| 48 behaviours: S / D / W / I | 23 / 5 / 9 / 11 | 23 / 6 / 5 / 14 | 17 / 3 / 5 / 23 |
| H1 empty text, empty secret | SERIOUS | SERIOUS | SERIOUS |
| H2 data into a field without expressions | SERIOUS | SERIOUS | SERIOUS |
| H3 file link, inline file | SERIOUS | SERIOUS | SERIOUS |
| H4 `null` clears; clearing alone refused | SERIOUS | – | – |
| H5 `NULL` in SQL parameters | – | – | SERIOUS |
| H6 required, but always shown | – | – | SERIOUS |
| H7 condition on an optional field | MINOR | SERIOUS | SERIOUS |
| H8 conditions into an optional struct | – | SERIOUS | SERIOUS |
| H9 limit on a `Patch` or on items | – | MINOR | SERIOUS |
| H10 rule and renamed key | MINOR | – | – |
| H11 object in place of a text | MINOR | MINOR | MINOR |
| H12 `at_least_one` missing | – | – | SERIOUS |
| H13 `()`; literal view | MINOR | MINOR | MINOR |
| two integer types missing | – | MINOR | – |
| **new SERIOUS / FATAL** | **4 / 0** | **5 / 0** | **9 / 0** |
| admitted SERIOUS in my field | 3 | 4 | 5 |

**Build on: A.** All shipped forms went over at the first try, two of them with the same stored bytes that B rewrites, and it has the most behaviours of main; its one own SERIOUS hit (`Patch`) is a spelling and not the idea.
**Throw out: C.** Seen from what nebula can do today it has the most holes, and two of them (silence is `null`; a condition always hides) are in its base shapes and not in a missing word. B's are missing methods and types.
What speaks against my choice: this field does not measure years. There C was the best in round 1, and C's holes H9 and H12 are cheap. If the judge wants C's plan, H5, H6 and H8 have to be the price of admission.
**For whoever wins, before the first form moves:** decide H1 (is `""` an answer?), H2 (is a reference an expression?) and H3, and take the 48 rows as a test that runs against main and the new walk side by side.
