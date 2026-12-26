# Node-RED — component contract, from source

- `node-red/node-red` @ `3d7a7c4b7432a52189bce4fc53fbdd8b8e281252` (2026-12-18, package version 5.0.12)
- `node-red/node-red-nodes` @ `e5dfd8a039dfdcb46175ea42b40c60f9e4f935c1` (2026-12-22)

Path shorthand (all repo-relative):
`RT/` = `packages/node_modules/@node-red/runtime/lib/`, `REG/` = `packages/node_modules/@node-red/registry/lib/`,
`CORE/` = `packages/node_modules/@node-red/nodes/core/`, `ED/` = `packages/node_modules/@node-red/editor-client/src/js/`,
`UTIL/` = `packages/node_modules/@node-red/util/lib/`. `CONTRIB/` = root of `node-red-nodes`.
"INFERRED" = my reading of code, not executed. Nothing was run.

## 0. One-paragraph model
Everything is a **node** — action, trigger, connection, credential holder, TLS profile, proxy, subflow instance. One base
object (`Node`, an EventEmitter) and one registration call. A *config node* is not a different contract: it is a node whose
**editor** definition says `category: 'config'` and whose stored JSON has **no `x`/`y`**. Other nodes point to it by storing
its id as an ordinary string parameter. That single trick gives Node-RED connection sharing, nested resources and
"credentials belong to the connection" for free — and it is also the source of most of the scars, because the **runtime never
learns which parameters are references**; only browser JavaScript knows.

## 1. Unit of authoring
Two files with the same basename, plus a `package.json` stanza.
- `X.js`: `module.exports = function(RED) { function Ctor(n){ RED.nodes.createNode(this,n); …; this.on('input', (msg,send,done)=>…); this.on('close', …) } RED.nodes.registerType("x", Ctor, {credentials, settings}) }`
- `X.html`: three `<script>` blocks — an HTML edit form (`data-template-name="x"`), a browser-side `RED.nodes.registerType('x', {category, defaults, credentials, inputs, outputs, label, oneditprepare, oneditsave…})`, and help text.
- `package.json`: `"node-red": {"version": ">=3.0.0", "nodes": {"mysql": "68-mysql.js"}}` (`CONTRIB/storage/mysql/package.json:19-24`).

| Example | js | html | total |
|---|---|---|---|
| smallest: `http proxy` config node (`CORE/network/06-httpproxy.*`) | 33 | 139 | 172 |
| small action: `range` (`CORE/function/16-range.*`) | 78 | 90 | 168 |
| DB: `mysql` incl. pool config node (`CONTRIB/storage/mysql/68-mysql.*`) | 200 | 89 | 289 |
| big: `mqtt` broker + in + out (`CORE/network/10-mqtt.*`) | 1514 | 1009 | 2523 |
| big: `email` with BASIC/XOAUTH2/NONE (`CONTRIB/social/email/61-email.*`) | 908 | 649 | 1557 |

Smallest runtime half (`CORE/network/06-httpproxy.js:17-33`) — note it has no behaviour at all; it is pure data + a credential slot:
```js
function HTTPProxyConfig(n) {
    RED.nodes.createNode(this, n);
    this.name = n.name; this.url = n.url; this.noproxy = n.noproxy;
};
RED.nodes.registerType('http proxy', HTTPProxyConfig, {
    credentials: { username: {type:'text'}, password: {type:'password'} } });
```
The parameter list is therefore written **three times**: form inputs with magic ids (`node-input-<prop>` / `node-config-input-<prop>`),
`defaults` in the browser file, and `this.x = n.x` in the constructor. `credentials` is written in both files
(`10-mqtt.html:549-552` and `10-mqtt.js:1265-1270`). Nothing checks they agree.

The **constructor is the lifecycle start**: timers, routes, sockets are opened there (`20-inject.js:88-95`, `21-httpin.js:343-353`).
The official template even sends a message from the constructor and immediately apologises for it:
`// ... this message will get sent at startup so you may not see it in a debug node.` (`CONTRIB/99-sample.js.demo:31-33`).

## 2. Identity
- **Type key = bare global string** (`"mqtt in"`, `"MySQLdatabase"`, `"http proxy"`), case-, space- and style-free. No namespace, no version.
- Duplicate detection exists twice: editor/template level `node.err = node.types[i]+" already registered"` (`REG/loader.js:214-218`) and
  runtime `throw new Error(type+" already registered")` (`REG/registry.js:436-438`). First loaded module wins; the second gets an error. Two packages cannot
  both ship `"mysql"`.
- The *set* (module/file) has an id `module/name` (`REG/loader.js:259`), but the workflow document stores only the bare `type`.
- **Types are discovered by regexing the HTML file**: `/<script (?:[^>]*)data-template-name\s*=\s*['"]([^'"]*)['"]/gi` (`REG/loader.js:179-185`), and the runtime
  registration then patches the list if they disagree: "A type is being registered for a known set, but for some reason we didn't spot it when parsing the HTML file" (`REG/registry.js:445-451`).
- Rename: no alias mechanism found (searched `alias`, `rename`, `deprecated` in `REG/`; `REG/deprecated.js` is a list of old module names to refuse). A renamed type becomes "missing type":
  the whole deployment refuses to start, `RT/flows/index.js:308` emits `state:'stop', error:"missing-types"`; the editor substitutes the `unknown` node (`CORE/common/98-unknown.js`).
- Whitespace in the key leaks: credentials are registered under a dashed name (`type.replace(/\s+/g,'-')`, `RT/nodes/credentials.js:372-375`) but looked up under the raw one
  (`getDefinition: return credentialsDef[type]`, `:469-471`, called with `node.type` in `RT/nodes/index.js:109`). So for `"http request"` the "`node.credentials = {}`" default never applies, and the
  node compensates with `this.credentials = this.credentials || {}` (`CORE/network/21-httprequest.js:415`) (causal link INFERRED).

## 3. Parameters
- **Schema source = `defaults` in browser JS**: `{value, required, validate: fn, type, label}`. `validate` is an arbitrary function that may read the live DOM *or* `this`, both paths by hand:
```js
// CORE/network/10-mqtt.html:501-519
clientid: {value:"", validate: function(v, opt) {
    let ok = true;
    if ($("#node-config-input-clientid").length) {   // Currently editing the node
        let needClientId = !$("#node-config-input-cleansession").is(":checked")
        if (needClientId) { ok = (v||"").length > 0; }
    } else {
        let needClientId = !(this.cleansession===undefined || this.cleansession)
```
  The runtime has no validation of its own: **a flow posted via API gets no schema check**. Constructors coerce defensively
  (`if (node.compatmode == "true" || node.compatmode === true …`, `10-mqtt.js:688`; `retain=="true"|| retain===true`, `:532`).
- **Conditional visibility** = imperative jQuery in `oneditprepare` (`21-httprequest.html:260-333`: show/hide rows on change). Not declarative, so nothing but the browser can know that field B applies only when A = x.
- **Dynamic options** = author registers a private admin HTTP route and calls it from the form: `RED.httpAdmin.get('/pushbullet/:id/devices', RED.auth.needsPermission('pushbullet.read'), …)`
  (`CONTRIB/social/pushbullet/57-pushbullet.js:401-425`). It has to handle "config node already deployed", "has stored credential", and "credential only typed in the form (`req.query.apikey`)" as three branches —
  i.e. secrets travel in a query string. 14 contrib files do it by hand; one forgets the permission check: `RED.httpAdmin.get('/wemoNG/devices', function(req, res) {` (`CONTRIB/hardware/wemo/WeMoNG.js:514`).
- **Expressions vs static — the good part: `TypedInput`.** A dynamic-capable parameter is stored as **two sibling fields: value + type tag** (`{"to":"payload.x","tot":"msg"}`), and evaluated by one shared function:
  `evaluateNodeProperty(value, type, node, msg, callback)` with a closed set `str|num|json|re|date|bin|msg|flow|global|bool|jsonata|env` (`UTIL/util.js:664-729`).
  Static/dynamic is a *tag*, never sniffed from the string. Evaluated by the node at message time, explicitly.
- Older syntax is sniffed: mustache if the URL contains `{{` (`21-httprequest.js:75,159-161`), and `${ENV}` / `$(ENV)` substitution on **every string property** at construction (`RT/flows/util.js:55-82`), with
  `EnvVarPropertyRE_old` still accepted. Substitution silently leaves the literal in place if the variable is undefined (`:71`).
- A message can override configuration (`msg.url`, `msg.method`), an old habit they have been trying to stop since 0.x: `node.warn(RED._("common.errors.nooverride")); // revert change below when warning is finally removed` (`21-httprequest.js:155-157`).

## 4. Dependencies — config node by id
Editor declaration: **a parameter whose `type` is another node type**:
```js
// CORE/network/10-mqtt.html:499, :842
tls:    {type:"tls-config", required:false, label:…},
broker: {type:"mqtt-broker", required:true, label:RED._("node-red:mqtt.label.broker")},
```
Runtime use: `node.brokerConn = RED.nodes.getNode(node.broker)` (`10-mqtt.js:1278`), an **untyped lookup that may return undefined**, so every node has an `else { node.error("missing-config") }` branch
(`10-mqtt.js:1443-1445`, `68-mysql.js:183-185`, `22-websocket.js:430-432`).
Workflow document: plain string id, sibling of all other parameters, e.g. `"broker": "mqtt.broker"` (`test/nodes/core/network/21-mqtt_spec.js:828`).

- **Several dependencies / several of one kind**: just several parameters. `http request` has `tls` + `proxy` + its own inline credentials (`21-httprequest.html:230-243`).
- **Resource → resource nesting works**: `mqtt-broker` itself has `tls: {type:"tls-config"}` and pulls it during its own construction (`10-mqtt.js:721-726`).
- **Conditional / alternative dependency has no expression.** "websocket in" needs *either* a listener *or* a client. It declares two slots each with a custom validator (`22-websocket.html:202-203`) and collapses them at runtime: `this.server = (n.client)?n.client:n.server;` (`22-websocket.js:399`), then duck-types the result:
  `if (typeof node.serverConfig.deregisterUser === "function")` (`:436`).
- **The runtime reconstructs the dependency graph by string coincidence.** It does not know `defaults`, so it treats *any* property whose value happens to equal the id of a config node as a reference:
```js
// RT/flows/Flow.js:215-235 (start order)
for (var prop in node) {
    if (node.hasOwnProperty(prop) && prop !== 'id' && prop !== 'wires' && prop !== '_users' &&
        this.flow.configs[node[prop]] && this.flow.configs[node[prop]].d !== true) {
        if (!this.activeNodes[node[prop]]) {
            configNodes.push(id);                       // try again later
            configNodeAttempts[id] = (configNodeAttempts[id]||0)+1;
            if (configNodeAttempts[id] === 100) {
                throw new Error("Circular config node dependency detected: "+id);
```
  Same heuristic in `_users` counting (`RT/flows/util.js:439-444`) and in change propagation (`RT/flows/util.js:650-695`: "Assume it is a config node change and mark this node as changed").
  Consequences: references nested in an array/object are invisible to ordering and to redeploy (only direct `node[prop]` is examined); a cycle is a retry counter, not a graph check; and *config-ness itself* is "has no x and y"
  (`RT/flows/util.js:390-408`).
- Who creates it: the user, once, in the editor sidebar; reused by id. Scope: global or per-flow (`z`). A subflow can parameterise it: env entry of type `conf-type`, resolved `${NAME}` from the parent (`RT/flows/util.js:133-136, 232-235`) — a late, special-cased addition.
- Known before running? Editor: yes (validation triangle on `required`). Runtime: only by constructing.

## 5. Long-lived resources
- Owner = config node instance; **life = deployment**, not execution. Config nodes start first, then nodes (`Flow.js:205-266`); on stop the list is nodes-then-configs (`:372-381`), but the loop calls `close` on all without awaiting between the two
  groups (`:383-404`, `Promise.all`), so "nodes before configs" is an order of *starting to close* only. Each close has a 15 s budget (`Flow.js:29, 770-789`); on timeout the error is logged and the redeploy continues, abandoning the old instance.
- **Invalidation = redeploy diff.** Changing a config node, or anything it references, marks all users as changed, transitively (`RT/flows/util.js:650-695`); all of them are closed and reconstructed. A credential edit counts as a change: `if (diffNodes(…) || newConfig.allNodes[id].credentials)` (`:559`). Correct by construction, coarse by design.
- `close(removed, done)` tells the node whether it is being *deleted* or merely *restarted* (`RT/nodes/Node.js:311-332`). MQTT uses it to decide whether to unsubscribe from the broker or keep the server-side session (`10-mqtt.js:1427-1442`).
- **There is no engine-level sharing/refcount API**, so each author re-implements it. Seven independent versions found (grep `_nodeCount|_inputNodes|.users[|registerUser|deregister`): mqtt `users` map with `register/deregister` (`10-mqtt.js:741-762`), websocket `_users` + `_inputNodes`, redis module-global `redisConnectionPool` with `_nodeCount`
  (`CONTRIB/storage/redis/65-redisout.js:7-37`), pushbullet, xmpp, stomp, serialport.
- Evidence of pain:
  - `mysql` action node on close calls `node.mydbConfig.removeAllListeners()` (`68-mysql.js:179`) — it wipes the *other* nodes' `"state"` listeners on the shared config node; after a partial deploy of one mysql node the siblings stop receiving status (INFERRED from code).
  - `mysql` config close: if not currently `connected`, `delete node.pool; done()` without `pool.end()` (`68-mysql.js:80-87`).
  - `sqlite`: `node.db.close(done())` — `done` is called *before* the close (`CONTRIB/storage/sqlite/sqlite.js:31-34`).
  - `redis` pool is keyed by `host:port` only and has no credentials or config node at all (`65-redisout.js:11`).
  - mqtt: "belt and braces to avoid left over clients" (`10-mqtt.js:773-777`), `setMaxListeners(0)`, a module-global `unsubscribeCandidates = {}` to survive re-instantiation (`:472, 1137-1146`), and a hand-kept listener registry (`:1233-1261`).
  - Any connected client can **reconfigure the shared connection from a message**: `msg.action="connect"`, `msg.broker={…, force:true}` → `brokerConn.setOptions(actionData)` (`10-mqtt.js:432-460`) — affects every other user of that broker.
- **Status fan-out is the config node's job** — `node.users[id].status({fill:"yellow",…})` (`10-mqtt.js:402-411`). Users like it (live dots on the canvas), and it is only possible because the resource knows its dependents.

## 6. Credentials
- **Not an entity; a private side-map of the node that owns them.** `registerType(type, ctor, {credentials: {user:{type:"text"}, password:{type:"password"}}})`; stored separately from the flow file, keyed by node id, encrypted as **one blob** for the whole instance
  (`aes-256-ctr`, no MAC, `RT/nodes/credentials.js:29, 46-59`). Attached at construction: `node.credentials = jsonClone(creds)` (`RT/nodes/index.js:92-111`).
- Only two field types: `text`, `password`. The editor receives text values and `has_<name>` booleans for passwords; the placeholder `"__PWRD__"` means "unchanged" (`credentials.js:404, 445`).
- **No test, no refresh, no OAuth contract, no injection hook.** Searched `oauth|refresh_token|access_token` in both repos: only twitter (four static keys typed in, `27-twitter.js:21-34`), email and snmp. Email's XOAUTH2 makes the user obtain the token elsewhere and pass it **in the message**: `RED.util.getMessageProperty(msg, node.token)`
  (`CONTRIB/social/email/61-email.js:89-104`) — the credential became a parameter expression.
- Reuse = reuse of the config node. `http request` has *inline* credentials so it cannot share them; `twitter-credentials` is a config node that is nothing but a credential.
- Escape hatch: any node may read any other node's secrets: `RED.nodes.getCredentials(id)` is on the public API (`REG/util.js:105`, used in `27-twitter.js:173`).
- Mutable per-node secret object bites: `http request` copies userinfo of a *message-supplied* URL into `this.credentials` and keeps it for later messages (`21-httprequest.js:414-421`: `if (parsedURL.username && !this.credentials.user) this.credentials.user = parsedURL.username`) → the next request to another host carries it (INFERRED).
- Whole blob fails together: one bad key → `credentials_load_failed`. Special cases for `subflow`, `global-config` and "everything else" are three different extract algorithms in one function (`credentials.js:389-462`).
- Debug left in the credential endpoint: `console.log('getNodeCreds', opts.type, opts.id, !!deployedNode)` (`RT/api/flows.js:235`).

## 7. Kinds of nodes
One contract; kind = which members you touch.
| Kind | How expressed | Extra contract needed vs a plain action |
|---|---|---|
| Action | `on('input',(msg,send,done))` | — |
| Webhook trigger | `inputs:0`, constructor calls `RED.httpNode.post(url, …)`; on close **splices Express's private `_router.stack`** (`21-httpin.js:343-365`) | none: raw access to the HTTP server |
| Poll trigger | author's own `setInterval` + in-memory `this.seen = {}` (`CONTRIB/social/feedparser/32-feedparse.js:14, 58-59, 81-82`); dedup state lost on restart | none: no poll/cursor/persistence contract |
| Cron | `cronosjs` inside `inject` only (`20-inject.js:75-86`), interval capped at 2147483 s (`:70`) | — |
| Stream/subscription | config node owns the socket, calls back registered nodes (`10-mqtt.js:989-1101`) | `register/subscribe` ad hoc methods |
| Dual-mode | `mqtt in` is a trigger, or — if `inputs == 1` — a "dynamic" action with `msg.action = subscribe` (`10-mqtt.js:1282, 1333-1425`) | flag stored as the **port count** |
| HTTP response | live Express `res` object carried in the message (`msg.res`), wrapped only to print deprecation warnings (`21-httpin.js:198-238`) | `cloneMessage` special-cases it (below) |
| Sub-workflow | (a) `subflow:<id>` type, (b) `link call`: pushes `{id,node}` on `msg._linkSource`, `messageEvents` map in memory, `setTimeout` 30 s (`60-link.js:86-157`) | magic msg fields; `foundNode.constructor?.name === 'LinkInNode'` check (`RT/nodes/index.js:290`) |
| Loop / batch | `split` stamps `msg.parts = {id,index,count,type,ch,…}`, nested by pushing the old one inside; `join` reassembles (`17-split.js:61-114`) | convention, any node can break it by dropping `parts` |
| Error/status/complete | separate nodes `catch`, `status`, `complete` with a `scope`; the engine finds them by type name (`Flow.js:310-343`) | hard-coded types |
| Human wait / durable suspend | not found (searched `wait|resume|suspend|approval` in `CORE/`); messages live in process memory | — |
| AI agent + tools | not found in core or contrib (searched `llm|openai|ai agent`) | — |

## 8. Versioning and migration
- **No version on a type and none in the stored node.** The module version is known (`REG/loader.js:257,278`) but not written next to the node.
- Migration = shape sniffing at each use, in both halves, forever:
```js
// CORE/storage/10-file.js:55-64  (executed per message!)
//Pre V3 compatibility - if filenameType is empty, do in place upgrade
if(typeof node.filenameType == 'undefined' || node.filenameType == "") {
    if(filename == "") { node.filename = "filename"; node.filenameType = "msg"; }
    else { node.filenameType = "str"; }
}
```
  Duplicated for file-in (`10-file.js:306-313`) and twice again in the editor (`10-file.html:244, 349`). Others: `inject` "Handle legacy" (`20-inject.js:24-46`) plus "this.props will not be an array for legacy inject nodes until they are re-deployed" (`20-inject.html:286`);
  `change` rule migration (`15-change.js:45-64`); mqtt "it was probably deployed prior to an update to the node code … select/generate sensible options for the new fields" (`10-mqtt.js:602-620`) and "this could be an old config where this option was provided on the broker node and not the tls node" (`:728-733`).
- Count (grep for `=== undefined` / `typeof x == 'undefined'` on config fields): **17 of the core files, 45 occurrences; mqtt alone 16** (12 html + 4 js).
- Because there is no version, an empty value becomes the version flag: CSV `spec`: `'' // empty === legacy`, "null/undefined means in-place node upgrade (keep as is)" (`CORE/parsers/70-CSV.html:155-156`).
- `RED.settings.nodeDefaults` can override defaults per type at install level (`ED/nodes.js:293-299`).

## 9. Registry & catalog
- Module scan → `package.json["node-red"].nodes` → read `.html`, regex types → `import()` `.js` → `r(RED)` (`REG/loader.js:110-159, 355-436`). A failing module is recorded in `node.err`, others continue.
- **The UI gets no schema; it gets author code.** `GET /nodes` with `Accept: application/json` returns only the module list; any other Accept returns the concatenated HTML of all nodes, whose scripts run in the editor page (`packages/node_modules/@node-red/editor-api/lib/admin/nodes.js:25-46`; `REG/registry.js:500-514`). TODO from the authors: "parse out the javascript portion of the template" (`REG/loader.js:212`).
  So: no headless validation, no codegen, no LLM-readable catalog.
- Good detail: each module gets its **own RED facade** (`createNodeApi(node)`, `REG/util.js:65-133`): curated subset of runtime functions, with registration calls pre-bound to the module id, so authors cannot mis-attribute types. Limited by handing out raw `httpNode`, `httpAdmin`, `server`, `events`.
- Engine-level hooks with a closed list: `onSend, preRoute, preDeliver, postDeliver, onReceive, postReceive, onComplete` (`UTIL/hooks.js:3-17`).

## 10. Testing
Separate package `node-red-node-test-helper` (dev dep, `package.json:122`). Style: build a mini flow as JSON including a `helper` sink node, load the real module, `receive()` and assert in a callback:
```js
var flow = [{"id":"rangeNode1","type":"range","minin":minin,…,"wires":[["helperNode1"]]}, {id:"helperNode1", type:"helper", wires:[]}];
helper.load(rangeNode, flow, function() {
    helperNode1.on("input", function(msg) { try { msg.payload.should.equal(expectedResult); done(); } catch(err) { done(err); } });
    rangeNode1.receive({payload:aPayload}); });          // test/nodes/core/function/16-range_spec.js:55-72
```
Config nodes are just another element of the JSON array, so a dependency is stubbed by adding a node with that id. The browser half (validators, migrations in `oneditprepare`) is not covered by this harness.

## 11. Scars (contract files)
1. **Arity as API version**: `if (callback.length === 3) this._expectedDoneCount++` (`RT/nodes/Node.js:163`), and `close` with 0/1/2 parameters (`:321-333`). Completion tracking silently depends on how the author declared the function; `send = send || function(){…}` shims persist (`68-mysql.js:119`). `done()` is optional, so "node finished" is unknowable for old nodes.
2. **References by coincidence** (§4) and "has no x/y" = config.
3. `cloneMessage`: "Temporary fix for #97 / TODO: remove this http-node-specific fix somehow" (`UTIL/util.js:99-113`): live `req`/`res` inside data.
4. "TODO: Legacy code for exclusive config node" (`ED/nodes.js:854-866`): a first attempt at 1:1 ownership, abandoned but still executed.
5. Errors in `close` swallowed: "We've never logged this properly" ×2 (`Node.js:339-342, 353-355`).
6. `registry.js:439`: "TODO: Ensure type is known - but doing so will break some tests".
7. `add()`: "a promise for backwards compatibility TODO: can this be removed?" (`credentials.js:281`); "this delves too deep into Project structure" ×3 (`:233, 251, 269`).
8. Prototype-pollution guards sprinkled everywhere ids are map keys (`credentials.js:36-38`, `flows/util.js:281-346`): cost of user-controlled ids as object keys.
9. `inject` overrides `prototype.close`, bypassing the base close (`20-inject.js:167-177`).
10. Type annotation of the port count as mode (`isDynamic = inputs == 1`).

## 12. For Nebula
**Steal**
1. *Connection = a shareable, user-visible document node that owns its secret* — one picker per action, resources can reference resources (`10-mqtt.html:499`, `10-mqtt.js:721`).
2. *Explicit value+type tag for every dynamic-capable parameter* with one evaluator (`UTIL/util.js:664`). Never sniff.
3. *`close(removed)`*: lifecycle distinguishes delete from restart (`Node.js:311-332`, use in `10-mqtt.js:1427-1442`).
4. *Transitive invalidation by dependency graph* on config/credential change (`flows/util.js:650-695`) — with a real graph.
5. *Resource pushes status to its dependents* (`10-mqtt.js:380-424`); *facade per plugin* with pre-bound identity (`REG/util.js:65-110`).

**Do not copy**
1. Reference as an unmarked string that only the UI understands (`Flow.js:215-235`). The reference kind must be in the machine-readable schema *and* in the stored value.
2. Letting authors own refcount/reconnect/listeners (7 hand-made versions; `68-mysql.js:179`).
3. No version in the stored node → perpetual sniffing (`10-file.js:55`).
4. Schema as executable UI code; dynamic options as author-owned admin routes (`pushbullet:401`, `WeMoNG.js:514`).
5. Trigger = "whatever you do in the constructor", with raw access to the HTTP server, private timers and in-memory dedup (`21-httpin.js:360`, `32-feedparse.js:14`).
