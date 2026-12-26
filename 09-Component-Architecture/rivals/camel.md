# Apache Camel (Java) - brief

Repo read (never built or run): `apache/camel` @ `e5e7ff4ce2dbe77fc69ea1cd914b9c00c08e3df9` (2026-12-25), sparse: core/camel-{api,support,base,base-engine,util,core-engine},
components/camel-{sql,http,kafka,webhook,telegram,timer,file}, camel-aws/{camel-aws2-s3,camel-aws-common}, tooling/spi-annotations, catalog/camel-catalog components JSON.

Abbreviations: `API` = `core/camel-api/src/main/java/org/apache/camel`, `SUP` = `core/camel-support/src/main/java/org/apache/camel/support`,
`SPI` = `tooling/spi-annotations/src/main/java/org/apache/camel/spi`, `SQL` = `components/camel-sql/src/main/java/org/apache/camel/component/sql`,
`S3` = `components/camel-aws/camel-aws2-s3/src/main/java/org/apache/camel/component/aws2/s3`, `WH` = `components/camel-webhook/src/main/java/org/apache/camel/component/webhook`.

Why it matters: the largest catalog of the five (424 component JSON files), and the one with **typed references to runtime objects as ordinary options** (`dataSource=#myDs`).

## 1. Unit of authoring

Four classes per connector: `Component` (factory, shared defaults) -> `Endpoint` (one configured address) -> `Producer` (call out) / `Consumer` (trigger).
Smallest useful: timer, 878 lines, 4 files (`components/camel-timer/.../timer/`). SQL ~3,840 lines (+1,240 for stored procedures). S3: 4,900 lines, `AWS2S3Producer.java` alone 1,929 with a
`switch` over 27 operations (`S3/AWS2S3Producer.java:97-180`).

## 2. Identity

URI scheme string (`@UriEndpoint(scheme = "timer", firstVersion = "1.0.0", title, syntax = "timer:timerName", category, ...)`, `components/camel-timer/.../TimerEndpoint.java`). Alternatives via comma-separated
schemes and `extendsScheme` (`SPI/UriEndpoint.java:51,60`). Lookup = a file named by the scheme: `components/camel-sql/src/generated/resources/META-INF/services/org/apache/camel/component/sql` -> `class=...SqlComponent`.
Two jars with one scheme: first on the classpath wins (UNVERIFIED, resolver not in the checkout). Incompatible new version = new scheme (`aws2-s3`).

## 3. Parameters

- Truth = annotated Java fields: `@UriPath`, `@UriParam(defaultValue, label = "consumer,advanced", enums, javaType, secret, security, description)` (`SPI/UriParam.java:39-155`).
- Build-time codegen makes three artifacts from them: catalog JSON, a reflection-free `*Configurer` (`case "dataSource": target.setDataSource(property(ctx, javax.sql.DataSource.class, value))`,
  `components/camel-sql/src/generated/java/.../SqlEndpointConfigurer.java`), and a URI factory. One truth, several projections: schema and typed config cannot drift. **Best schema sync of the five.**
- `security = "insecure:dev"`, `insecureValue = "true"`: "the Camel security policy can warn or prevent startup" (`SPI/Metadata.java:97-120`; real use `SQL/SqlComponent.java`, `allowQueryFromHeader`). 170 endpoint options in the catalog carry an `insecure:*` tag.
- Conditional visibility: only coarse `label`s (`consumer`/`producer`/`advanced`); no "show if". For S3 the option applies to some of 27 operations and nothing in the metadata says which: the check is at run time.
- Unknown options fail endpoint creation (`SUP/DefaultComponent.java:283-313`, `ResolveEndpointFailedException`), unless `lenientProperties`.

## 4. Dependencies: a reference is a typed option

Syntax (`SUP/PropertyBindingSupport.java:70-89`): `#bean:id` or `#id` (by name), `#type:com.foo.X` (the single instance of a type), `#autowired` (by the setter's type), `#class:com.foo.X(args)#factory` (create), `#property:key`.

- The option's Java type is the constraint: `dataSource` has `"type": "object", "javaType": "javax.sql.DataSource", "autowired": true` in the catalog (`catalog/.../components/sql.json`). So the **catalog knows this option takes a resource and of what type**. 2,455 of 18,747 options in the catalog
  are `object`; 337 are autowired.
- Resolution: lookup by name and type, fallback by name only, then convert; missing -> `NoSuchBeanException(name, type)` (`SUP/EndpointHelper.java:364-410`, `SUP/component/PropertyConfigurerSupport.java:49-70`).
- When: endpoint creation, i.e. at startup, **before any message** - earlier than OTel (`Start` of the component) and Redpanda Connect (first use). Offline catalog validation can only check the *syntax* of a reference: "must start with #" (`API/catalog/EndpointValidationResult.java:253-266`).
- Autowire: if exactly one instance of the type exists it is injected and logged: "Autowired property: {} on {}: {} as exactly one instance of type" (`SUP/LifecycleStrategySupport.java:247-273`). Zero or two -> **silently nothing**; adding a second DataSource to the app un-wires a route that
  worked, and the later error says a DataSource is missing (`SQL/stored/SqlStoredComponent.java:67`, "DataSource must be configured"), not that there are two.
- Metadata and doc disagree: the doc says autowired "is only supported on components, data formats, languages, etc; not on endpoints" (`SPI/Metadata.java:122-131`), while 99 components have endpoint options tagged `autowired` in the catalog, incl. `SQL/DefaultSqlEndpoint.java:52-55`.
- Precedence chain: endpoint option > component option (`SQL/SqlComponent.java:154-158`). In S3, 60 options exist on both levels (64 component, 83 endpoint).

## 5. Long-lived resources and rotation

- Sharing is explicit: the user registers a client/pool as a bean and many endpoints refer to it. Without it each endpoint builds its own: `s3Client = configuration.getAmazonS3Client() ?: AWS2S3ClientFactory.getS3Client(configuration)`; `doStop` closes only the one it created
  (`S3/AWS2S3Endpoint.java:240-244,305-310`). **Ownership rule "close what you created" repeated by hand in every component.**
- Rotation is new (`@since 4.23`): `SecretRotationAware.onSecretRotation(source)` (`API/spi/SecretRotationAware.java`). The doc states the problem precisely: routes and endpoints are rebuilt, "but components and beans in the Registry are not, so anything holding a live authenticated resource - a pooled JMS
  connection factory, a JDBC connection pool, a shared HTTP client - keeps using the credentials it captured at startup". Order: reload properties -> re-apply component options -> notify -> restart **all routes** (`SUP/DefaultContextReloadStrategy.java`, `doReload`).
- It is *advisory* ("it says that a reload was triggered, not which secrets changed"), ordinary exceptions are logged and ignored, and in this checkout only the two SQL components implement it. Their implementation finds HikariCP/Agroal **by reflection** and soft-evicts connections, but "does *not* update the pool's
  credentials… the pool will re-open connections using the *old* credentials unless the credentials are resolved dynamically" (`SUP/DataSourceHelper.java:91-118`; 246 lines).
  Read together with OTel's `GetCredential` per connection: a pool must *pull* the credential on connect; a push notification after the fact cannot fix a pool that captured a password.

## 6. Credentials

No credential object: `accessKey`/`secretKey` are strings with `secret = true` (838 endpoint options), next to 3 booleans that select a provider. The rule "one of these must be set" is a 5-term `if` with a 200-character message (`S3/AWS2S3Component.java:55-61`). Values from vaults come via property placeholders.

## 7. Kinds

- One `Endpoint` interface makes **all** roles: `createProducer()`, `createConsumer(processor)`, `createPollingConsumer()` (`API/Endpoint.java:115,146,161`). Unsupported role = exception at startup:
  "Cannot produce to a TimerEndpoint" (`.../timer/TimerEndpoint.java:131`), "Cannot consume from http endpoint" (`components/camel-http/.../HttpEndpoint.java:325`), "You cannot create a producer with the webhook endpoint." (`WH/WebhookEndpoint.java:72`).
  The truth is repeated as annotation flags `consumerOnly`/`producerOnly` (`SPI/UriEndpoint.java:123,130`); in the catalog 40 are consumer-only, 202 producer-only, 182 both - for **57% of components one of the two factory methods has nothing to do**.
- Benefit: trigger and action of one service share address, client and options (182 components). It is the only product here where that sharing is structural.
- Poll trigger: `ScheduledPollConsumer.poll()`; the 1,042-line base owns schedule, greedy, back-off, error counters (`SUP/ScheduledPollConsumer.java:52-90,202-215`).
- **Webhook as a mode of a poll trigger**: `webhook:telegram:bots?...` wraps another endpoint that implements `WebhookCapableEndpoint { createWebhookHandler(next); registerWebhook(); unregisterWebhook(); getWebhookMethods(); setWebhookConfiguration() }`
  (`WH/WebhookCapableEndpoint.java:42-76`). Contract: "Data forwarded to the downstream processor should be of the same type as data generated by the corresponding polling consumer" (`:35-37`). The host owns the HTTP server, path and lifecycle (register on start, unregister on stop,
  `WH/WebhookEndpoint.java:107-127`). Telegram implements both (`components/camel-telegram/.../TelegramEndpoint.java:78,161,172,213`). Wrong delegate -> clear error by `instanceof` (`WebhookEndpoint.java:93-97`).
  Weakness: unregister on *every* stop, so a restart re-registers; nothing durable is stored.
- Suspending, human wait, agent: not a component concern (EIPs/other modules); not studied.

## 8. Versioning

`firstVersion` per component and per option, `deprecated` + `deprecationNote` (`SPI/Metadata.java:144-149`). 14 deprecated components in the catalog. No config version and no migration hook in the component API (searched `migrat`, `upgrade` in `SPI` and `API/spi`; one unrelated javadoc hit): not found. `aliases` are for search only: "cannot be used in the DSL" (`SPI/Metadata.java:236-242`).

## 9. Registry and catalog

Catalog JSON is generated at build and shipped as its own artifact: readable without loading a component class. Component discovered by file name on the classpath, instantiated on first use of the scheme.

## 11. Scars

1. One contract for all roles, with throwing methods and duplicate flags (section 7).
2. `PropertyBindingSupport` 2,805 lines: a mini-language in strings (`#bean`, `#class` with constructor calls, `#valueAs`…) that can create arbitrary classes. They had to add a "literal" mode, where `#class:`/`#property:` are refused when a URI is computed from a message (`PropertyBindingSupport.java:185-206`; `EndpointHelper.java:366-368`): injection surface from
   mixing data and references in one string type.
3. Resource/operation dispatch by one `operation` option: 150 components have an `operation` endpoint option; dependent options are undocumented in the schema.
4. Rotation bolted on in 4.23, by reflection into pools (section 5).
5. 81 `@Deprecated` in camel-api + camel-support main code.

## 12. For Nebula

Steal: (1) one annotated source -> schema + typed setter + docs by codegen; (2) **reference = parameter whose schema carries the required type**, resolved at activation with name + type in the error; (3) host-owned webhook lifecycle with a trigger-side `register/unregister/handler` interface and "same output as poll"; (4) security classification on options;
(5) poll base class owned by the platform.

Do not copy: (1) one interface for every role; (2) references encoded in string prefixes; (3) autowiring by "exactly one of this type"; (4) advisory rotation notice without giving the pool a way to pull a new secret; (5) one connector = one class with an `operation` switch.
