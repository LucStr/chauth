# chauth

Scoped access to ClickHouse: who may read or write which database, decided by the proxy from role bindings and enforced by ClickHouse through temp users.

## Language

**chauth**:
The proxy that accepts a database token as a ClickHouse password (native) or bearer token (HTTPS) and connects as a temp user.
_Avoid_: clickhouse proxy, ch-gate, gateway

**Database token**:
A short-lived OIDC access token for chauth's audience that proves who the holder is (user and groups) and may carry authorization details; it lists no grants.
_Avoid_: JWT, credential

**Row**:
One RFC 9396 authorization_details row, `{identifier, actions}`: `*`, `<db>/*` or `<db>/<table>` with any of read, append, modify, remove. `ChRole.spec.rows` and the token use the same shape; the most specific row wins inside one level.
_Avoid_: grant, consent row, run row, verb

**Named-role grant**:
A `ChRole.spec.roles` entry `{instance, role, level}` that gives one upstream role from the instance's allowlist, only to a token whose rows grant that level on every table.
_Avoid_: custom role, direct grant

**Built-in role**:
A `ChRole` chauth provides without YAML: `<instance>.<db>.read|write` for every configured database, the row `<db>/*` at read or write. There is no admin or reader role.
_Avoid_: default role, system role

**Authorization details**:
The token's `authorization_details` rows that narrow what its bindings give, table by table. A token without them is `{*: read}`; `[]` reaches nothing.
_Avoid_: token grants, permissions claim

**Table grant**:
One privilege (select, insert, update, delete) on one table, granted to a temp user directly where its rows give a table more than the database's template role; never DDL.
_Avoid_: table role

**Role binding**:
A `ChRoleBinding` that gives one `ChRole`'s grants to users and groups named in the token.
_Avoid_: assignment, membership

**Upstream role**:
A ClickHouse role defined outside chauth (`chauth_<db>_read|write` from `roleTemplate`, or an allowlisted named role) that a temp user is granted.
_Avoid_: db role, group role

**Read-only database**:
A database in `instances[].readOnlyDatabases`; every row on it, write included, gives at most read.
_Avoid_: system database (it need not be `system`)

**Temp user**:
A ClickHouse user chauth creates for one holder, level and role set, and drops after its last use.
_Avoid_: temporary role, ephemeral user, dynamic credential

**Admin login**:
The ClickHouse user chauth manages temp users with; it may create and drop only users with the temp-user prefix and has no `ALTER USER`.
_Avoid_: service account, root user

**Gate check**:
The moment access is decided: when a native connection opens, or for each HTTP request. An open native connection is not re-checked; it is cut at `maxConnectionAge`.
_Avoid_: session check, re-validation

**Instance**:
One ClickHouse service chauth can reach. Database names are only unique within an instance.
_Avoid_: server, cluster, host

**Connector**:
The local program a person or agent runs (`chauth connect`) that gets tokens and lets any ClickHouse client reach chauth through `localhost`.
_Avoid_: helper, CLI, local proxy

**Environment**:
One chauth deployment a connector reaches, such as prod or test, with its own servers and token source. It is the first segment of a database address.
_Avoid_: profile, context, cluster

**Database address**:
The database name a client asks the connector for: `<env>/<db>` or `<env>/<instance>/<db>`. Only a bound listener has a default environment.
_Avoid_: DSN, connection name
