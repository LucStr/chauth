# chauth

chauth lets people and programs log in to ClickHouse with a short-lived OIDC access token instead of
a database password. A client connects to chauth with the token; chauth verifies it, looks up what
the holder may do in Kubernetes-style role bindings, creates a temporary ClickHouse user with exactly
the upstream roles those bindings give, logs in upstream as that user and passes the traffic
through. When the user is no longer used, chauth drops it. Both ClickHouse protocols are served:
native over TLS and HTTPS.

```
clickhouse-client --host chauth.example.com --port 9440 --secure --jwt "$TOKEN" -d core
curl -H "Authorization: Bearer $TOKEN" "https://chauth.example.com:8443/?database=core" --data-binary 'SELECT 1'
```

## The picture

```
ClickHouse client ──▶ chauth connect ──TLS──▶ chauth serve ──TLS──▶ ClickHouse
 (localhost,           (laptop or agent:        (next to ClickHouse:    (as chauth_tmp_…,
  no password)          adds the token)          checks the token and    a temp user with
                                                 the bindings)           exactly the roles)
```

1. A client (`clickhouse-client`, DBeaver, a driver, `curl`) talks to **`chauth connect`** on
   `localhost`, naming the database as `<env>/<db>`. The connector picks the environment, gets a
   token for it (browser login, or a token file kept fresh by something else) and forwards the
   connection or request over TLS with the token as the password or bearer.
2. **`chauth serve`** verifies the token against the issuer (signature, issuer, audience, expiry,
   client allowlist), reads the user and groups, and evaluates the `ChRole` / `ChRoleBinding` rules,
   narrowed by the token's `authorization_details` (read only for a token without them).
3. It creates or reuses a **temp user** `chauth_tmp_<person>_<sub8>_<nonce><rand6>` with
   `VALID UNTIL`, an optional `HOST IP`, `log_comment = '<user>' CONST` (and `readonly = 2 CONST` at read level) and
   the upstream roles the rules give, then logs in upstream as it. `<person>` is the user
   name before the `@` (lowercase, other characters as `_`, at most 24) and `<sub8>` the start of
   the subject. Group `system.query_log` by `log_comment` for one row per person. ClickHouse, not chauth, enforces every grant.
4. Native connections are checked when they open and cut after `maxConnectionAge` (12 h); every HTTP
   request is checked on its own. A temp user is handed out for at most `leaseDuration`, dropped
   after its last use, and a sweep drops expired temp users of any process.

Clients can also skip the connector and send the token directly, as in the example above.

## What chauth is not

- **Not a fine-grained authorization engine.** chauth decides which upstream roles a person gets:
  per database at read or write, table privileges on top, or named roles from an allowlist. Table, column and row rules are
  ordinary ClickHouse grants and row policies on those roles.
- **Not a query firewall.** chauth never reads query text; rights come only from the roles.
- **Not a connection pooler.** Every native client connection is one upstream connection.

## Quickstart: on a laptop

1. `chauth env add prod chauth.example.com` writes the environment into
   `~/.config/chauth/connect.yaml` (macOS: `~/Library/Application Support/chauth/connect.yaml`) from
   the server's discovery (`--write` for write consent, `--ca` for a private CA), opens the browser,
   stores the refresh token in the OS keychain and lists what you can reach. `chauth ls [env]` lists it
   again, `chauth login prod` logs in afresh. `$CHAUTH_CONFIG` or `--config` pick another file; to
   write it by hand see [`examples/connect.yaml`](examples/connect.yaml).
2. `chauth env list` shows the environments; `chauth env remove <name>` drops one.
3. `chauth connect`, or `chauth service install` to run it at login (launchd on macOS, a systemd
   user unit on Linux; `chauth service uninstall` removes it).
4. Connect with any client, no password:

```
clickhouse-client --host 127.0.0.1 --port 9000 -d prod/core
curl 'http://127.0.0.1:8123/?database=prod/core' --data-binary 'SELECT 1'
```

There is no default environment on these ports: a bare `core` fails and lists the environments. A
listener bound to one environment (`listeners: [{listen: 127.0.0.1:9001, listenHTTP:
127.0.0.1:8124, env: test}]`) accepts bare names, for tools that browse by database name.
`chauth logout <env>` forgets the stored login. Any process of yours that reaches the local ports
connects with your rights, the same trade-off as other local database proxies.

## Quickstart: on a server

1. Prepare ClickHouse ([below](#upstream-setup)) and store the admin user's credentials as
   `{"username": "chauth_admin", "password": "…"}` in a file only chauth can read.
2. Write the serve config ([`examples/config.yaml`](examples/config.yaml), reference in
   [`docs/config.md`](docs/config.md)) and the rules ([`examples/rbac`](examples/rbac)).
3. Check the rules: `chauth lint --config config.yaml rbac/`. Run the same in CI with the image.
4. Run it:

```
docker run -v /etc/chauth:/etc/chauth -p 9440:9440 -p 8443:8443 -p 8080:8080 \
  ghcr.io/lucstr/chauth:v0.1.1 serve --config /etc/chauth/config.yaml
```

The image runs as non-root and needs no writable filesystem. `GET :8080/healthz` answers while the
process runs, `GET :8080/readyz` once the issuer's keys and a valid rules set are loaded and every
instance passed a self-test: create a temp user with every role chauth can grant, log in as it, drop it
([readiness](docs/config.md#readiness)). On the HTTPS port, `GET /.well-known/chauth` publishes the
addresses, issuer, audience, scopes, details type and instances for connectors, `GET /v1/access` with a bearer
token lists what that token reaches, `GET /v1/tables?db=<db>` lists a database's tables with row
estimates for a token that reaches it, and `GET /ping` answers `Ok.` without a token
([shapes](docs/config.md#discovery-and-access)). Every native connection logs a `connect` line when
it is decided and a `disconnect` line with its duration and bytes when it closes; every HTTP request
logs one `connect` line when it ends. Each temp user logs `temp user created` and `temp user dropped`
with its reason. With the
standard `OTEL_EXPORTER_OTLP_*` variables set, spans, metrics and logs go out over OTLP with
`service.name=chauth`; every log line also goes to stdout as JSON.

Binaries for macOS and Linux (amd64, arm64) are attached to each
[release](https://github.com/LucStr/chauth/releases). A binary downloaded with a browser on macOS is
quarantined; download it with `curl` or run `xattr -d com.apple.quarantine chauth`.

```
curl -fsSL https://github.com/LucStr/chauth/releases/download/v0.1.1/chauth_v0.1.1_darwin_arm64.tar.gz | tar -xz
./chauth_v0.1.1_darwin_arm64/chauth version
```

## Upstream setup

Run once per ClickHouse service as an administrator: one read and one write role per served
database (names from `roleTemplate`, default `chauth_{database}_{level}`), a read role for each
read-only database, any named roles you want to grant, and the admin user. This is
[`examples/clickhouse-setup.sql`](examples/clickhouse-setup.sql), which the tests run as is; adapt
the databases, grants and password:

```sql
-- Upstream objects chauth needs, for the databases core and otel and the read-only database system.
-- The tests run this file as is, so the admin's grants here are the complete set chauth relies on.

-- One read and one write role per database in instances[].databases (roleTemplate chauth_{database}_{level}).
CREATE ROLE chauth_core_read;
GRANT SHOW, SELECT ON core.* TO chauth_core_read;
CREATE ROLE chauth_core_write;
GRANT SHOW, SELECT, INSERT, ALTER, CREATE TABLE, CREATE VIEW, DROP TABLE, DROP VIEW, TRUNCATE, OPTIMIZE ON core.* TO chauth_core_write;
CREATE ROLE chauth_otel_read;
GRANT SHOW, SELECT ON otel.* TO chauth_otel_read;
CREATE ROLE chauth_otel_write;
GRANT SHOW, SELECT, INSERT, ALTER, CREATE TABLE, CREATE VIEW, DROP TABLE, DROP VIEW, TRUNCATE, OPTIMIZE ON otel.* TO chauth_otel_write;

-- A database in instances[].readOnlyDatabases needs only its read role.
CREATE ROLE chauth_system_read;
GRANT SELECT ON system.parts TO chauth_system_read;
GRANT SELECT ON system.settings_changes TO chauth_system_read;

-- A role granted by name (instances[].roles), granted verbatim: REMOTE and CLUSTER reach beyond the
-- per-database model (as would URL or FILE), so bind a role like this to administrators only.
CREATE ROLE chauth_querylog_read;
GRANT SELECT ON system.query_log TO chauth_querylog_read;
GRANT CLUSTER ON *.* TO chauth_querylog_read;
GRANT REMOTE ON *.* TO chauth_querylog_read;

-- The admin login of credentialsFile. In production add HOST IP '<network chauth connects from>'.
-- No ALTER USER: ALTER USER <prefix>x RENAME TO y passes the prefix check and leaves the prefix.
CREATE USER chauth_admin IDENTIFIED WITH sha256_password BY 'Admin-secret-1';
GRANT CREATE USER, DROP USER ON chauth_tmp_* TO chauth_admin;
GRANT chauth_core_read, chauth_core_write, chauth_otel_read, chauth_otel_write, chauth_system_read, chauth_querylog_read TO chauth_admin WITH ADMIN OPTION;
GRANT SELECT(name, valid_until) ON system.users TO chauth_admin;
-- Run tokens get table privileges directly, only those the binding's role holds: every verb on each
-- writable database, and on a read-only one SELECT on each table its read role names.
GRANT SELECT, INSERT, ALTER UPDATE, ALTER DELETE ON core.* TO chauth_admin WITH GRANT OPTION;
GRANT SELECT, INSERT, ALTER UPDATE, ALTER DELETE ON otel.* TO chauth_admin WITH GRANT OPTION;
GRANT SELECT ON system.parts TO chauth_admin WITH GRANT OPTION;
GRANT SELECT ON system.settings_changes TO chauth_admin WITH GRANT OPTION;
-- What each role holds and the row estimates of GET /v1/tables.
GRANT SELECT(role_name, access_type, database, table, column, is_partial_revoke) ON system.grants TO chauth_admin;
GRANT SELECT(database, table, rows, active) ON system.parts TO chauth_admin;
-- Row policies per database; a database without this line (system on ClickHouse Cloud) gets no run tokens.
GRANT SELECT(database) ON system.row_policies TO chauth_admin;
GRANT SHOW ROW POLICIES ON core.* TO chauth_admin;
GRANT SHOW ROW POLICIES ON otel.* TO chauth_admin;
```

- `CREATE USER, DROP USER ON chauth_tmp_*` lets the admin create and drop only users with the
  temp-user prefix (`tempUserPrefix`).
- Every role a temp user may get must be granted to the admin `WITH ADMIN OPTION`; a role chauth
  cannot grant keeps the instance not ready.
- `SELECT, INSERT, ALTER UPDATE, ALTER DELETE ON <db>.* WITH GRANT OPTION` for every writable
  database, and `SELECT ... WITH GRANT OPTION` on each table a read-only database's read role names,
  let chauth grant a token's table rows to its temp user directly;
  the self-test grants them too, so a missing one keeps the instance not ready for every token
  ([authorization details](docs/config.md#authorization-details)).
- `SELECT(...) ON system.grants`, `SELECT(database) ON system.row_policies` and `SHOW ROW POLICIES ON
  <db>.*` per database (without it a database takes no run tokens) let chauth keep a run
  token's verbs to what the binding's role holds and off databases with row policies;
  `SELECT(database, table, rows, active) ON system.parts` gives `GET /v1/tables` its row estimates.
- Temp-user passwords are 32 random characters with at least two upper-case letters, lower-case
  letters, digits and characters of `!#%*+-=_` each, which meets ClickHouse Cloud's default password
  rules; a stricter `password_complexity` on a self-managed server rejects them, and readiness says so.
- `SELECT(name, valid_until) ON system.users` lets the sweep find expired temp users. The sweep
  itself keeps to names with the prefix; there is deliberately no row policy on `system.users`,
  because a row policy on a system table hides its rows from every user without one.
- There is deliberately **no `ALTER USER`**: `ALTER USER chauth_tmp_x RENAME TO anything` passes the
  prefix check and would move a user out of the prefix, beyond the sweep and beyond the admin's
  reach. Temp users are never altered; a changed binding gives a new user.
- Limit the admin with `HOST IP` to the network chauth connects from; `tempUserHostIPs` puts the
  same limit on every temp user.

## Access rules

```yaml
apiVersion: chauth.dev/v1alpha1
kind: ChRole
metadata: {name: analytics-read}
spec:
  rows:
    - {identifier: core/*, actions: [read]}
  roles:
    - {instance: main, role: chauth_querylog_read, level: read}
---
apiVersion: chauth.dev/v1alpha1
kind: ChRoleBinding
metadata: {name: viewers-analytics}
spec:
  roleRef: {kind: ChRole, name: analytics-read}
  subjects: [{kind: Group, name: viewers}]
```

A rules directory that is missing, unreadable or holds no `*.yaml` rule file is refused like an
invalid set: serve is not ready at startup and keeps the last valid set at reload. To deny everyone,
keep `ChRole`s without bindings.

Every configured database also has built-in roles `<db>.read` and `<db>.write`.
`spec.rows` are RFC 9396 `authorization_details` rows (`*`, `<db>/*` or `<db>/<table>`; actions
`read`, `append`, `modify`, `remove`), the same shape the token carries: access is the bindings ∩
the token's rows, table by table, and read only for a token without them. The OAuth scope a token
carries never decides access. Details, the serve config and the connect
config: [`docs/config.md`](docs/config.md).

## Security notes

- The token is checked only by chauth; ClickHouse sees a temp user with a random password. Tokens
  and query text are never logged or traced.
- Access ends by dropping the temp user, not by `VALID UNTIL`, which only stops new logins. A revoke
  stops new connections and HTTP requests at once; an open native connection runs until it closes or
  is cut at `maxConnectionAge`.
- Clients cannot change what they are: chauth refuses the interserver and SSH-key login markers,
  removes every client credential and `quota_key` on HTTP, and sets
  `log_comment` and `readonly` as `CONST` settings of the temp user.
- Before a token is accepted, a client may send at most `preAuthMaxBytes` (64 KiB) within
  `handshakeTimeout` (10 s), TLS handshake included; at most `maxPreAuthConnections` (512) native
  connections may be in that state (optionally per address), and the HTTPS port holds at most
  `maxHTTPConnections` (2048) connections. Every HTTPS answer given without a verified token
  (refusals, `/ping`, discovery) closes its connection without reading the rest of the request. Upstream TLS is always verified (`verify-full`, or
  `verify-ca`).
- An HTTP request whose client goes away has its upstream query cancelled: serve gives every
  forwarded request a `query_id` (keeping the client's) and replaces it, as the temp user, with an
  empty query. On shutdown serve stops accepting, gives running HTTP requests `shutdownGrace` (10 s),
  cuts the rest, cancels their queries (up to 5 s) and drops its temp users (up to 10 s); set the
  termination grace period above `shutdownGrace` + 15 s, about 25 s by default
  ([shutdown](docs/config.md#shutdown)).
- The admin user can grant or revoke the chauth roles (every role it holds `WITH ADMIN OPTION`) and
  the table privileges it holds `WITH GRANT OPTION` on any existing ClickHouse user, not only on temp users; keep its credentials with chauth alone and
  limit it by `HOST IP`.
- The ClickHouse user name is the configured claim (`oidc.usernameClaim`, default `email`), and
  `User` bindings match it. Use an issuer that only issues verified addresses in that claim, or bind
  groups instead.
- A temp user's name is not a secret: the client can run `SELECT currentUser()`, and ClickHouse
  errors after login, which name it, are relayed as sent; only errors before login are replaced. Its
  password never leaves chauth.
- A named role (`instances[].roles`) is granted verbatim: a role holding `REMOTE`, `CLUSTER`, `URL`
  or `FILE` reaches beyond the per-database model, so bind such roles to administrators only.
- A view or dictionary created with `SQL SECURITY DEFINER` grants whatever its definer may do to
  anyone who may read it, chauth's temp users included; review such objects in the served databases.
- Anything running as the same OS user can use the connector's local ports and so your access.
- The connector listens only on loopback addresses and never runs a configured command: tokens come
  from a browser login or a file ([ADR 0004](docs/adr/0004-tokens-from-login-or-file.md)).
- The connector's HTTP port refuses web pages: a request with an `Origin` header, a `Sec-Fetch-Site`
  other than `none`, or a `Host` other than `localhost` or a loopback IP with the port (DNS
  rebinding) gets 403 before a token is read. `add_http_cors_header` is removed and `Access-Control-*`
  answers are dropped by the connector and by serve. The HTTP port never opens a browser login; run
  `chauth login <env>` first (the native port logs in on first use).

## Development

```
go test -race ./...
```

Tests that need ClickHouse run against a real `clickhouse/clickhouse-server` container through
testcontainers, so they need Docker. Design decisions are in [`docs/adr`](docs/adr) and the
vocabulary in [`GLOSSARY.md`](GLOSSARY.md).

chauth is derived from [pgauth](https://github.com/LucStr/pgauth), the same idea for Postgres
([ADR 0006](docs/adr/0006-copied-from-pgauth.md)).

## License

Apache-2.0; see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
