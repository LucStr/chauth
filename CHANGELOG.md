# Changelog

## Unreleased

- Fix: a connection that ClickHouse, or a load balancer in front of it, drops while idle no longer fails
  the creation of a temp user, a grant, a drop, a sweep or a readiness check: chauth sends its own
  statement again on a new connection. People's queries are still never sent twice; their connections are
  now kept idle for 3 s instead of 60 s, which makes such a failure rarer (HTTP only).
- Fix: a temp user whose creation got no answer is dropped at once instead of staying until it expires.

## v0.7.0

- Breaking for rules files with YAML aliases: every action, name and field must be written in place, so
  that a rule means what a reviewer reads. A field given twice (also what a missing `---` between two
  objects gives) is refused too. Run `chauth lint` on your rules before upgrading: a running serve keeps
  its last valid rules, but one that starts on refused rules is not ready.
- Upgrade: everyone with a browser login logs in once more, because the stored login now belongs to the
  resource, scope and details it was made with. Restart `chauth connect`, or run `chauth service
  install` with the `--config` you used before, right after upgrading: an older one keeps using the old
  entry, which `chauth login` and `logout` no longer touch. Delete that entry by hand: service `chauth`,
  account `env/<env> <issuer> <clientId>`.
- Breaking for issuers on plain http: the issuer, its login and token addresses and its key set must use
  `https://`, except on a loopback address. Before upgrading check serve's `oidc.issuer`, the `jwks_uri`
  the issuer publishes, and `token.issuer` in `connect.yaml`, where one such environment stops them all.
- Fix: the keychain decides which login `chauth connect` uses. A `chauth login` or `ls` in another process
  no longer breaks a running connector, and a `logout` there now reaches it; either applies when the
  current access token runs out. A token that could not be saved still lives in memory only; if the
  keychain opens later and holds another login, `connect` asks for a new one.
- Fix: only the issuer's `invalid_grant` asks for a new login. Any other failed refresh is reported as a
  network error (HTTP 502, code 210) and opens no browser. An explicit login never falls back to the
  stored one, and a callback that belongs to another login no longer ends it.
- Fix: the connector refuses a discovery document of another issuer, and a token request follows no
  redirect.
- Fix: serve gives up on a silent issuer after 15 s and asks again, instead of waiting forever at the
  start.
- Fix: an empty key set, or one without a usable signing key, counts as a failed fetch and no longer
  replaces working keys.
- Fix: `chauth service install` restarts a service that already runs, which cuts its open connections
  after 5 s on Linux, and `service uninstall` reports a service it cannot stop instead of removing its file.
  If an earlier uninstall left the service running, run `service install`, then `service uninstall`.
- Fix: on a replicated cluster a new temp user's first query could fail with `ACCESS_DENIED` on a
  database its roles cover, when it reached a replica that had the user but not yet its separate
  `GRANT` of roles. Roles now go in `CREATE USER … DEFAULT ROLE`, so a replica that knows the user
  knows its roles. The self-test reports a missing or ungrantable role under `create temp user`.

## v0.6.0

- Temp users name their person: `chauth_tmp_<person>_<sub8>_<nonce><rand6>`, for example
  `chauth_tmp_mari_1b9d6bcd_k3v7qpm2xw4c`, where `<person>` is the user name before the `@`. Without a
  readable one the old shape stays. `log_comment` still holds the exact user.

## v0.5.0

- Audit: each temp user logs a `temp user created` line (`temp_user`, `sub`, `user`, `level`, `roles`)
  and a `temp user dropped` line (`temp_user`, `reason`: `last connection closed`, `idle`, `create failed`,
  `sweep: expired` or `shutdown`). Self-test users are not logged.
- `chauth env add <name> <host>` writes an environment into `connect.yaml` from the server's
  discovery, then logs in; `chauth env list` and `chauth env remove <name>` list and drop them.
- serve's `cliClientId` names the public client people log in with; discovery publishes it as
  `cli_client_id`. Set it before people run `chauth env add`, which refuses a server without it.
- Upgrade: v0.4.0 serve refuses the unknown `cliClientId` key, so upgrade every replica before
  setting it, and remove it before rolling back.

## v0.4.0

- Breaking: RFC 9396 rows decide access at every level ([ADR 0009](docs/adr/0009-rar-rows-decide-access.md)),
  through pgauth's `pkg/rar`. `ChRole.spec.rows` (`{identifier: "*" | <db>/* | <db>/<table>, actions}`)
  replaces `spec.grants`; named roles move to `spec.roles` and need a token covering `{*: <level>}`.
  Token rows use the same identifiers and actions `read`, `append`, `modify`, `remove`, `write`;
  bare database identifiers and `tables`/`verbs` rows refuse the token. Table rows add direct
  privileges on top of the database's template role instead of replacing it.
- Breaking: built-in roles are `<db>.read|write`, without the instance: their rows apply on every
  instance serving the database.
- Breaking: `oidc.scopes` and discovery's `scopes` are gone; the connector's `scope` defaults to
  `openid offline_access email groups`.
- Upgrade: cut over with the issuer, which must send the new rows from then on; tokens with
  old-shape rows are refused. Stop old replicas instead of running them side by side. Drop
  `oidc.scopes` from `config.yaml` in the same change and any `clickhouse:*` scope from
  `connect.yaml`.

## v0.3.1

- Fix: on a host without an unlocked keychain (a headless Linux VM without Secret Service), `chauth
  login` lost the refresh token and `chauth connect` could never connect over HTTP. `chauth connect`
  now runs the browser login itself in the background once its ports serve, for every environment
  without a usable refresh token, and keeps the token in memory only, never on disk; it warns once that you will log in
  again when it restarts. `chauth login` on such a host still prints what the token reaches, and
  warns once that the token is lost when it exits and that `chauth connect` logs in itself.

## v0.3.0

- Breaking: the token's scope no longer decides access ([ADR 0008](docs/adr/0008-details-decide-not-scope.md)).
  Access is bindings ∩ `authorization_details`; a token without the claim reaches at most read, so a
  token with `clickhouse:write` and no rows no longer writes, and a token with neither scope is no
  longer refused. `connect` lines and spans drop `scope_cap`.
- `oidc.detailsType` (default `clickhouse`), published in discovery as `details_type`.
- Connector: `token.authorizationDetails` is sent as the `authorization_details` parameter of the
  browser login; without it the connector warns, and `chauth login <env>` prints the value to add.

## v0.2.1 (2026-11-20)

- Fix: v0.2.0 never became ready on ClickHouse Cloud, whose default user cannot grant `SELECT ON
  system.* WITH GRANT OPTION` or `SHOW ROW POLICIES ON *.*`. On a read-only database the self-test
  and run tokens now use only the tables its read role names, and `SHOW ROW POLICIES` is checked per
  database: a database without it takes no run tokens instead of keeping the instance not ready.

Upgrading from v0.2.0: grant the admin `SELECT ... WITH GRANT OPTION` on each table a read-only
database's read role names (for example `system.parts`) instead of `system.*`, and `SHOW ROW
POLICIES ON <db>.*` for each database that should take run tokens instead of `ON *.*`; the other
v0.2.0 grants stay. See `examples/clickhouse-setup.sql`.

## v0.2.0 (2026-11-20)

- `oidc.requireDetailsClients`: tokens from these clients must carry `authorization_details`; without
  the claim they are refused instead of getting the bindings alone. Default none.
- A token with run rows lasts no longer than its `exp`: its native connection is cut and its HTTP
  request cancelled then, and its temp user is not handed out past it.
- Tokens may carry `authorization_details` (RFC 9396, type `clickhouse`): consent rows narrow each
  database to read or write, run rows narrow a database to declared tables and verbs, granted to the
  temp user directly as `SELECT`, `INSERT`, `ALTER UPDATE`, `ALTER DELETE` and never DDL. chauth caps
  by bindings ∩ scope cap ∩ the rows in the token; a consent row caps the verbs of that database's run
  rows, and a run verb is kept only when the binding's role holds it (`system.grants`, any
  partial revoke of the verb counting everywhere), and a database with a row
  policy gets no run rows. Named roles
  follow the lowest consent row and are dropped for a token with table rows. Unknown fields or a `null` claim refuse the token; a token without the claim is unchanged.
  `/v1/access` shows the tables, and `connect` lines log them as `tables`.
- `GET /v1/tables?db=<db>`: the tables of a database the token reaches (only its declared tables for
  a run token), with row estimates from active parts; 404 for an unknown database.

Upgrading: before rolling out, grant the admin `SELECT, INSERT, ALTER UPDATE, ALTER DELETE ON <db>.*
WITH GRANT OPTION` for every database in `databases` (`SELECT` only on a read-only one, such as
`system`), `SELECT(role_name, access_type, database, table, column, is_partial_revoke) ON
system.grants`, `SELECT(database) ON system.row_policies`, `SHOW ROW POLICIES ON *.*` and `SELECT(database, table, rows,
active) ON system.parts`; see
`examples/clickhouse-setup.sql`. Readiness now depends on them for every token, not only for tokens
with `authorization_details`: the self-test grants the table privileges and reads the role grants,
so without them the instance never becomes ready and refuses every connection, and the log names the
step `self-test: grant tables to temp user` or `read role grants`. Roll out with old pods kept until
new ones are ready.

## v0.1.1 (2026-11-17)

- Fix: temp-user passwords had only lower-case letters and digits, so a server with password
  complexity rules, such as every ClickHouse Cloud service, refused every temp user and every
  connection failed. They are now 32 random characters with at least two upper-case letters,
  lower-case letters, digits and characters of `!#%*+-=_` each. The tests run ClickHouse with
  ClickHouse Cloud's default rules.
- serve is ready only after a self-test per instance: create a temp user the way real ones are made,
  grant it every role the instance can hand out, log in as it and drop it. It repeats every
  `limits.selfTestInterval` (10m); once ready, an instance turns not ready only after 3 failed checks
  in a row and is ready again after one pass, logging each change once with the failed step and
  ClickHouse's error. Metrics `chauth.selftest.ok`, `chauth.selftest.time` and `chauth.selftest.runs`.

Upgrading from v0.1.0: the self-test grants every role an instance can hand out, so every database
in `databases` needs both its read and its write role upstream, held by the admin `WITH ADMIN
OPTION`, or must be listed in `readOnlyDatabases`. A deployment that created only the read role for
some database must add it to `readOnlyDatabases` or create its write role before upgrading;
otherwise the instance never becomes ready and the log names the missing role.
- `examples/clickhouse-setup.sql`: the example admin password meets the same rules.

## v0.1.0 (2026-11-17)

First release.

- `chauth serve`: ClickHouse's native protocol over TLS and its HTTPS interface with an OIDC access
  token as the credential. Access comes from `ChRole` / `ChRoleBinding` rules (`chauth.dev/v1alpha1`)
  capped by the token's scope; chauth logs in upstream as a temp user holding exactly those upstream
  roles, reuses it for `leaseDuration`, drops it after its last use and sweeps expired ones.
  Per-instance `readOnlyDatabases` give only the read role for every grant. Native connections are
  cut at `maxConnectionAge`; per-user and per-temp-user concurrency limits; pre-auth size and time
  limits; certificate reload; `/healthz`, `/readyz`; `/.well-known/chauth` and `/v1/access`;
  OTel traces, metrics and logs; a `connect` and a `disconnect` audit line per native connection.
- `chauth connect`: local native and HTTP ports that route `<env>/<db>` to an environment and add
  its token from a browser login (PKCE, refresh token in the OS keychain, redirect
  `http://127.0.0.1:8250/callback`) or a token file; listeners bound to one environment.
  The local HTTP port refuses web pages (`Origin`, `Sec-Fetch-Site`, non-loopback `Host`) and never
  opens a browser login.
- serve bounds unauthenticated connections (`maxPreAuthConnections`, `maxPreAuthConnectionsPerIP`,
  `maxHTTPConnections`), cancels the upstream query of an HTTP request whose client left, and shuts
  down within `shutdownGrace` + 10 s, dropping its temp users.
- `chauth ls`, `login`, `logout`, `service install|uninstall`, `lint`, `version`.
- `examples/clickhouse-setup.sql`: the upstream roles and admin login, run by the tests.
- Image `ghcr.io/lucstr/chauth` and binaries for macOS and Linux (amd64, arm64).
