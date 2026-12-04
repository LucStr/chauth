# RAR rows decide access at every level

Status: amends [0007](0007-authorization-details.md) and [0008](0008-details-decide-not-scope.md); mirrors pgauth ADR 0016.

`ChRole.spec.rows` and the token's `authorization_details` are the same RFC 9396 row, `{identifier, actions}`, read by pgauth's `pkg/rar`: an identifier is `*`, `<db>/*` or `<db>/<table>`, actions are `read`, `append`, `modify`, `remove` (`write` is all four; `modify` and `remove` imply `read`). Inside one level the most specific row wins, bindings add up, and chauth intersects the bindings, the read-only cap and the token table by table. The client ceiling, owner consent and run narrowing are applied by the issuer before the token exists, so chauth holds no per-client config. A token without the claim is `{"*": [read]}`, `[]` grants nothing, and a malformed row refuses the token. Engines differ only in the mapping: a database keeps the template role of what every table there keeps (read or write), and a table that gets more is granted `SELECT`, `INSERT`, `ALTER UPDATE` or `ALTER DELETE` directly, as 0007 already did for run rows, bounded by what the template role holds upstream and refused on databases with row policies. Rows carry no instance: like token rows, a binding row applies on every instance that serves its database.

A named upstream role cannot be a row, since it may reach any database and privileges beyond tables (`CLUSTER`, `REMOTE`). It stays in `ChRole.spec.roles` as `{instance, role, level}`, and is granted only when the token's rows cover `{"*": [<level>]}`: a token narrowed to some databases or tables, or `[]`, never carries it, a person's token without the claim carries read roles.

No earlier shape survives: `spec.grants`, bare database identifiers, `tables` with SQL verbs and `oidc.scopes` are refused, so one vocabulary is all a reader of any level needs.

Rejected: a schema of chauth's own next to pgauth's (the issuer checks run ⊆ consent with the same algebra and must not drift from either proxy); granting named roles on a `system/*` read alone (an explicit binding is what ties `REMOTE` to an administrator, and the token must still grant read everywhere it could reach).

## Consequences

- `{core/*: [write], core/secret: []}` gives no role on `core`: a role cannot leave a table out, so the database falls to what every named table keeps. Table rows above that are granted directly.
- Connectors ask with `resource` and rows only; `scope` defaults to `openid offline_access email groups`, and discovery publishes no scopes.
- Built-in roles are `<db>.read|write`: a name with an instance would claim a scope its rows do not have.
- The issuer and chauth cut over together: each side refuses the other's row shapes, so a token with old-shape rows is refused after it (tokens without the claim or with only `*` rows still pass). Stop the old replicas rather than run them side by side: they keep their last valid policy and their open native connections. `oidc.scopes` leaves `config.yaml` in the same change (serve refuses unknown fields), and `connect.yaml` files drop any `clickhouse:*` scope.
