# Authorization details decide, not scope

Superseded in part by [0009](0009-rar-rows-decide-access.md): scopes are gone from config and discovery; a token without the claim is `{*: [read]}`.

Supersedes the scope cap of [0007](0007-authorization-details.md) (bindings ∩ scope cap ∩ rows).

Access is role bindings ∩ the token's `authorization_details` rows; the OAuth scope a token carries decides nothing. A scope says read or write for every database at once, which the rows already say per database, and an issuer that grants a write row only with the write scope makes the scope a coarser copy of the rows. Two places deciding the same thing can disagree, and a reader of the rules or of an audit line has to know both. So chauth stops reading the `scope` claim, no longer refuses a token that has neither scope, and logs no `scope_cap`.

A token without the claim reaches at most read. That is the safe default the scope cap gave older connectors that ask for `clickhouse:read` and send no details, so they keep working; a client that must never fall back to the bindings alone is listed in `requireDetailsClients` and refused instead. `oidc.scopes` stays as what a connector asks the issuer for, since the issuer still uses the scope to pick the audience, and discovery publishes it with `details_type` (`oidc.detailsType`, default `clickhouse`), so a connector builds its `authorization_details` request without deployment-specific code ([0003](0003-nothing-deployment-specific.md)).

Rejected: keeping the scope as a second cap (the rows and the scope must then be kept in step, and a mismatch reads as a chauth bug); treating a token without the claim as the bindings alone (an old connector would silently reach write).
