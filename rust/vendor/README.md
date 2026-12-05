# Rust vendor directory

## OpenID Connect client

`openidconnect/` contains the published MIT-licensed `openidconnect` 4.1.0
source with a small `core-crypto` feature gate. Stock 4.1.0 enables built-in
private-key implementations even when default HTTP features are disabled;
Marty's production signing boundary prohibits that dependency graph.

The auth service selects this copy with default features disabled, uses its
authorization, code-exchange and logout protocol builders, and retains Marty
Core's canonical ID-token verification. Discovery trust, response bounds,
freshness and UserInfo identity policy remain in the auth service.

See [provenance and patch scope](openidconnect/MARTY_PATCHES.md) and the
[complete upstream delta](openidconnect/core-crypto.patch). The patch changes
feature availability only. Replace this copy with an upstream release or a
reviewed dependency fork when it offers equivalent backend gating; never remove
the production `core-crypto` guard to update the dependency.

## ACME staging path

The ACME client now gets its patched instant-acme dependency from the pinned
ElevenID/platform revision in the Cargo lockfile. The existing reviewed Docker
recipes still copy this directory during dependency staging, so keep this path
until those recipes and their organization policy pins are updated together.
