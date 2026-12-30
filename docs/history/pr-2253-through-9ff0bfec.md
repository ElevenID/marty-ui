# PR #2253 development history through 9ff0bfec

This is the complete PR description retained before the explicit setup reconciliation checkpoint on December 12, 2026. It preserves the preceding custody design and its source-only validation limits. The current [integration milestone document](../managed-authentication-integration.md) and [bootstrap recovery runbook](../managed-authentication-bootstrap-status.md) supersede historical status claims below.

Source: [PR #2253](https://github.com/ElevenID/marty-ui/pull/2253), head [`9ff0bfec`](https://github.com/ElevenID/marty-ui/commit/9ff0bfec2d99a0777914434f3fd99e6770556a0c).

---

## Purpose

Consolidate human authentication under versioned organization/application-managed Marty Flows. Organization administrators configure and approve the binding used by login, and the common lifecycle owns admission, assurance, consent and credential composition. Keycloak remains optional; Supabase is the first direct external provider adapter.

The implementation reuses OAuth2 and Marty Core protocol code and the existing service boundaries. The branch name reflects the original investigation; this PR does not claim adoption of `openidconnect-rs`. The retained development history records that decision and the subsequent provider-portability design.

## Architecture and scope

- **Gateway** remains the public Marty entry point.
- **Organization** owns canonical principals, membership, roles, exact identity links and ownership audit/receipts.
- **Flow** owns approved bindings and versions, admission, assurance, one-use completion and credential/approval composition.
- **Auth** owns provider transport, state/PKCE/nonce, proof verification and sessions. Credential and OIDC session validation both consult current Organization membership; already-admitted credential instances retain the accepted frozen-binding policy.
- **Installer and native owners** establish the first reviewed principal/link and Flow binding through signed, bounded bootstrap. Existing OpenBao custody and protected release authorization remain authoritative.

Provider configuration, identity linking/unlinking/recovery, relying-party composition and Keycloak credential issuance/refresh enforcement remain part of the accumulated implementation. No unmanaged login, email-based/JIT identity linking or parallel authorization engine is introduced.

## Latest checkpoint: managed-auth setup-job custody

Published source: [`9ff0bfec`](https://github.com/ElevenID/marty-ui/commit/9ff0bfec2d99a0777914434f3fd99e6770556a0c).

A combined create/start command could lose its result before the installer retained the helper's identity. The new lifecycle separates the fixed apply and rollback jobs into three recorded operations:

1. Create only the selected helper without starting or replacing it. Validate the complete prior project census and dependency health, then retain its full container ID in a successful create receipt.
2. Persist an exclusive start intent for that exact ID, recheck its never-started state, and record the original execution timestamp and exact-ID acknowledgement.
3. Persist an exclusive wait intent, then require successful Docker wait output and the same original execution observed exited with status zero.

All three operations retain their actual client outcomes. The complete resource census, input/configuration hashes, project/engine identities and original execution remain bound across all six intent/result records. Replaced or restarted helpers, unrelated resource changes, and failed or missing stages are refused.

New setup sessions use `elevenid.installer-managed-auth-session/v2` and bind the six original records through `setup_execution_sha256`. Historical version-1 sessions retain their exact original combined-command contract; custody markers or a fabricated digest cannot be downgraded into legacy evidence. Native Organization/Flow output validation remains separate.

Live status version 3 adds stored apply/rollback phase hashes and a validated-chain classification. Partial records are explicitly unqualified, with no live-helper observation or replay authority. Public continuation checks all rollback phase records both before and after owner observation, so even an interrupted rollback creation/start blocks public startup.

The new lifecycle is scoped to managed-auth apply/rollback. Incomplete-stage reconciliation remains future work; it does not reconstruct missing success, adopt an unretained helper or automatically repeat a phase.

## Validation and activation boundary

Independent source review, pinned Rust 1.95 formatting and the staged whitespace check completed. **This source checkpoint remains unbuilt and unexecuted.** No builds, tests, services, Docker/runtime operations or CI were run; the commit includes `[skip ci]`.

Earlier generation and selected production-build results are historical and do not qualify the later changes. Their exact scope and limits remain in the [integration milestone document](https://github.com/ElevenID/marty-ui/blob/9ff0bfec2d99a0777914434f3fd99e6770556a0c/docs/managed-authentication-integration.md).

The PR remains **draft**, and the external installer activation gate remains **closed**. Protected-main `stack-release` authorization is still required; local signing or a draft-branch producer is not a substitute.

## Remaining milestones

1. **Packaged Auth startup:** execute the existing bounded fixture with real service images, dependencies, owner bootstrap, workload identity and trusted issuer evidence.
2. **Signed recovery and rollback:** complete explicit partial-stage reconciliation, then qualify interruption, current-owner inspection, continuation and reverse-order rollback with the original retained evidence.
3. **Installed provider and credential journeys:** qualify Keycloak and Supabase login, assurance, ownership lifecycle, consent/recovery/logout, composed credential/approval paths and Keycloak issuance/refresh, including cancellation, expiry, replay and stale-authority refusal.

Execution remains subject to the user's existing approval requirement. Non-Keycloak issuer enforcement, a managed SAML adapter and arbitrary provider/graph support retain their separate scope.

## Review documents and history

- [Integration milestones and historical build scope](https://github.com/ElevenID/marty-ui/blob/9ff0bfec2d99a0777914434f3fd99e6770556a0c/docs/managed-authentication-integration.md)
- [Bootstrap ownership, custody and recovery runbook](https://github.com/ElevenID/marty-ui/blob/9ff0bfec2d99a0777914434f3fd99e6770556a0c/docs/managed-authentication-bootstrap-status.md)
- [External OIDC installation contract](https://github.com/ElevenID/marty-ui/blob/9ff0bfec2d99a0777914434f3fd99e6770556a0c/docs/installer-external-oidc.md)
- [Complete prior PR description and development history through `6497d9ec`](https://github.com/ElevenID/marty-ui/blob/9ff0bfec2d99a0777914434f3fd99e6770556a0c/docs/history/pr-2253-through-6497d9ec.md)

Provenance: implementation and source review used AI assistance.
