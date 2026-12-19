# PR #2253 development history through 3250b46d

This is the complete PR description retained before the preparation-continuation checkpoint on December 12, 2026. It preserves the preceding successful-phase recovery design and its source-only validation limits. The current [integration milestone document](../managed-authentication-integration.md) and [bootstrap recovery runbook](../managed-authentication-bootstrap-status.md) supersede historical status claims below.

Source: [PR #2253](https://github.com/ElevenID/marty-ui/pull/2253), head [`3250b46d`](https://github.com/ElevenID/marty-ui/commit/3250b46d3272b65af90df42c16a76ff86a5e452a).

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

## Latest checkpoint: explicit managed-auth setup reconciliation

Published source: [`3250b46d`](https://github.com/ElevenID/marty-ui/commit/3250b46d3272b65af90df42c16a76ff86a5e452a).

The recorded create/start/wait lifecycle preserved helper custody but could not continue after an interruption between successful phases, or after session publication before its aggregate. This checkpoint adds two explicit commands behind the unchanged activation gate: `reconcile-bootstrap` and `reconcile-bootstrap-rollback`.

| Original retained evidence | Permitted continuation |
| --- | --- |
| Successful create pair; all later phase records absent | Revalidate the exact never-started helper, then perform its first fixed-ID start and wait. A first apply start rechecks live grant lifetime and reviewed identity freshness immediately before the exclusive start intent. |
| Successful create/start pairs; wait records absent | Perform the first wait for the recorded ID and original execution timestamp. |
| All six original successful records; aggregate missing | Revalidate the original completion, native owner outputs and current owners, then publish the missing session/aggregate. An exact existing session is retained. |

An absent, failed, unpaired or contradictory phase remains refused. No helper is recreated, adopted or restarted; no original evidence or native output is replaced. Historical combined-command evidence retains its existing read contract and cannot become a phased recovery attempt.

Recovery authenticates the original signed grant, complete authenticated scope, native request files and fixed outer intent. Apply retains the original predecessor and refuses public/rollback artifacts. Rollback requires the original native applied aggregate and either its complete validated public predecessor or wholly absent public-startup artifacts. Waiting for an original recorded execution and local completion can use the historical authorization without renewing mutation authority.

Both owner receipts must match fresh validated owner observations, with full resource census checks before and after. The finalizer rechecks immutable authority, native output, execution-chain and session bytes before writing the aggregate. These are sequential observations, not a cross-service transaction.

Shared input construction, image/operator admission, native receipt validation and completion publication serve both initial execution and recovery. Recovery disables image pulls and does not invoke creation. Apply reconciliation returns the aggregate; public service startup remains a separate `resume-bootstrap` action.

## Validation and activation boundary

Independent source reviews, pinned Rust 1.95 formatting/check and staged whitespace review completed. Two small source tests cover all 64 phase-record presence combinations and both commands' closed activation gate; **they were not run**.

**This source checkpoint remains unbuilt and unexecuted.** No tests, builds, services, Docker/runtime operations, signed bootstrap, deployment or CI were run. The commit includes `[skip ci]`.

Earlier generation and selected production-build results are historical and do not qualify the later changes. Their scope remains in the [integration milestone document](https://github.com/ElevenID/marty-ui/blob/3250b46d3272b65af90df42c16a76ff86a5e452a/docs/managed-authentication-integration.md).

The PR remains **draft**, and the external installer activation gate remains **closed**. Protected-main `stack-release` authorization is still required; local signing or a draft-branch producer is not a substitute.

## Remaining milestones

1. **Packaged Auth startup:** execute the existing bounded fixture with real service images, dependencies, owner bootstrap, workload identity and trusted issuer evidence.
2. **Signed recovery and rollback:** qualify both recovery directions at the successful create/start/wait boundaries, session-before-aggregate interruption, live versus expired authorization, current owner/custody drift and reverse-order rollback. Confirm refusal of every failed, lost, unpaired or downgraded phase; recovery from those ambiguous outcomes and incomplete preparation remains outside this source path.
3. **Installed provider and credential journeys:** qualify Keycloak and Supabase login, assurance, ownership lifecycle, consent/recovery/logout, composed credential/approval paths and Keycloak issuance/refresh, including cancellation, expiry, replay and stale-authority refusal.

Execution remains subject to the user's existing approval requirement. Non-Keycloak issuer enforcement, a managed SAML adapter and arbitrary provider/graph support retain their separate scope.

## Review documents and history

- [Integration milestones and historical build scope](https://github.com/ElevenID/marty-ui/blob/3250b46d3272b65af90df42c16a76ff86a5e452a/docs/managed-authentication-integration.md)
- [Bootstrap ownership, custody and recovery runbook](https://github.com/ElevenID/marty-ui/blob/3250b46d3272b65af90df42c16a76ff86a5e452a/docs/managed-authentication-bootstrap-status.md)
- [External OIDC installation contract](https://github.com/ElevenID/marty-ui/blob/3250b46d3272b65af90df42c16a76ff86a5e452a/docs/installer-external-oidc.md)
- [Complete preceding PR description through `9ff0bfec`](https://github.com/ElevenID/marty-ui/blob/3250b46d3272b65af90df42c16a76ff86a5e452a/docs/history/pr-2253-through-9ff0bfec.md)
- [Earlier retained development history through `6497d9ec`](https://github.com/ElevenID/marty-ui/blob/3250b46d3272b65af90df42c16a76ff86a5e452a/docs/history/pr-2253-through-6497d9ec.md)

Provenance: implementation and source review used AI assistance.
