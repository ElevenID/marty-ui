# PR #2253 description through `24da4128`

This is the complete PR description retained before the current-head qualification
follow-up. Statements about unbuilt or unexecuted source describe that checkpoint;
see the current [integration record](../managed-authentication-integration.md) for
subsequent results.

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

## Latest checkpoint: continue fully prepared bootstrap before helper creation

Published source: [`24da4128`](https://github.com/ElevenID/marty-ui/commit/24da412872716a294b66011ef97a09a65fe2ef01).

Successful-phase reconciliation covered interruptions after create/start/wait, but a fully prepared operation could still be stranded before its first helper-create intent. Fresh rollback also lacked the stricter public-predecessor checks already used by reconciliation.

The existing `apply-bootstrap` and `rollback-bootstrap` commands now share admission for a fresh operation and an exact fully prepared operation whose helper has never been attempted. No new CLI or alternate activation path is added.

| Retained state | Permitted behavior |
| --- | --- |
| Untouched preparation and no selected phase | Perform normal initial preparation and the first helper lifecycle. |
| Complete original signed preparation and outer intent; selected phase/session/aggregate absent | Revalidate the original authority, predecessor and private output directory, then perform the first create/start/wait lifecycle. Re-entry uses the already available admitted image and skips pulling. |
| Any selected phase record, target session or aggregate exists | Refuse ordinary apply/rollback re-entry. Existing successful-prefix reconciliation or completed continuation retains its own boundary. |
| Partial, missing, malformed or conflicting preparation; output-directory-only state | Refuse without repairing or replacing the retained state. |

### Changes

- **One predecessor boundary:** fresh operations, prepared re-entry and reconciliation use the same original-session and public-artifact admission. Rollback requires a completed public predecessor with its exact intent/result, or complete absence of public-startup artifacts before using the applied predecessor.
- **Original preparation:** verify the exact authorization, authenticated scope, native requests, registry, environment derived from the original saved input, and outer operation intent. A fully prepared operation must retain the original verified proof bytes.
- **Proof-byte retention:** capture the Sigstore and provenance sidecars before verification, compare them afterward, and pass those captured bytes into retention instead of rereading caller-side proof files later.
- **Output directory checks:** hold a private directory descriptor across the operation. Apply starts with an empty directory; rollback starts with exactly the two unchanged native apply outputs. Recheck path binding and permitted contents before create/start and through session/aggregate publication. This establishes the current directory binding without claiming historical creation proof.
- **Authority at both mutations:** after the complete predecessor resource census, recheck retained scope and original live apply authorization immediately before the first create intent and first start intent. Exact owned rollback keeps its existing expiry rules.
- **Explicit managed-job routing:** managed mutations use the callback-aware job entry point; the generic setup runner refuses those services. Reuse existing image/operator admission, native phases, actual receipts and completion publication.

Normal apply still proceeds into public startup/handoff after successful native completion. `reconcile-bootstrap` and `reconcile-bootstrap-rollback` remain limited to their successful two-, four- and six-record prefixes and return only the aggregate.

## Validation and activation boundary

Independent source reviews, pinned Rust 1.95 formatting/check and staged whitespace review completed. Two focused regression tests were added for output-directory replacement/unexpected contents and preservation of exact applied output bytes; **they were not run**.

**This source checkpoint remains unbuilt and unexecuted.** No tests, builds, services, Docker/runtime operations, signed bootstrap, deployment or CI were run. The commit includes `[skip ci]`.

Earlier generation and selected production-build results remain historical and do not qualify these changes. Their scope is recorded in the [integration milestone document](https://github.com/ElevenID/marty-ui/blob/24da412872716a294b66011ef97a09a65fe2ef01/docs/managed-authentication-integration.md).

The PR remains **draft**, and the external installer activation gate remains **closed**. Protected-main `stack-release` authorization is still required; local signing or a draft-branch producer is not a substitute.

## Remaining milestones

1. **Packaged Auth startup:** execute the existing bounded fixture with real service images, dependencies, owner bootstrap, workload identity and trusted issuer evidence.
2. **Signed recovery and rollback:** qualify complete-preparation continuation before first create, successful create/start/wait continuation, session-before-aggregate interruption, current authority and output-directory checks, and reverse-order rollback. Confirm refusal of partial preparation, changed proof/input/output state, incomplete public evidence and every failed, lost, unpaired or downgraded phase.
3. **Installed provider and credential journeys:** qualify Keycloak and Supabase login, assurance, ownership lifecycle, consent/recovery/logout, composed credential/approval paths and Keycloak issuance/refresh, including cancellation, expiry, replay and stale-authority refusal.

Partial preparation and ambiguous execution outcomes remain outside the implemented recovery paths. Execution remains subject to the user's existing approval requirement. Non-Keycloak issuer enforcement, a managed SAML adapter and arbitrary provider/graph support retain their separate scope.

## Review documents and history

- [Integration milestones and historical build scope](https://github.com/ElevenID/marty-ui/blob/24da412872716a294b66011ef97a09a65fe2ef01/docs/managed-authentication-integration.md)
- [Bootstrap ownership and recovery runbook](https://github.com/ElevenID/marty-ui/blob/24da412872716a294b66011ef97a09a65fe2ef01/docs/managed-authentication-bootstrap-status.md)
- [External OIDC installation contract](https://github.com/ElevenID/marty-ui/blob/24da412872716a294b66011ef97a09a65fe2ef01/docs/installer-external-oidc.md)
- [Complete preceding PR description through `3250b46d`](https://github.com/ElevenID/marty-ui/blob/24da412872716a294b66011ef97a09a65fe2ef01/docs/history/pr-2253-through-3250b46d.md)
- [Earlier retained development history](https://github.com/ElevenID/marty-ui/blob/24da412872716a294b66011ef97a09a65fe2ef01/docs/history/pr-2253-through-9ff0bfec.md)

Provenance: implementation and source review used AI assistance.
