# PR #2253 description through `9c57d9a1`

This is the complete PR description retained before the outstanding-coding
follow-up. Its build and test results describe that checkpoint. See the current
[qualification record](../managed-authentication-qualification.md) for subsequent
source corrections and their validation.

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

## Latest checkpoint: current-head build and focused qualification

Published checkpoint: [`9c57d9a1`](https://github.com/ElevenID/marty-ui/commit/9c57d9a1ceb2b0733b2c7176492eedf28dbb8698).

The accumulated implementation through `24da4128` has now compiled and linked with Rust/Cargo 1.95.0 and the unchanged locked dependency graph. Focused installer and Auth checks have executed; the [qualification record](https://github.com/ElevenID/marty-ui/blob/9c57d9a1ceb2b0733b2c7176492eedf28dbb8698/docs/managed-authentication-qualification.md) preserves the exact commands, results, first failed test attempt and remaining runtime boundaries.

### Changes

- Add two credential-session regressions using the existing application harness. They prove separate credential-tenant lookup, current owner role/email/type refresh, denial with exact cache preservation during an owner outage, and removal/inactive/mismatched-member refusal.
- Correct two existing passkey enrollment fixtures to represent current Organization-owned identity and authorization. Contrasting provider email, administrator-role and tenant claims preserve the callback authority check. Full-session equality, original session/token binding, no-new-session/no-event, account-switch and revocation assertions remain intact.
- Update the milestone/runbook status and retain the [complete previous PR description](https://github.com/ElevenID/marty-ui/blob/9c57d9a1ceb2b0733b2c7176492eedf28dbb8698/docs/history/pr-2253-through-24da4128.md). The production implementation and dependency pins are unchanged by this follow-up.

## Validation and activation boundary

| Check | Result |
| --- | --- |
| Locked production libraries/binaries | Auth, Flow, Organization, Gateway and deployment CLI compiled and linked successfully. |
| Installer recovery/output checks | 3 passed; the prefix test evaluates all 64 phase-record presence combinations. |
| Installer activation/retired-command checks | 2 passed. |
| Auth application behavior | 20 passed, including both new credential-session regressions. |
| Auth service transport behavior | 5 passed. |
| Auth startup configuration behavior | 16 passed. |
| Formatting, whitespace and OSS boundary | Passed. |

**46 selected tests passed, with zero failures or ignored tests in the final invocations.** The first Auth run had 18 passing tests and two stale passkey-fixture failures; the corrected complete three-target rerun passed. No acceptance assertion or production authorization check was weakened.

The startup configuration target does not launch packaged Auth. The full workspace suite, live database/owner transactions, Docker startup/recovery, signed installation and installed provider journeys remain unqualified. No CI workflow or deployment ran; this commit includes `[skip ci]`.

The PR remains **draft**, and the external installer activation gate remains **closed**. Protected-main `stack-release` authorization remains mandatory. At inspected main revision `e0e39f67`, the active installer-promotion workflow offers only `admission` and `channel`; this PR's `approve-managed-auth` producer still needs reviewed integration and qualification on protected main.

## Remaining milestones

1. **Packaged Auth startup:** execute the existing fixture on a Linux Docker host with one exact matching prepared bundle, locally available source-matching service images, fresh application state, OpenBao workload identities and trusted issuer evidence.
2. **Signed recovery and rollback:** after the protected producer is available, qualify complete-preparation continuation, supported create/start/wait reconciliation, session-before-aggregate interruption, public startup/handoff, exact owner/output custody and reverse-order rollback. Retain refusal and evidence for partial, failed, lost, unpaired, changed or downgraded states.
3. **Installed provider and credential journeys:** qualify Keycloak and direct Supabase login, assurance, ownership lifecycle, consent/recovery/logout, current membership/binding checks, composed credential/approval paths and separate Keycloak issuance/refresh.

Partial preparation and ambiguous execution remain explicit refusal boundaries. Non-Keycloak issuer enforcement, a managed SAML adapter and arbitrary provider/graph support retain their separate scope.

## Review documents and history

- [Current qualification results and remaining prerequisites](https://github.com/ElevenID/marty-ui/blob/9c57d9a1ceb2b0733b2c7176492eedf28dbb8698/docs/managed-authentication-qualification.md)
- [Integration milestones and historical build scope](https://github.com/ElevenID/marty-ui/blob/9c57d9a1ceb2b0733b2c7176492eedf28dbb8698/docs/managed-authentication-integration.md)
- [Bootstrap ownership and recovery runbook](https://github.com/ElevenID/marty-ui/blob/9c57d9a1ceb2b0733b2c7176492eedf28dbb8698/docs/managed-authentication-bootstrap-status.md)
- [External OIDC installation contract](https://github.com/ElevenID/marty-ui/blob/9c57d9a1ceb2b0733b2c7176492eedf28dbb8698/docs/installer-external-oidc.md)
- [Complete prior description through `24da4128`](https://github.com/ElevenID/marty-ui/blob/9c57d9a1ceb2b0733b2c7176492eedf28dbb8698/docs/history/pr-2253-through-24da4128.md)
- [Earlier description through `3250b46d`](https://github.com/ElevenID/marty-ui/blob/9c57d9a1ceb2b0733b2c7176492eedf28dbb8698/docs/history/pr-2253-through-3250b46d.md)

Provenance: implementation, regression coverage and source review were AI-assisted.

