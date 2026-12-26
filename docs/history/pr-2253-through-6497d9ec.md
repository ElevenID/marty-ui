# PR #2253 development history through 6497d9ec

This is the complete PR description retained before the setup-job custody checkpoint on December 12, 2026. It preserves earlier design decisions, source checkpoints, validation results and their stated limits. Later entries in the current [integration milestone document](../managed-authentication-integration.md) and [bootstrap recovery runbook](../managed-authentication-bootstrap-status.md) supersede historical status claims below.

Source: [PR #2253](https://github.com/ElevenID/marty-ui/pull/2253), head [`6497d9ec`](https://github.com/ElevenID/marty-ui/commit/6497d9ecf8eb8085bdc925be846d0923c1c81c09).

---

## Latest checkpoint: completed-bootstrap continuation and credential membership

Published source checkpoint: [`6497d9ec`](https://github.com/ElevenID/marty-ui/commit/6497d9ecf8eb8085bdc925be846d0923c1c81c09).

Two gaps remained after durable Organization ownership: a completed native apply could not finish public startup/handoff after interruption, and ordinary credential sessions retained cached member authority without the live Organization check used by OIDC.

### Changes

- Added gated `resume-bootstrap`, using the original signed grant, exact native v2 aggregate/requests/outputs and successful applied session. Fresh matching owners and full retained resource/health observations are required.
- Public startup runs once only when all public artifacts are absent. A complete successful public intent/result/session can finish its missing handoff or return its exact existing handoff. Rollback evidence, unknown/partial operations and missing session/results remain refused. No owner job is replayed or resource custody inferred.
- Normal apply shares the final continuation path. Original public intent command, service selection, input hashes and resource predecessor are checked, and evidence is rechecked around owner observations.
- Credential sessions now recheck exact active Organization membership on the shared HTTP/gRPC validator, using their separately configured tenant. Current roles/email/user type refresh; missing/inactive/mismatched members invalidate the session. An owner outage denies access without deleting it.
- Preserved the accepted frozen-binding rule for admitted credential instances. API-key/service paths remain separate.
- Aligned review and protected-producer input bounds with native owners: subject 1–255 ASCII graphic characters, grant lifetime 1–900 seconds. Removed obsolete preflight guidance from the qualification checklist.

### Review and remaining work

Independent source reviews, pinned Rust formatting, changed Python syntax parsing and whitespace checks passed. No builds, tests, services, Docker or CI were run; commit uses `[skip ci]`. The PR stays draft and external activation stays gated.

Setup-job custody before execution remains the next source recovery gap: a lost combined create/start result cannot establish the original helper identity. Runtime startup, signed recovery/rollback and installed provider/credential qualification are still outstanding.

[Ownership/recovery runbook](https://github.com/ElevenID/marty-ui/blob/6497d9ecf8eb8085bdc925be846d0923c1c81c09/docs/managed-authentication-bootstrap-status.md) · [Milestones](https://github.com/ElevenID/marty-ui/blob/6497d9ecf8eb8085bdc925be846d0923c1c81c09/docs/managed-authentication-integration.md)

---

## Previous checkpoint: durable Organization bootstrap ownership

Published source checkpoint: [`a6de12b4`](https://github.com/ElevenID/marty-ui/commit/a6de12b487bee99192d728eb87e1fbc6f65890c1).

Organization previously committed the first administrator identity link but returned only a textual acknowledgement. Recovery could observe the tuple without proving which installation/request created it. This checkpoint gives Organization a durable owner receipt and binds installer status and rollback to that ownership. **The source is implemented and reviewed; runtime qualification remains outstanding.**

### What changed

- Added ordinary Organization migration 0011 and a local `installer-auth-bootstrap` owner. It reuses the canonical identity-link writer and commits principal binding, link snapshot and receipt together.
- Fresh apply requires the unique eligible unbound startup administrator and a live grant, checked against database time before mutation and again before commit. A matching pre-existing tuple cannot be adopted.
- Exact current retries return their original receipt without rewriting state, including after expiry. Rollback requires the original request and unchanged owned state, atomically tombstones the link and updates its receipt, and preserves principal/roles. A rolled-back request cannot apply again.
- Organization status now reads ownership, membership and identity state in one read-only repeatable snapshot. It distinguishes not-applied, applied, rolled-back, unowned legacy state and drift. Mutation and observation share the same stored-record consistency decoder.
- Fixed jobs now retain structured Organization JSON. Aggregate result and live-report schemas are `/v2`; historical `/v1` evidence remains readable but cannot authorize native rollback or become ownership proof.
- Rollback checks both retained owner outputs, exact request files and the Compose result before any intent/write/job. Live inspection validates both exact request digests and rechecks cached owner-output/Compose evidence after observation. Flow digest verification reuses the existing pinned canonical-digest crate; no dependency version/source changed.
- Updated the integration milestone, ownership/status runbook, installer source contract and architecture/portability documentation.

### Review and remaining gate

Independent source review covered ownership adoption, atomicity, expiry, retry, rollback and cross-service evidence consistency. Pinned Rust 1.95 formatting and Git whitespace checks passed. No tests, builds, services, Docker operations, signed-installer execution or CI were requested/run by this work; commit includes `[skip ci]`.

The external activation guard stays closed and this PR stays draft. This checkpoint does not authorize automatic recovery replay, synthesize missing receipts, claim an atomic cross-owner snapshot or establish installation readiness. M1 packaged Auth startup execution, M2 signed recovery/rollback qualification and M3 installed Keycloak/Supabase and credential journeys remain acceptance requirements.

[Updated ownership and status runbook](https://github.com/ElevenID/marty-ui/blob/a6de12b487bee99192d728eb87e1fbc6f65890c1/docs/managed-authentication-bootstrap-status.md) · [Integration milestones](https://github.com/ElevenID/marty-ui/blob/a6de12b487bee99192d728eb87e1fbc6f65890c1/docs/managed-authentication-integration.md)

---

## Previous checkpoint: read-only bootstrap recovery status

Published source checkpoint: [`485c76ef`](https://github.com/ElevenID/marty-ui/commit/485c76ef34ffa14012505f610ffc5d91094e9b1d).

The saved installer result describes an earlier operation, but it cannot establish whether the live administrator link and Flow binding still match—or whether bootstrap stopped after Organization linked the administrator. This checkpoint adds those read-only observations and the installer comparison. **It is implemented in source and remains unbuilt and unexecuted.**

### What changed

- Added local Organization status for the exact reviewed member and issuer/subject tuple, including unbound, linked, revoked and changed state. Organization retains tuple ownership; echoed request IDs do not create a new installation receipt.
- Added a separate Flow status operation using one read-only repeatable snapshot. It checks the original request digest, durable receipt, live definition/binding, canonical OIDC configuration and conflicting ownership. Status cannot enter the mutation transaction.
- Extended `inspect-bootstrap` with an explicit live form using the original signed release/grant verification and the exact retained Organization/Flow containers. Fixed commands run as UID/GID 10001 through bounded private stdin; no new container or service is started.
- Added combined reporting for administrator-linked/Flow-pending, completed owners without a final result, partial ordered rollback, matching retained results, changed state and unavailable observations. Intent scope and compared evidence bytes are rechecked before reporting.
- Preserved file-only inspection, the closed apply/rollback gate, existing project census and cleanup admission. Status never writes a completion receipt, grants replay authority or claims an atomic cross-owner snapshot or installation readiness.

Runbook: [Bootstrap status](https://github.com/ElevenID/marty-ui/blob/485c76ef34ffa14012505f610ffc5d91094e9b1d/docs/managed-authentication-bootstrap-status.md).
Milestones: [Integration status](https://github.com/ElevenID/marty-ui/blob/485c76ef34ffa14012505f610ffc5d91094e9b1d/docs/managed-authentication-integration.md).

### Review and validation boundary

Independent source review addressed canonical Flow consistency and retained-evidence comparison findings. Pinned Rust 1.95 formatting completed for all 15 changed Rust files, and whitespace checks passed. Published blobs and the full tree match the reviewed local source.

No tests, production builds, service startup, Docker operations, signed-bootstrap execution or CI qualification were run. The commit uses `[skip ci]`. The PR remains draft; packaged Auth startup execution (M1), signed recovery/rollback qualification (M2), and installed Keycloak/Supabase and credential journeys (M3) remain outstanding.

Provenance: implementation and source review used AI assistance.

---

## Previous checkpoint: packaged Auth startup implementation

Published source checkpoint: [`9faeed21`](https://github.com/ElevenID/marty-ui/commit/9faeed217ff24def4bbbfb2406d40ac1d1f3d039).

The prior integration built the production targets but had no successful-startup fixture for the real Auth image. This update adds that missing runner and its preparation/evidence contract. **It is implemented in source and remains unexecuted.**

### What changed

- Added an opt-in packaged startup runner that consumes an exact prepared self-host bundle and digest-pinned local images, renders the verified bundle's fixed Compose files, and creates fresh database/cache and service containers.
- Reused the existing full OpenBao workload bootstrap and real dependency owners. Flow's eager policy, issuance, signing and reference-catalogue dependencies are included; the original migration and tenant KMS initialization jobs precede ordinary startup.
- Added Organization administrator inspection/explicit identity linking followed by Flow's ordinary create, activate, bind and readback APIs. No active binding SQL or synthetic installer authorization is used. Auth starts only after the binding is active.
- Added a private HTTPS discovery/JWKS fixture with normal CA/hostname validation and attributed request observations. It refuses login and token issuance and cannot qualify a provider journey.
- Added exact image/source/UID, registry and credential projection, health/readiness/version, schema, owner-receipt and owned-resource cleanup evidence. Public activation and signed-bootstrap gates remain unchanged.

### Validation boundary

Static source integration review, Python syntax parsing for four modules, and whitespace checks passed. No module execution/import, tests, Docker/service startup, issuer process, setup, build, deployment or CI run was performed for this checkpoint. The commit uses `[skip ci]`; no workflow security check was weakened. Previous production build results remain recorded separately and are not a startup result.

The PR remains draft. Runtime execution of the packaged startup path, protected signed-bootstrap/recovery/rollback acceptance, and installed provider/credential journeys are still outstanding.

Runbook: [Packaged Auth startup](https://github.com/ElevenID/marty-ui/blob/9faeed217ff24def4bbbfb2406d40ac1d1f3d039/docs/packaged-auth-startup.md).
Integration status: [Generation, builds and remaining milestones](https://github.com/ElevenID/marty-ui/blob/9faeed217ff24def4bbbfb2406d40ac1d1f3d039/docs/managed-authentication-integration.md).

<details>
<summary>Earlier implementation and integration checkpoints (retained)</summary>

## Current checkpoint: generated artifacts and selected production builds complete

Published head: `c94b9f783d528f50698f692ba1de2f54ed36356f`. This integrates main `96cf33a6fad618ea07fcb33d95708e350c581318`, including the merged Chrono retirement and subsequent signed-image reuse/release preparation.

[Production integration record](https://github.com/ElevenID/marty-ui/blob/c94b9f783d528f50698f692ba1de2f54ed36356f/docs/managed-authentication-integration.md)

### What this update fixes

- Regenerates the canonical Envoy descriptor with the exact pinned proto tools and aligns its digest and RPC inventories. The seven newly represented RPCs remain private; no HTTP bindings were added.
- Corrects the deployment catalog's missing workspace-dependency reference.
- Selects Auth's existing client-certificate Organization transport in provider-registry mode, matching the private listener used by the registry deployment.
- Corrects the shared credential-child projection to consume Flow's canonical API response; both relying-party and issuer credential callers retain all persisted fields.
- Uses SQLx 0.9 QueryBuilder for the existing literal insert/upsert fragments, retaining all 28 bound parameters.
- Removes an unused copied approval view while retaining durable pending data, reviewer projections and all validation.
- Resolves 14 main-integration conflict paths while retaining managed authentication, the retired-provisioning removals, timestamp contracts and stricter installer JSON admission.

Formatting of the earlier source milestones is isolated in [its own commit](https://github.com/ElevenID/marty-ui/commit/fd80dbcf18332e0e56d951073871eb57c6133a5f).

### Completed production integration

| Scope | Result |
| --- | --- |
| Canonical protobuf artifact | `make proto-gen` passed with the pinned requirements; descriptor SHA-256 `bc2419d8adab715a678e0b59f97b95af5e5a75f962d7fec0ecb34bfca632c70e`. |
| Console application | Frozen application profile installed with Bun 1.4.4; production TypeScript/Vite build passed. |
| Keycloak extension | All 23 Java production sources compiled and provider JAR packaged against Keycloak 26.8.0, using the pinned Maven/JDK tools. Test compilation and execution were skipped. |
| Rust production targets | Rust 1.95.0 locked build passed for Auth, Flow, Organization, Gateway and deployment-catalog libraries/binaries, including the final formatted source and approval correction. |
| Rust formatting | Pinned formatting applied to 69 already-modified branch files; `cargo fmt --all -- --check` passed. |

Private dependency recovery verified original Git object hashes and did not substitute public forks. Main advances SSI to `8d6a78dbda3bba8b522b26b2afa471e697a87298`; existing Core, platform, OAuth2 and serde_json requirements are retained.

### Remaining milestone boundaries

Test execution remains deferred. No service, browser, setup or installer journey was run. Production compilation does not establish all-features/Clippy, installed behavior, the full Keycloak image, or release qualification. The branch was published with `[skip ci]`.

1. **M1:** prepare and qualify actual packaged Auth startup with real Flow, Organization, Event Stream, storage and a trusted HTTPS issuer. The existing Organization-only probe does not satisfy this.
2. **M2:** qualify the signed owner-first bootstrap, interruption, inspection, recovery and ordered rollback while preserving the public external-activation gate.
3. **M3:** qualify installed Keycloak/Supabase login and lifecycle journeys, followed by composed credentials/approval and Keycloak issuer credential/refresh journeys.

The PR remains a draft. Signed external installer activation, merge into main and production deployment remain pending their separate acceptance work.

<details>
<summary>Earlier checkpoints and their revision-scoped evidence</summary>

## Current source checkpoint — M7 protocol reuse and policy consolidation

**UNBUILT / UNTESTED, by user request.** This implementation checkpoint ran no builds, tests, formatters, generators, services, setup, browser journeys or CI qualification.

Commit: [`62e9cb28`](https://github.com/ElevenID/marty-ui/commit/62e9cb2801a3dc1a2f8020d26222dde738ac4bc7) — `refactor(auth): reuse OAuth authorization and shared OIDC policy [skip ci]`.

### Why this change is needed

Auth still assembled standard OAuth authorization parameters by hand and repeated endpoint, algorithm and application-identifier rules across the runtime and registration code. This source delegates the standard request construction to the already pinned OAuth2 library and gives the repeated policies one implementation.

### What this checkpoint changes

- **SDK authorization:** `oauth2 5.0.0` now builds the authorization-code URL using its typed state, client, callback, scopes and PKCE setters. The SDK-generated challenge remains typed through the transient Rust request DTOs, with an explicit S256-only requirement. Server-owned nonce, prompt, freshness and locale policies remain controlled OIDC extensions.
- **Shared policy:** Auth, Flow and registration validation reuse the exact existing HTTPS endpoint structure and nine-algorithm vocabulary. Flow application identifiers reuse the existing registry identifier validator. Caller-specific size, ASCII, whitespace, issuer/origin/path checks and error mappings remain at their original boundaries.
- **Protocol ownership:** token exchange continues through the same OAuth2 dependency, and signed-token verification stays with pinned Marty Core. Bounded redirect-free HTTP, discovery constraints, JWKS cache/reload behavior, native-provider checks and the preflight algorithm/key-type/curve matrix remain in the existing adapter.
- **Source reduction:** production Rust changes add 57 lines and remove 91, for **34 fewer lines**. Existing fixture changes only adapt callers to the typed challenge. Dependencies, manifests, lockfiles and protobuf files are unchanged.
- **Documentation:** [M7 maintenance guide](https://github.com/ElevenID/marty-ui/blob/62e9cb2801a3dc1a2f8020d26222dde738ac4bc7/docs/managed-authentication-maintenance.md), architecture and roadmap record the pinned API comparison and the remaining qualification boundary.

### Compatibility and acceptance boundary

The nonserialized Rust `PkcePair` and `OidcAuthorizationRequest` fields now use `oauth2::PkceCodeChallenge`; Rust callers constructing them must supply that type. Persisted PKCE state, verifier storage and HTTP/protobuf payloads are unchanged. Malformed internal callback overrides fail earlier through typed `RedirectUrl` construction with the existing configuration-error class.

This completes the bounded M7 source consolidation. It does not establish installed provider compatibility, performance or regression acceptance. Generated artifacts and accumulated exact-head qualification remain deferred. The commit includes `[skip ci]`; installer activation remains gated, and the PR stays a draft with no merge or deployment. Historical evidence below applies only to its named revisions.

<details>
<summary>Previous implementation-only checkpoint at e62e3ecd</summary>

## Previous source checkpoint — managed Keycloak Open Badge authentication

**UNBUILT / UNTESTED, by user request.** This checkpoint implements the provider-side credential method without running builds, tests, formatters, generators, services, setup scripts, browser journeys or CI qualification.

Commit: [`e62e3ecd`](https://github.com/ElevenID/marty-ui/commit/e62e3ecdf5f8f2b9a681c031959cbd02c5e8ce4c) — `feat(auth): add managed Keycloak credential authentication [skip ci]`.

### Why this change is needed

The managed Keycloak path previously admitted native credentials or an organization-selected OIDC broker. The separate direct credential-login path could create a Marty session but did not authenticate Keycloak's issuer session. This source lets an approved OIDC binding select a canonical credential-verification Flow as its Keycloak authentication method, reusing the existing signed request, Presentation Policy and sealed verification receipt.

### What this checkpoint changes

- **Console selection:** the registered Keycloak application can select native, managed broker, or Open Badge / credential presentation. The credential method pins an explicitly selected current binding revision in the same organization. Reloads do not silently upgrade saved pins; disabling preserves the configuration.
- **Flow credential owner:** private start/read/consume/cancel operations bind one durable verifier child to the original OIDC admission and authentication session. Canonical receipt recovery is shared with RP composition. Only consumption returns the exact signed principal after active membership checks; current selection and the shortest proof deadline remain authoritative. Canonical wallet progress preserves the private child ownership.
- **Native Keycloak lifecycle:** a wallet QR/deep link and explicit Continue/Cancel use Keycloak's own authentication session and form action. Only the consumed result can select an existing enabled human account by exact ID. The conditional native branch skips the browser only for that admitted credential proof. Completion, final required actions and issuer policy remain required.
- **Completion and session continuity:** original completion and initial issuance require the live proof deadline. Durable issuer grants include the consumed credential receipt. Refresh and existing Auth sessions retain that receipt as historical evidence while checking the current selection; a refresh cannot reopen or extend the wallet challenge.
- **Setup and persistence:** migration 0014 records the immutable child scope and terminal consumed/cancelled history, with startup schema health wiring. Both setup copies prepare `marty-managed-browser-v2` and its conditional native subflow, preserve the old wrapper and built-in browser, and select the new graph last.
- **Source documentation:** [credential method guide](https://github.com/ElevenID/marty-ui/blob/e62e3ecdf5f8f2b9a681c031959cbd02c5e8ce4c/docs/managed-keycloak-credential-method.md), architecture, issuer enforcement, migration notes and portability roadmap describe the new contract and its limits.

### Acceptance boundary

The selected Presentation Policy determines accepted credential types, trust, holder proof and the signed principal. The Open Badge label does not confer trust or native password/TOTP/MFA evidence. An existing active member and matching enabled Keycloak human account are required. This method uses canonical signed `request_uri` retrieval; its private children do not support the alternate Digital Credentials API submission route.

The provider credential method and the later `oidc.composition` requirements are independent. Configured issuer-policy enforcement retains its trusted realm-administration boundary. Other provider issuer gates, generic MFA and managed SAML remain separate work.

The commit includes `[skip ci]`. Installed-image and wallet-journey qualification remain deferred, and the signed external-installation activation gate remains closed. This PR remains a draft, with no merge or deployment. Earlier results below apply only to their named revisions.

<details>
<summary>Previous implementation-only checkpoint at 943620dd</summary>

## Previous source checkpoint — configured Keycloak issuance and refresh

**UNBUILT / UNTESTED, by user request.** This is an implementation-only continuation of the managed provider and composed sign-in source. No builds, tests, formatters, generators, services, setup scripts, browser journeys or CI qualification were run for this checkpoint.

Commit: [`943620dd`](https://github.com/ElevenID/marty-ui/commit/943620dd9293189bbaa42867a823843091535ac4) — `feat(auth): gate managed Keycloak issuance and refresh [skip ci]`.

### Why this change is needed

The existing Keycloak browser and required-action gates did not provide a corresponding Flow decision at authorization-code exchange or refresh. This source adds that decision using the pinned Keycloak 26.8.0 client-policy SPI and the existing private Flow owner channel. Keycloak remains responsible for protocol verification, token/session validity and signing.

### What this checkpoint changes

- **Issuer hook:** `TOKEN_RESPONSE` and `TOKEN_REFRESH_RESPONSE` require the exact completed base authentication, client-scoped server evidence, verified nonce and matching durable grant before Keycloak builds the response. Current realm/client/browser/broker configuration is rechecked; unsupported human grants and offline human refresh are refused. Actual machine client-credentials events, logout and revocation retain their separate paths.
- **Flow grant owner:** private `issuer/authorize` and `issuer/refresh` operations reuse the dedicated HTTPS/service-token boundary. Immutable grants bind the original instance, subject, tenant/application/client, definition/binding/provider pins and issuer session digests. Both decisions require current membership and selection. Initial authorization uses the original challenge deadline; refresh treats that deadline as historical and still requires Keycloak's valid current session. Existing admission-wide nonce/session uniqueness is reused.
- **Deployment setup:** the managed STRICT any-client policy/profile is appended or verified using the image's existing Java/Jackson dependencies. Unrelated realm policies are preserved, changes and full readbacks are checked, and the managed browser is selected last. The main and Helm setup scripts are identical.
- **Marty session lifecycle:** OIDC session validation re-resolves the active member and refreshes cached roles/email/user type. Logout independently revokes ordinary sessions and pending continuations, clears confirmed cookies, preserves unconfirmed retry capabilities, and does not let a malformed continuation block ordinary logout. Post-deletion event/provider-navigation failures cannot hide the completed local revocation.
- **Documentation:** [issuer source contract](https://github.com/ElevenID/marty-ui/blob/943620dd9293189bbaa42867a823843091535ac4/docs/managed-authentication-issuer-enforcement.md), migration notes and the shared roadmap now describe the exact boundary. The SAML audit distinguishes existing Gateway proxy routes from the still-absent managed SAML adapter.

### Acceptance boundary

The gate enforces the **configured managed Keycloak base Flow**. It does not consume Auth's later receipt or attest the separate relying-party credential/approval composition. A generic Supabase issuer/refresh gate and a Keycloak upstream Open Badge method are not added.

Realm administration remains trusted: removing/disabling the entire client policy removes refresh-hook invocation, while the browser gates reject new login without it. Policy collection writes have no server-side CAS and require a single configurator without concurrent administrator policy edits. No removal-resistant enforcement, grant cleanup or installed-provider qualification is claimed.

The commit includes `[skip ci]`; builds, tests, generated artifacts and runtime qualification remain deferred. The signed external-installation activation gate remains closed. This PR remains a draft, with no merge or deployment. Historical results below apply only to their named earlier revisions.

<details>
<summary>Previous implementation-only checkpoint at 70d30bf4</summary>

## Previous source checkpoint — provider portability and composed sign-in

**Unbuilt and untested, by request.** This checkpoint implements the remaining managed-authentication source work without running builds, tests, formatters, generated-artifact tools, services, installers, browser journeys, or CI. Publication commits include `[skip ci]`. This PR remains a draft.

Published source commits: [`7860a795`](https://github.com/ElevenID/marty-ui/commit/7860a79592d768f3a97ac4e1e47ebbf7623cf504) (registry, identity lifecycle and signed bootstrap) and [`70d30bf4`](https://github.com/ElevenID/marty-ui/commit/70d30bf41817fb852894e8d63b54bc9d186e5787) (credential/approval composition and browser continuation). Exact source tree: `fc9d594b0d22aa78fcc089bc72c3099e8eb9a27b`.

Source guide: [managed authentication composition](https://github.com/ElevenID/marty-ui/blob/70d30bf41817fb852894e8d63b54bc9d186e5787/docs/managed-authentication-composition.md). The architecture and portability plans were updated in the same checkpoint.

### What this implementation adds

- **Trusted provider registry:** organization/application-scoped registrations for the existing Keycloak and Supabase adapters, immutable registration ID/revision/content digest, shared Auth/Flow metadata, Auth-owned credential access, and managed-console provider selection.
- **Identity lifecycle:** session-bound provider ownership proof; explicit registration, revocation, migration and recovery for existing canonical members; transactional evidence consumption, audit and outbox records; and Team-console review/actions.
- **Signed first-administrator bootstrap:** owner-first startup, read-only discovery of the actual eligible startup member, a reviewed installation-specific authorization producer, exact Organization and Flow owner commands, durable receipts and ordered rollback. The external installer activation gate remains closed.
- **Composed authentication:** a separate versioned Flow for canonical credential proof, organization approval, or both, linked from the existing OIDC binding. The original provider bridge remains intact. Auth withholds the application session until the composition is consumed.
- **Browser and reviewer UI:** a cookie-bound sign-in continuation with credential QR/deep link, approval waiting, cancellation and explicit completion; composition draft/selection controls; and a dedicated approval review panel.
- **Shared proof handling:** login and account-ownership verification use the same protocol-proof verification and freshness path; explicit relying-party fresh-authentication and native password/TOTP requirements are checked by Auth and Flow.

### Acceptance boundary

These are source implementations, not a new passing runtime or CI result. The pinned Envoy protobuf descriptor has not been regenerated; compilation, required checks, installed provider journeys and recovery/rollback execution remain deferred. Upstream issuer/refresh enforcement and SAML are separate capabilities and are not established by this relying-party implementation.

The source architecture and portability documents record the exact contracts, preserved gates and remaining execution work. All earlier successes and failures below remain historical evidence for their named revisions; they do not qualify this checkpoint.


</details>

<details>
<summary>Historical implementation and qualification evidence (earlier revisions)</summary>

## Historical M1 checkpoint — packaged Organization private listener

Published [`72ad1920`](https://github.com/ElevenID/marty-ui/commit/72ad1920bc328293a090eaf7f6937888c7af44e0), verified source tree `f6b2bab42ed0828094d2ed47aec270f24a6699cb`.

**Hosted milestone passed:** [Rust Service Images job 148831209593](https://github.com/ElevenID/marty-ui/actions/runs/48452212355/job/148831209593) completed successfully on this head. Both the isolated probe build and mandatory packaged Organization qualification passed. The exact Rust test reported **1 passed / 0 failed / 0 ignored**, then confirmed the normal entrypoint and UID 10001; the step completed through cleanup.

All five companion workflows are green, including the unchanged repository policy. The selfhost acceptance lane has also passed. **[Main CI 48452212355](https://github.com/ElevenID/marty-ui/actions/runs/48452212355) has 18 successful jobs and is still finishing its Rust contracts lane; the expected Windows source job is skipped.** The active contract step is Gateway association and ownership composition. No failures are reported in this snapshot. This section records the subsequent hosted result; the source notes preserve the pre-run checkpoint.

### This checkpoint

- Launch the actual Organization image with its normal secret-loading entrypoint, UID/GID `10001:10001`, fresh PostgreSQL/Redis and the existing native OpenBao fixture. The image owns configuration, migrations and both listeners.
- Run the existing Rust canonical identity assertions from a separate local probe image. Its exact packaged test requires the real private and ordinary listeners, does not migrate or start a server, and must report **1 passed / 0 failed / 0 ignored**.
- Reuse the same canonical lookup, service-token, workload-identity and ordinary-listener controls as the passing native test. Mount only the scoped server or client signer inputs in each container and retain bounded cleanup/failure diagnostics.
- Compile after the existing reviewed host dependency fetch, using a credential-free allowlisted environment and locked/offline Cargo. Select this invocation's exact executable and package only that binary with a COPY-only Dockerfile based on the already-loaded Organization image. The approved production recipe, original context prohibitions and source-reader policy remain unchanged. The service-image lane requires this qualification alongside its existing HTTP smoke.

**Local validation passed:** standalone compilation, endpoint guard, the original exact PostgreSQL 16.10/OpenBao 2.5.5 contract, formatting, Clippy with warnings denied, fixture checks and 65 corrected packaging/credential/context/CI-selector checks. The exact pinned repository audit reports zero findings. Actual compilation with the new restricted environment selects the same executable bytes that passed the native test.

**Retained failed attempt:** [CI 48449411945](https://github.com/ElevenID/marty-ui/actions/runs/48449411945) rejected the initial probe-stage/named-context layout under the pinned repository policy before any image runtime. This correction restores the approved Dockerfile bytes and original test-source guards and uses the host-build path above. All prior workflows, including successful Rust analysis, finished before this push. The policy was not changed.

The earlier [`d7fbbb27` baseline](https://github.com/ElevenID/marty-ui/commit/d7fbbb273f82c3f7a6a268b9c80e2476ac5060f1) passed all six workflows, including [CI 48389038750](https://github.com/ElevenID/marty-ui/actions/runs/48389038750) and the native Auth-to-Organization transport contract. The new image job above supplies the packaged-path evidence for this head.

The integrated dependency retirement remains in [#2270](https://github.com/ElevenID/marty-ui/pull/2270), whose exact head `abeb9a41` passed all six workflows. Review that dependency PR first; [this comparison isolates authentication changes](https://github.com/ElevenID/marty-ui/compare/abeb9a41d5e3701f5c1aa2352a043ac3383d50f5...72ad1920bc328293a090eaf7f6937888c7af44e0). The [provider-portability plan](https://github.com/ElevenID/marty-ui/blob/72ad1920bc328293a090eaf7f6937888c7af44e0/docs/managed-authentication-provider-portability.md#packaged-organization-process-checkpoint) records the implementation and qualification boundaries.

**Draft.** Full Auth process startup with the real Flow downstream stack and an HTTPS issuer fixture remains the next M1 slice. M2 signed administrator/bootstrap activation and M3 installed Keycloak/Supabase browser journeys remain unqualified. No merge or deployment is performed.

---

## Goal

Consolidate human OIDC authentication under the existing versioned, organization/application-managed Marty Flow lifecycle. Reuse open-source protocol implementations; Keycloak is optional, not the identity policy authority. Supabase is the first direct external provider adapter. No direct unmanaged login, JIT account provisioning, email-based identity linking or parallel authentication engine.

### Target architecture and execution plan (approved direction, December 6)

```mermaid
flowchart TD
  Console[Organization console] --> Binding[Versioned application Flow binding]
  Installer[Signed installation + reviewed bootstrap] --> Binding
  Installer --> Links[Organization: canonical members and explicit identity links]
  Binding --> Flow[Flow: validation, admission, version pin, completion]
  Flow --> Registry[Trusted deployment provider registry and assurance capability]
  Registry --> KC[Keycloak adapter]
  Registry --> SB[Supabase adapter]
  Registry --> Other[Other qualified OIDC adapters]
  Browser --> Gateway --> Auth[Auth: shared OIDC exchange, proof, session]
  Auth --> Flow
  Auth --> Links
  Auth --> Registry
  Vault[OpenBao / existing secret and key custody] --> Registry
```

**Authority boundaries:** Gateway remains the sole public Marty entry point. Organization owns canonical principals, membership, roles, identity links, owner-authorized administration and audit. Flow owns approved organization/application selection, immutable definition and configuration revision, admission, assurance policy and one-use completion. Auth owns trusted provider transports, state/PKCE/nonce, cryptographic evidence validation and the shared application session. Providers authenticate users and issue their own upstream tokens; they do not grant Marty roles. Installation records and existing deployment/configuration primitives own registered endpoint and secret references. No public bypass, email-based auto-linking, first-login role grants, parallel authentication engine, arbitrary outbound discovery, new microservice or broad installer API credential. Keep zero-cost hosting and existing remote-key custody.

**Current limitations:** one deployment-selected issuer/client, fixed two-step OIDC graph, Supabase password/TOTP adapter only, local operator link/bootstrap command, no signed activation, and no proven installed cutover. The original open-source adoption goal remains: the implementation currently reuses `oauth2` and Marty Core rather than adding `openidconnect-rs`; compare remaining hand-written protocol responsibilities against maintained libraries before adopting any dependency.

**Ordered development milestones (source implementation is not qualification):**

- [ ] M1 — stabilize: TLS and session-validation/revocation source corrections published; validate real transport and cache behavior; main reconciliation complete; qualify live binding invalidation, regenerate descriptors and resolve current-head lint/contract failures.
- [ ] M2 — signed fresh install: explicit first-owner/admin provisioning from verified issuer/subject and reviewed installation evidence, existing Flow validation/activation and binding CAS, bounded replay-safe orchestration and receipts, recovery/renewal/rollback without privileged public endpoints. Keep external installer admission closed until qualification.
- [ ] M3 — prove Keycloak and Supabase installations: rendered Helm/Compose, real provider discovery, Gateway browser login, MFA and freshness, prior consent, member/link changes, logout, recovery, key custody, upgrades and safe cutover.
- [ ] M4 — provider-neutral registry: reuse existing organization/Flow/deployment configuration and secret-reference ownership. Separate trusted registration from organization selection, pin exact issuer/client, qualified adapter capabilities and registration revision. Support multiple configured providers only with tenant/application-scoped selection and no fallback; console selects registered IDs, not arbitrary URLs.
- [ ] M5 — organization identity lifecycle: authorized audited enrollment, link/unlink/revoke and migration, owner/administrator recovery and reconciliation; no JIT provisioning or email matching.
- [ ] M6 — composable authentication: reuse existing Flow kernel for qualified assurance steps, VC/step-up and approval where supported; distinguish relying-party consumption from provider-side unavoidable issuance/refresh gating. Do not claim unsupported SAML, issuance or remote-key custody.
- [ ] M7 — maintenance reduction: compare shared protocol library coverage, remove duplicate adapters/protocol parsing where possible, preserve dependency pins and regression contracts; review net source/test/lockfile changes.

Detailed source, design tradeoffs, acceptance criteria and checkpoint evidence belong in the existing [provider portability notes](https://github.com/ElevenID/marty-ui/blob/refactor/auth-openidconnect-client/docs/managed-authentication-provider-portability.md). The seven milestones are the plan for this draft, not claims of implemented functionality.

### Implemented source

- Shared discovery-driven OIDC client uses the unmodified `oauth2` crate and Marty Core's canonical signature/issuer/audience/nonce verifier. External endpoints are pinned and validated. Keycloak continues to own its issuer/broker protocol operations.
- The existing application binding selects an exact external issuer/client or managed local/broker path. Auth-only admission/completion RPCs reuse existing Flow instances, immutable definition pins, membership checks and PostgreSQL atomic consumption. External admissions cannot use the Keycloak completion path.
- Auth uses the shared callback and session creation. It admits before redirect, pins state/nonce/issuer, validates signed evidence, resolves the existing member, consumes the same Flow and creates the session once.
- `f56aca3`: Organization-owned explicit issuer/subject links with canonical member/principal pinning, exact scope and revoked-link tombstones. Trusted local `oidc-identity-link` migration command; no public link-registration endpoint.
- `beb7b0f`: Organization's private `ResolveExternalOidcPrincipal` RPC requires Auth workload mutual TLS and service authentication. Auth resolves canonical principal IDs without email/subject fallback.
- `932de8c`: recover the existing Supabase ES256/native AAL2 password/TOTP proof checks, fresh actual event times, atomic native-session claim and bootstrap grant/session revocation. Use the same admitted Flow and session lifecycle; no provider token retention for native-mode sessions. Recheck links before session creation and on session validation.
- `b710c36`: explicit `OIDC_PROVIDER_MODE=managed_external` runtime registration supports Supabase Auth without a Keycloak connection or realm. Requires native proof adapter, exact registered issuer/client, HTTPS Gateway callback, explicit organization/application, secure cookie and remote workload TLS. Existing static companion can submit its native proof to the same Gateway callback. Unconfigured POST remains 405; unmanaged external mode remains rejected.

**Source scope:** this draft includes the separately reviewed timestamp retirement in #2270. The comparison linked above isolates authentication changes. This checkpoint adds qualification fixtures, CI wiring and status documentation; no production protocol implementation or dependency is introduced.

[Provider portability and migration notes](https://github.com/ElevenID/marty-ui/blob/refactor/auth-openidconnect-client/docs/managed-authentication-provider-portability.md)

### Deployment transport checkpoint — December 6

- `22e4c91`: restore typed Helm external provider selection for the managed Supabase ES256/password+TOTP adapter. Keep the immutable provider-selection record, require explicit client authentication, restrict a dedicated client Secret to Auth, omit Keycloak workloads and its Flow bridge token, and reject unsupported/legacy direct-provider settings. The signed image inventory requirement remains unchanged.
- `49623e1`: project the existing external Compose selection into `managed_external`, the public HTTPS Gateway callback and canonical organization/application context. Remove the Keycloak bridge secret while retaining the other Auth/Flow workload TLS and signing inputs. Permit the authenticated environment renderer to render only an explicit supported native selection. Historical provider records remain readable; the signed installer CLI and imported AWS foundation activation remain blocked.

Both deployment transports are source implementations, not a qualified installation. Neither creates the initial canonical member or activates its approved Flow. No production settings have changed.

### Initial administrator source checkpoint — December 6

- [`944a1a3`](https://github.com/ElevenID/marty-ui/commit/944a1a3a0ce37897eb2a3dc60f9b758c416d4cdb): extend the existing local Organization `oidc-identity-link` command with an explicit first-administrator action. It requires the exact installation organization, active seeded administrator placeholder, independent canonical UUID and exact issuer/subject. It locks the organization/membership set, refuses a populated organization or retained OIDC links, preserves existing roles, and atomically commits the principal and link. Exact live retries are read-only; revoked links are not restored.
- Extend the existing real PostgreSQL integration harness with startup placeholder, ordinary registration rejection, initial binding, exact retry, role preservation, conflicting subject and revocation cases. These tests have **not** been executed. No provider account was created and no deployment configuration changed.
- Keep the signed installer activation gate. The existing temporary installer API key is deliberately restricted to KMS registration (`keys:write`); do not expand that key into general Flow administrator authority. Next bind the reviewed bootstrap request and exact approved Flow/issuer/client/version to signed installation evidence, reuse the existing Flow validation, activation and application-binding compare-and-swap path, and qualify initial login and recovery. The local command is not a signed installation workflow or owner-facing link API.
- At that checkpoint GitHub reported `mergeable_state=dirty`. The observed main ref `674a8ae` is 14 commits beyond merge base `f19a044`; 12 modified paths overlap with this PR. Reconcile main before qualification. No current-head pull-request or push Actions runs or combined status checks were returned for `944a1a3`.

### M1 stabilization checkpoint — December 6

- [`6687b83`](https://github.com/ElevenID/marty-ui/commit/6687b832edd9988bffdafd2d5664c604eb0e334e): document the architecture and staged delivery in the repository; make profile mutations and passkey return reuse shared session validation; fence stale writes with a fixed-expiry revocation marker using the existing shared CacheStore. Add focused regression coverage to existing HTTP/cache tests.
- [`b7de733`](https://github.com/ElevenID/marty-ui/commit/b7de7331356a023c50518636c3c7f700dea9c00e): use the existing remote keyless TLS client and server mechanisms for an opt-in Auth-only Organization listener on internal port 19002 in managed external Helm/Compose. Keep server-only port 9002 for existing consumers; preserve the exact Auth certificate identity check, service authentication and existing custody. No new secret, key, microservice, or public Gateway route. Add source configuration and rendering contract assertions.
- [`fd50100`](https://github.com/ElevenID/marty-ui/commit/fd501003d6827255fe4eb24143b11378863dd4c6): require service authentication whenever the private listener is configured, including development configurations; document the planned live binding invalidation policy (reject disabled/replaced bindings; distinguish definitive invalidation from temporary authority outage). Binding revalidation is **not implemented**.
- The dedicated private listener was chosen because the pinned MMF currently supports required client certificates or server-only TLS, not optional verified client certificates. A future shared optional-client-cert transport may remove this additional listener after compatibility qualification; do not weaken identity evidence.
- Source and remote readback checks passed. Rust compilation, rustfmt, actual Helm/Compose rendering, PostgreSQL and real mutual-TLS verification remain unexecuted. No current-head Actions runs were returned for either pull-request or push events. At that checkpoint GitHub reported merge conflicts (`dirty`); see the later reconciliation checkpoint. All external installation admission restrictions remain intact.

### M1 live binding revalidation checkpoint — December 6

- [`a5e3a42`](https://github.com/ElevenID/marty-ui/commit/a5e3a42daaf2523d4cbece2515544f2e171c994b): Auth checks the live approved OIDC binding before session creation and during shared session validation. Private `ValidateBoundOidcAuthentication` requires the existing Auth workload TLS identity and service authentication. Flow uses existing definition/binding locks and validates exact organization, application, definition ID/version, binding revision, client, issuer and definition snapshot. No new persistence, public HTTP route, or separate policy engine.
- Definitive mismatch invalidates the session. Temporary authority errors deny access without deleting it; recovery can resume validation. The check does not repeat one-use admission/consumption, and transaction expiry does not replace session expiry. Credential-login policy remains unchanged.
- Extended the existing Auth and PostgreSQL tests with policy replacement, wrong client/issuer/version, disablement, read-only receipt verification and outage/recovery. Aligned canonical protobuf, private descriptor, service and security contracts, regression probe and portability documentation. Descriptor wire-structure readback preserved unrelated file descriptors; full protoc regeneration and test execution remain outstanding.
- Published atomically on the existing draft branch. Main reconciliation was still outstanding at that checkpoint. Rust compilation, actual PostgreSQL/Redis and workload transport verification remain unexecuted; current-head Actions runs returned 0 pull-request and 0 push results. Installer activation remains blocked until qualification.

### M1 main reconciliation checkpoint — December 6

- [`fbcf6ce`](https://github.com/ElevenID/marty-ui/commit/fbcf6ce56aecb001e7cffa7d3f68927d8d91d9a2): genuine two-parent merge of PR head `a5e3a42` and main `674a8ae`; all 12 overlapping files reconciled. Preserved upstream compiler-cache changes, registered verification, release image pins, and CI; retained OIDC authentication, private transport, and live session-validation contracts.
- Flow applies both independent `0009` migrations explicitly, in order, with separate schema-version markers. Both registered verification and managed OIDC use the same validating PostgreSQL insertion helper rather than parallel implementations.
- Compared the complete base/main/PR/merged trees: all non-overlapping paths preserve the appropriate side's blob and mode, except the intentional one-line registered-verification helper reuse; reviewed conflict resolutions and read back the merge commit and critical files. No unresolved conflict markers observed in checked files.
- GitHub confirms the draft is mergeable, 25 commits ahead and **0 behind main**, with merge base `674a8ae`. This resolves branch reconciliation only. Current-head Actions query returned zero runs; compilation, lint, descriptor regeneration, rendered deployment and real PostgreSQL/Redis/mTLS tests remain unverified. No deployment or installer activation.

### M1 CI remediation checkpoint — December 6

- [Reconciled-head CI run 47681182099](https://github.com/ElevenID/marty-ui/actions/runs/47681182099) on `fbcf6ce` completed with failures. Flow service tests, UI tests, Helm chart, public protocol contract, security scanning, supply-chain and credential-lifecycle browser gate passed. Release-contract tests reported 13,684 passed and two failures.
- [`bbb0585`](https://github.com/ElevenID/marty-ui/commit/bbb0585c7a897ddb077c73e8842a3c7dccfe665a): fix the two compiler errors (missing `ManagedOidcAuthentication` type import and `keyless_incoming` function import), and apply all 74 rustfmt hunks reported for the 23 affected Rust files, matching the original source at each hunk.
- Reconcile the physical-beta exact Flow secret inventory with the managed Keycloak bridge, require its scoped token and add a negative regression case. Render the conformance custody fixture using the beta workload overlay that the actual conformance launcher includes; provide distinct synthetic public workload CA evidence. No validator bypass, broad secret allowance, new dependency or production configuration changes.
- [Current-head CI run 47759050881](https://github.com/ElevenID/marty-ui/actions/runs/47759050881) is in progress; open-source policy passed. The fixes are published and verified by Git readback, but are not yet qualified by a completed new CI run. Installer activation remains blocked. Continue compilation, lint, integration and installed acceptance before advancing the signed-installation gate.

### M1 CI remediation checkpoint — December 7

- [CI run 47759050881](https://github.com/ElevenID/marty-ui/actions/runs/47759050881) completed with five failed lanes; Flow, Helm, UI, security, supply chain, public protocol and credential lifecycle browser gates passed. Managed OIDC PostgreSQL integration passed; release contracts reported 13,686 passing and one failing.
- [`7b2ff5c`](https://github.com/ElevenID/marty-ui/commit/7b2ff5c0f42c62a841444d0c6ee9a44e61cd4168): recognize only the two approved managed Flow HTTPS TLS key references alongside the exact ordinary inventory; extend retained-credential renewal fixtures and verify bridge token/workload CA; assert revoked session deletion while preserving account-switch refusal; supply the nested native issuance fixture inputs and reconcile the provider-neutral error oracle without relaxing exact comparisons. Source inventory checks accepted the shipped graph and refused wrong/missing/duplicate aliases. Full execution is not yet qualified.
- The packaged selfhost loader fails before the database stage with its pending packager record retained. Source audit identified a concrete incompatibility: the pinned Platform validator's exact Flow inventory and file selectors still describe the legacy graph. [ElevenID/platform#104](https://github.com/ElevenID/platform/pull/104) is a separate draft correction for both explicitly reviewed shapes; it is not merged or qualified. The marty-ui Platform pin has not changed. Requalify the actual packaged loader after the dependency correction; do not bypass recovery or widen scopes.
- No new dependency, production configuration, release, or installer activation. M1 remains open; M2/M3 require qualification and signed bootstrap/Flow orchestration.

### M1 dependency and public contract remediation — December 7 (later checkpoint)

- [CI run 47912323050](https://github.com/ElevenID/marty-ui/actions/runs/47912323050) completed with six failing lanes. CodeQL, Flow, UI, service images, Helm, security and public protocol passed. The remaining frozen observation was the profile-save public message; the core route test still used an obsolete eight-route slice. Root-owned optional staging rejected retired global login correctly but the old test expected a different error.
- [`641a5da`](https://github.com/ElevenID/marty-ui/commit/641a5da2af0e954d8787fe53dc81ab324e2e451b): restore the established public profile 503 response while retaining shared validation; classify the exact route subset by paths; exercise retired login and genuinely enabled optional integration refusals in the existing root-owned receipt; apply the two CI rustfmt corrections.
- Address RustSec-2026-0649 and RustSec-2026-0650: raise serde_json workspace minimum and probe pin to 1.0.157; align both lockfiles to the official registry checksum and existing foldhash 0.2.0 dependency. Locked Cargo resolution, supply chain and compilation remain to be verified; no advisory waiver.
- [Platform PR #104](https://github.com/ElevenID/platform/pull/104) passed both lanes of [its CI](https://github.com/ElevenID/platform/actions/runs/47912929888). The consumer draft now pins exact tested Platform revision `f402f74` in the workspace/probe lockfiles, packager, CI and release paths. Imported source trees are unchanged except the selfhost acceptance validator, with test-target metadata also changed. Platform PR remains draft; integrate the maintained dependency before final consumer merge. End-to-end packaged loader acceptance is not yet demonstrated.
- [Current-head CI 47987252163](https://github.com/ElevenID/marty-ui/actions/runs/47987252163) started. No merge, deployment or signed external installation admission. Continue M1 qualification before M2.

### M1 JSON hardening checkpoint — December 7 (late)

- [CI 47987252163](https://github.com/ElevenID/marty-ui/actions/runs/47987252163) passed the frozen Auth/Flow behavior probe, Flow service tests, UI, Helm, public protocol and security scanning. The unsigned installer suite compiled and reported 1,058 passed, one failed, 29 ignored. Its remaining failure is the previously accepted reserved RawValue marker under patched serde_json 1.0.157.
- [`e2489b8`](https://github.com/ElevenID/marty-ui/commit/e2489b8d824ea649b772e0b26673091bbc8ac8ff): explicitly reject the reserved RawValue object key, including escaped spelling, at the existing duplicate-rejection boundary. Retain literal Number-key behavior, ordinary text values, duplicate-key and depth refusal. No dependency downgrade or bypass of upstream hardening. The stricter input contract is deliberate; current-head installer execution remains pending.
- Supply-chain CI stopped before cargo-deny: the approved Chrono maintenance exception expired at 2026-12-08 00:00 UTC. The workspace lock still lists 12 direct consumers (Auth, delegated authority/use, Flow and acceptance, issuance, machine credential source, OID4VP contract, Organization, presentation policy, signing keys, trust profile). Earlier migration #2139 and Core #465 are merged; coordinate the remaining migration separately to avoid expanding this OIDC PR. Keep the expiry policy unchanged; do not treat a transitive dependency or removal of the ignore alone as remediation.
- [Current-head CI 47988469217](https://github.com/ElevenID/marty-ui/actions/runs/47988469217) scheduled. Packaged selfhost acceptance, full locked supply-chain scan and signed bootstrap remain outstanding. No production changes, no merges or activation.

### M1 qualification / separate clock remediation — December 7 (continued)

- [CI 47988469217](https://github.com/ElevenID/marty-ui/actions/runs/47988469217) on `e2489b8` has passed the frozen feature regression probe, Flow, UI, Helm, public protocol and security checks. Supply-chain expiry is still enforced. Rustfmt identified one test-only line wrap; staged exact correction [`f5791c4`](https://github.com/ElevenID/marty-ui/commit/f5791c4112453c1a4185c3d23ea39c17c3b8d5ae) on `fix/managed-auth-m1-json-format`. Do not advance the main draft head until collecting the remaining current-run selfhost/contract/release results: the preceding push cancelled their unfinished lanes.
- Opened separate [clock migration draft #2270](https://github.com/ElevenID/marty-ui/pull/2270) at `0928b51` on main. First source slice replaces the managed OID4VP evidence parser with existing maintained UTC helper and extends the precision/offset regression. Lockfiles updated, CI not yet qualified. The direct Chrono dependency count remains 12 until the shared contract types and their consumers migrate; the expiry gate is unchanged. Coordinate the dependency graph recorded in #2270 instead of expanding this authentication PR.
- No merges, deployments, dependency exceptions or installer activation. Next: collect current CI, integrate the staged formatting correction with any actual remaining fixes, and qualify the independent clock migration.

### Next M1 implementation checkpoint

The packaged Organization private-listener fixture is implemented and qualified by the current service-image job. Successful Auth process startup remains the next slice: use the real Flow downstream stack, Organization/Event Stream, fresh PostgreSQL/Redis, shared native workload identities, and a trusted HTTPS issuer fixture. Current Auth configuration and negative-startup tests do not establish successful startup. M2 signed bootstrap and M3 installed provider journeys remain gated.

Reuse the existing pinned Compose runtime lifecycle and exact-image selection before adding orchestration. First inspect that model's mandatory health dependencies and TLS branches, then bind it to current Auth/Flow images with isolated PostgreSQL/Redis/OpenBao and trusted HTTPS discovery/JWKS. Auth requires authenticated Event Stream health; Flow requires live gRPC peers and reference-service HTTP health, and Credential Template's paired-CA branch adds Revocation Profile. The source review identifies a conservative dependency set, not a qualified minimum. Keep existing nightly candidate, prepared-ZIP, custody and installed-provider gates intact. Require successful normal Auth entrypoint/UID, owned fresh-schema migration, health/version, a real authenticated Auth RPC and application-level Flow/Organization checks; channel creation alone does not qualify them.

### Remaining merge and deployment gates

- [x] Reconcile main and preserve both branches' source changes; integrate the qualified direct Chrono retirement.
- [x] Canonical descriptor regeneration/parity, explicit Organization workload feature, and real PostgreSQL/keyless mutual-TLS lookup contract.
- [x] Actual packaged Organization startup and private Auth-listener qualification, including the normal secret loader, unprivileged runtime user, owned migrations and both real listeners.
- [ ] Fresh current-head CI, including the complete Gateway composition wrapper and hosted native mutual-TLS contract. The preceding `d7fbbb27` baseline passed all six workflows; those results do not qualify this new head. Keep maintained dependency PR integration requirements before final merge.
- [x] Managed external public/confidential Helm rendering and Compose install/restart model qualification at `ffff8055` (renderer inputs unchanged in the follow-up). Signed environment-renderer source support is retained; successful packaged service startup remains separate.
- [x] Local explicit first-administrator canonical member/link source implementation (operator-bootstrap execution/qualification remains separate).
- [ ] Signed installation-bound administrator bootstrap, approved organization Flow activation and binding; signed installer admission, retained generation/renewal and a clean installed Supabase-only browser journey through Gateway. Qualify actual metadata, native password/TOTP, prior consent, recovery and revocation. No live Supabase deployment is claimed.
- [ ] Organization-owner authenticated link administration and audit/reconciliation. The current trusted operator migration command is not an owner-authenticated console API.
- [ ] Broader registry/multi-provider selection, supported assurance adapters and composable authentication graphs. The managed external runtime supports the registered Supabase adapter only; other providers require a qualified adapter.
- [ ] Mandatory issuer-side transaction gating and refresh qualification independent of relying-party login. Supabase issuer-side Marty Flow enforcement and external OpenBao custody are not established.
- [ ] Installed Keycloak compatibility, packaged process startup and safe provider cutover. Prior integrated CI passed existing selfhost and release-contract lanes; these results do not replace the new installed provider acceptance requirements.

### Validation

The refactored Rust target compiled; its endpoint guard and original exact PostgreSQL/OpenBao test passed, with the latter reporting one passed, zero failed and zero ignored. Package formatting and target Clippy with warnings denied passed. Scoped fixture/secret-loader/cleanup/diagnostics checks passed. The corrected packaging path passed 65 targeted helper, credential, full original context-proof and CI selector checks. The exact unchanged pinned repository audit passed with zero findings; the probe also compiled with its real allowlisted child environment and selected the exact bytes already qualified by the native test.

[CI 48449411945](https://github.com/ElevenID/marty-ui/actions/runs/48449411945) rejected the initial build layout before any image runtime; that result is retained. The approved production Dockerfile and original context prohibitions are restored exactly. The [new CI run 48452212355](https://github.com/ElevenID/marty-ui/actions/runs/48452212355) must qualify the replacement. Hosted open-source policy and the full service-image job passed. The exact packaged test executed successfully (one passed, zero failed, zero ignored) and fixture cleanup completed. Selfhost acceptance has passed. The remaining Rust contracts lane must finish before the complete main CI result is known. The checkpoint does not establish successful Auth process startup or a provider browser installation. **Draft, not ready to merge or deploy.** Signed external installer activation remains closed.


</details>

</details>


</details>


</details>
</details>
