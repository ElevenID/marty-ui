# Package-built application image

This producer builds an application image from the verified portable source
package. The existing combined application release and its selected backend
remain separate contracts. An application publication does not establish
authentication, host deployment or compatibility with the accepted composition.

## Producer identity

| Field | Value |
| --- | --- |
| Repository | `ElevenID/marty-ui`, numeric ID `1140864197` |
| Workflow | `.github/workflows/production-web-release.yml`, explicit `application` mode |
| Ref | Protected `refs/heads/main`, with an exact required source SHA |
| Image | `ghcr.io/elevenid/marty-ui-oss/application` |
| Platform | `linux/amd64` |
| Plan | `marty.application-build-plan/v2` for Bun; original npm v1 remains verifiable |
| Release receipt | `marty.application-release/v2` for Bun; original npm v1 remains verifiable |
| Artifact | `application-release-RUN-ATTEMPT` |

The current repository remains the original source and signing authority.
The image has its own coordinate; the existing customer and combined image
coordinates retain their contracts. This increment does not rename a repository
or change the accepted composition selections.

## Source and image construction

The producer first repeats the full and application-profile fresh-install
rehearsals, exports the source archive, and qualifies an ordinary independent
consumer. All source and package operations use a clean exact checkout.
Their existing validators continue to require the selected tests, locked
dependency identities, actual SDK/WASM, preserved source and completed cleanup.

The build plan binds the source commit/tree, archive and manifest, profile and
consumer reports, pinned Bun package manager and selected Bun lock, route
contract, SDK/WASM and complete
application output inventory. It also binds the original runtime-context
manifest and the production Dockerfile's actual bytes. The producer reuses the
existing Node validators through a fixed reviewed bridge; downloaded evidence
cannot select code for the verifier to execute.

The v2 package plan requires Bun 1.4.4 and a frozen installation. The retained
npm lock remains a separately bound dependency reference and audit input.
Manifest, source rehearsal and consumer evidence must all select the same
manager and lock. Original npm v1 plans, receipts and package evidence keep
their closed validation path; a schema rename cannot promote npm evidence into
Bun qualification. The publisher installs the same pinned Bun version before
source qualification and uses it for the committed browser-tooling install.

`docker/application.Dockerfile` accepts the consumer's existing closed runtime
context. It copies the 88 application outputs, nginx configuration and the two
existing runtime hooks into the pinned nginx base. Dependency installation and
the application build have already completed outside the image recipe. No
second application build occurs during image publication.

The runtime context and its diagnostic recipe stay unchanged. The production
Dockerfile is selected explicitly from the reviewed source and adds labels for
the repository, exact source, production audience, application surface and
original context-manifest digest. It introduces no replacement for the legacy
version/backend-bound `/marty-ui-release.json` endpoint.

## Qualify the exact registry digest

Buildx pushes one candidate by immutable registry digest with build provenance
and an SBOM. The runtime checker then pulls that exact digest. It checks the
registry reference, platform and source/context labels before starting an owned
container on an ephemeral loopback port.

The checker reuses the existing nginx/resource and sandboxed browser checks.
It additionally verifies the complete image output roster and every output
file's bytes after the documented startup-hook transformations. Browser evidence
includes the existing public login and console routes, exact SDK WASM, bounded
unavailable-session Retry and the deliberate WASM-abort recovery control.

Only a real successful `published-digest` check, with its exact browser report
and completed owned container/browser/descendant cleanup, can produce the
release receipt. A local image/config ID cannot replace a registry digest.
The checker retains the external Docker image cache and records that fact; it
removes only containers it owns. Fixture and local-build reports cannot satisfy
the signed-release contract.

After qualification, the workflow attests and signs that same image digest and
the source-bound receipt. The receipt binds the retained package and browser
evidence by byte length and SHA-256. The producer then verifies the original
GitHub-hosted provenance and Sigstore signatures before uploading the successful
release artifact. A failed candidate cannot produce a successful release
artifact. No moving image tag is used for release selection.

## Independent verification

The explicit verifier entry is:

```sh
python3 scripts/application_provenance.py \
  --assets /absolute/private/application-release \
  --source-sha EXACT_ORIGINAL_SOURCE_SHA \
  --gh /absolute/pinned/gh --cosign /absolute/pinned/cosign
```

It validates the receipt and fixed evidence files, verifies their original
subject/image proofs, and checks the evidence again after verification. Exact
repository, numeric repository identity, workflow, ref, source, run and attempt
remain bound to the original producer. Public website and private commerce
producers cannot claim this application image.

The existing `application` verifier continues to consume the original combined
application receipt. Its `web-application-RUN-ATTEMPT` artifact, backend relation
and composition intake remain unchanged. The current composition schema
explicitly rejects the new package image even though its original producer is
recognized for independent application publication.

### Intake an original published artifact

Use the separate intake entry to select one completed original run, attempt and
source. The destination must not already exist; its parent directory must exist.

```sh
python3 scripts/application_release_intake.py \
  --run-id EXACT_ORIGINAL_RUN --run-attempt EXACT_ORIGINAL_ATTEMPT \
  --source-sha EXACT_ORIGINAL_SOURCE_SHA \
  --assets /absolute/private/new-application-release \
  --gh /absolute/pinned/gh --cosign /absolute/pinned/cosign
```

The fixed public producer is `ElevenID/marty-ui`. Only its successful
protected-main `workflow_dispatch` attempt and
`application-release-RUN-ATTEMPT` artifact are eligible. CI candidates, failed
publication diagnostics and the legacy `web-application` artifact cannot replace
that selection. `GH_TOKEN` is the default Actions read credential;
`--github-token-env GITHUB_TOKEN` explicitly selects the other supported variable.
Only the selected token reaches the fixed GitHub Actions GETs. Public image and
receipt verification use the existing independent verifier without private
registry credentials.

Intake checks the original Actions archive's byte length and SHA-256, a closed
14-file roster, per-file and total expansion bounds, ordinary file modes and
consistent ZIP records and CRCs. All files remain inert, including the nested
source archive. The retained build plan must equal the signed receipt's plan;
the full v4 source report must match the hash in the signed v5 profile report.

the full source report must match the hash in the signed profile report.
Original npm v1 receipts select full/profile v4/v5 evidence; Bun v2 receipts
select v6/v7. Intake binds the full and profile reports to the same original
source inventory and verifies the observed Bun version and frozen install.
The full baseline lock is checked against its own `ui/bun.lock` source record;
it is distinct from the selected application lock in the release plan.
The existing application verifier authenticates the receipt, all bound evidence,
and immutable image against the exact original producer. Intake compares every
staged original again before publishing the destination with Linux
`renameat2(RENAME_NOREPLACE)`. A destination created concurrently cannot be
replaced, including an empty directory. Unsupported kernels or filesystems fail
closed; there is no weaker rename fallback. Failures remove the owned staging
directory and do not publish a partial result. This intake is qualified on
Linux; it does not establish Windows support.

This entry preserves all original producer files. It does not change the legacy
application intake or composition contract and does not qualify backend/API
compatibility, OIDC, host promotion or rollback. Its first real acceptance still
requires the actual 14-file signed publication artifact; local inert fixtures
and CI candidate archives cannot establish that acceptance.

## CI and acceptance

CI freezes the application build plan before the existing dependency bootstrap.
It then builds the production recipe and runs the same resource/browser checks
without registry publication or signing authority. Its
`application-image-candidate-RUN-ATTEMPT` artifact preserves the plan, original
runtime manifest, local image-check report and browser report. The established
full/profile/package gates still run.

The first successful protected-main `application` publication must be checked
against its actual original artifact and immutable image before it is recorded
as accepted publication. Composition adoption needs an explicit application
compatibility contract and the remaining authentication/OIDC and isolated-host
promotion, rollback and recovery evidence. Production activation remains a
separate acceptance gate.

## Prepare independent application/backend qualification

Use the `overlay` command with the same arguments as `validate` and an extra
`--output` for a new directory. It reauthenticates the plan and writes
`compose.application.yml` and `overlay-receipt.json` together. The receipt
binds the Compose override to the exact plan, Application image, backend
bundle and backend image lock. Keep the backend archive unchanged. Use the
override as input to the isolated qualification owned by the deployment team.
For a full split rehearsal, also pass `--website-assets` and
`--website-release-sha256` for the reviewed standalone public Website receipt.
The tool checks its original signer and immutable image, requires the same
routing contract as Application, and stages `compose.website.json` and the
`routes/website.conf` include alongside the Application override. Keep the
output directory in place because the Website overlay binds its route mount
to that absolute path. The result remains unqualified and has no installation
or composition authority.

The package application no longer carries the legacy combined release's backend
version. Select the application source and the stable backend source/tag
independently. Preparing that selection is a useful prerequisite to runtime
qualification; it is not a compatibility receipt.

`scripts/application_backend_qualification.py` prepares a private directory with
the fourteen original application files, the ten original stable-backend files,
an additional qualification plan and the fixed observation profile. It
authenticates both original producers through the existing application and
stable-installer verifiers. The
application's retained build plan and full baseline remain bound through the
signed receipt. The backend's inventory, bundle, complete image lock and OpenBao
image retain their original identities.

The backend archive is retained as an inert original. After verifying release
provenance, preparation and validation check the internal ownership manifest,
the embedded image lock, and the Compose and OpenBao image pins against the
signed release. The original plan ID and pending observations are preserved.
Edge readiness, application compatibility and deployment are separate gates.

```sh
python3 scripts/application_backend_qualification.py prepare \
  --application-assets /absolute/private/application-release \
  --application-source-sha EXACT_APPLICATION_SOURCE_SHA \
  --backend-assets /absolute/private/stable-backend \
  --backend-source-sha EXACT_BACKEND_SOURCE_SHA --backend-tag vX.Y.Z \
  --output /absolute/private/new-application-backend-qualification \
  --gh /absolute/pinned/gh --cosign /absolute/pinned/cosign

python3 scripts/application_backend_qualification.py validate \
  --assets /absolute/private/new-application-backend-qualification \
  --plan-id sha256:EXACT_PLAN_ID_RETURNED_BY_PREPARE \
  --application-source-sha EXACT_APPLICATION_SOURCE_SHA \
  --backend-source-sha EXACT_BACKEND_SOURCE_SHA --backend-tag vX.Y.Z \
  --gh /absolute/pinned/gh --cosign /absolute/pinned/cosign
```

Preparation prints the plan's SHA-256 identity. Retain that identity with the
reviewed application and backend selection. Validation consumes the prepared
directory and reauthenticates the retained originals against those independently
supplied selections and the expected plan ID. A self-consistent replacement plan
cannot silently choose a different release, including another signed run or
image built from the same source. The complete file inventory and trusted
observation profile remain bound by byte length and SHA-256. Preparation checks
original input preservation, keeps downloaded files
inert, and publishes only the complete private directory with the existing
Linux atomic no-replace primitive.

The overlay receipt records the expected HTTP observation for
`/marty-web-routes.json` from the authenticated Application image. Compare
both ingress and loopback responses with its status, content type, byte
length and SHA-256 during isolated qualification. New overlay receipts use
schema version 2. Existing plans and retained version 1 receipts keep their
original bytes and identities.

The plan's status remains explicitly `unqualified`. Its required observations
cover the actual production-public runtime, backend/API and identity-provider
behavior. Isolated-host testing remains a separate pending gate. The
application's production startup hook and nginx
configuration do not inherit the customer runtime's settings merely because
the selected backend also supports a customer UI. Website route matching remains
a separate unqualified gate. This tool does not execute the observation profile,
create signatures, produce a composition or change deployed image selections.
The existing combined composition continues to reject the package application.

### Known source-level capability gap

At publisher source `f81bf70f867569db97f73b06dbaef7813e89118b`, the application
requests `GET /v1/auth/provider` from
[`identityProviderApi.js`](https://github.com/ElevenID/marty-ui/blob/f81bf70f867569db97f73b06dbaef7813e89118b/ui/src/services/identityProviderApi.js)
and `POST /v1/auth/passkeys/enroll` from
[`authApi.js`](https://github.com/ElevenID/marty-ui/blob/f81bf70f867569db97f73b06dbaef7813e89118b/ui/src/services/authApi.js).
Both are registered by the auth service at that source. They are absent from
the [accepted backend's auth route declarations](https://github.com/ElevenID/marty-ui/blob/ca58b8bec939f5b26bebecd849edf55b5c4af5ae/rust/services/auth/src/http_service.rs)
at `ca58b8bec939f5b26bebecd849edf55b5c4af5ae` (`v1.1.273`). This source
comparison does not replace a runtime probe, but the current application cannot
inherit a compatibility claim for that backend from `/login` and `/console`
startup alone. The qualification profile requires these capabilities to be
observed explicitly. The accepted backend pin remains unchanged.

The first actual prepared selection still requires the original signed package
application publication and original backend evidence. Local test fixtures do
not establish publication, authenticated runtime success or host acceptance.
