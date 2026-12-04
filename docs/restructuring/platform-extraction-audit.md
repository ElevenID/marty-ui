# Platform / installer extraction audit

Source inspected: `ElevenID/marty-ui`, default branch `main`, commit `9e098423b5d98bc1bb50147f6cf1412973256144` (inspection snapshot).

## Execution checkpoint

On December 4, 2026, protected Application main was
`46843caff0b32799d2d016c4bb253c61f196ca46` and protected Platform main was
`c0b6ca4cb23a86c1023b21963d88eb4f47cf53a6`. GitHub still reports
`ElevenID/marty-ui` for repository ID `1140864197`. [Historical operator lookup](https://github.com/ElevenID/marty-ui/pull/2193)
now resolves downloads by that ID while verifying the original producer.

| Workstream | Verified source and evidence | Remaining gate and owner |
| --- | --- | --- |
| Platform source and CI | The [standalone bootstrap](https://github.com/ElevenID/platform/pull/2), [resource sampler](https://github.com/ElevenID/platform/pull/3), [clock migration](https://github.com/ElevenID/platform/pull/65), [ownership transfer](https://github.com/ElevenID/platform/pull/66), and [retained successor checks](https://github.com/ElevenID/platform/pull/87) are integrated. [Bootstrap publication](https://github.com/ElevenID/platform/pull/55) and [exact signed-input qualification](https://github.com/ElevenID/platform/pull/56) are on protected main. | [Platform #102](https://github.com/ElevenID/platform/pull/102) integrated protected fixture replay with scoped Application read access. Platform still stages the pinned Application source subset in routine CI. The split owner replays the protected signed fixture from [Application #2228](https://github.com/ElevenID/marty-ui/pull/2228) before replacing that fetch. The Platform administrator owns the read credential. |
| Signed release and acquisition | [Historical acquisition](https://github.com/ElevenID/platform/pull/38) verified the v0.1.4 signed Actions archive from run 46828474255, attempt 1, artifact 15583237133. The archive carries both historical executable subjects. The current [Platform publisher](https://github.com/ElevenID/platform/pull/92) targets Linux amd64. | [Platform v0.1.5](https://github.com/ElevenID/platform/releases/tag/v0.1.5) is an immutable Linux amd64 prerelease built with the historical v1.1.292 input. Its original signatures, provenance and seven public assets verified independently. The release owner supplies the hosted publisher policy credential and selects a compatible independent signed product. The deployment owner binds staged and public observations to that pair. |
| Duplication and product dependency | [Application #2136](https://github.com/ElevenID/marty-ui/pull/2136) adopted six Platform crates. [Packager adoption](https://github.com/ElevenID/marty-ui/pull/2137) removed the duplicate packager, and [website renderer retirement](https://github.com/ElevenID/marty-ui/pull/2163) removed duplicate website tooling. Application still builds its local operator from [verified product bundle inputs](https://github.com/ElevenID/marty-ui/pull/2140). | Source integration owns [bootstrap adoption](https://github.com/ElevenID/marty-ui/pull/2142) and [duplicate bootstrap retirement](https://github.com/ElevenID/marty-ui/pull/2143). Retirement depends on signed stable and nightly consumer evidence and deployment acceptance. |
| Installed lifecycle and rename | The signed v1.1.292 fixture and staged Platform archive establish historical component and acquisition evidence. [Integration harness #536](https://github.com/ElevenID/marty-integration-tests/pull/536) preserves historical signer verification. | The deployment owner qualifies fresh install, upgrade, rollback and recovery on the selected published pair. The application and release owners verify independent application qualification and genuine renamed-producer signing, packages, URLs, and downstream consumers. |

### Protected source and release gates

Application [#2160](https://github.com/ElevenID/marty-ui/pull/2160) included the
Kubernetes realm in the signed bundle inventory. [#2161](https://github.com/ElevenID/marty-ui/pull/2161)
added the requirements catalog. The
[immutable installation-test nightly](https://github.com/ElevenID/marty-ui/releases/tag/v1.1.293-nightly.20261203.47175750489)
binds that catalog to Application source
`6cfb02e21970acf4ade13f7251479adf6cbde5f4` and signing run `47175851885`.
The public release contains 42 assets whose published digests matched the retained
signed archive. The protected Linux selector verified the executable checksum,
certificate, source attestation and embedded build identity from the public
release. The selector staged the executable for verification.

A clean Platform native build from authenticated nightly inputs returned the
same Kubernetes bootstrap contract as the signed catalog. Both required
[Platform checks](https://github.com/ElevenID/platform/actions/runs/47185693112)
passed on the exact qualified source tree, and the protected merge retained
that tree. The hosted suite also qualified the independent Rust workspace,
static operator, CLI, verifier and packager. Parts of the suite still use the
pinned Application fixture subset described below.

The current stable Application release, [v1.1.292](https://github.com/ElevenID/marty-ui/releases/tag/v1.1.292),
carries the historical installer inventory. [Application #2176](https://github.com/ElevenID/marty-ui/pull/2176)
integrated the independent inventory producer at protected commit
`8520a9d89a99cbd68f49d08ceadc39369e91f830`. The
[publication verifier](https://github.com/ElevenID/marty-ui/pull/2177) and
[stable publisher](https://github.com/ElevenID/marty-ui/pull/2179) still govern
the first independent signed self-host product. Stable Platform admission
requires that signed product, a protected workflow
that produces signed staged and published installed reports, and the
[Platform admission proof](https://github.com/ElevenID/platform/pull/81).
[Application #2180](https://github.com/ElevenID/marty-ui/pull/2180) consumes
the complete installed reports when available. The deployment and release
owners qualify and publish that evidence.

The retained Linux operator successor preserves product images and database
schema. [Application issue #1898](https://github.com/ElevenID/marty-ui/issues/1898)
tracks the supported product or schema transition. The deployment owner
qualifies the supported signed predecessor and target, rollback, backup,
recovery, and preserved data and keys on the installed host.

The [split audit PR](https://github.com/ElevenID/marty-ui/pull/2174) records
the pre-rename branch protection, Actions permissions, OIDC subject, and
deployment-environment checks. It also records the GitHub release custody
baseline for 97 published application releases and 2,670 asset records,
and the 16 public GHCR packages associated with the application repository.
Repeat the comparisons by numeric repository ID after the rename and verify
historical download paths. The release owner verifies organization credential
scope, registry publication, and the genuine renamed signer.

### Application integration evidence

The [independent Application web publisher](https://github.com/ElevenID/marty-ui/actions/runs/47273918498)
signed a digest-addressed image from protected source
`46843caff0b32799d2d016c4bb253c61f196ca46`. Its
[original receipt and image proofs](https://github.com/ElevenID/marty-ui/actions/runs/47273918498/artifacts/15812133253)
verified independently. The sandboxed login and Console checks exercised SDK
WASM, and the observed HTTP route marker matched the signed output inventory.
The [offline composition rehearsal](https://github.com/ElevenID/marty-ui/pull/2209)
verified the Application and Website image selections and route mount with the
immutable v1.1.292 backend. The deployment owner still qualifies ingress, identity
flows and rollback on an isolated host.

The [operator bundle integration](https://github.com/ElevenID/marty-ui/pull/2140)
passed its [protected merge-group checks](https://github.com/ElevenID/marty-ui/actions/runs/46917858982).
The release workflows retain the bootstrap source until adoption and the
subsequent consumer checks pass.

The local combined application preview
`ab16fcc066ccb92b0fb662096797ec6dc2bc75b3` restored exports under both repository
names. The independent application consumer passed 434 tests. The production
container and sandboxed Chrome gate passed on both login and console. Each
route retried a real gateway failure and initialized the SDK WASM. Blocking
WASM prevented startup. The
[browser bridge change](https://github.com/ElevenID/marty-ui/pull/2175)
passed 70 local runtime tests, including network cleanup failure, and still
needs protected qualification. The local browser run covers standalone
startup and recovery UI. The deployment owner qualifies the selected
application and backend together with a hosted identity provider.

### Cross-repository cutover checks

- [Organization private-source policy](https://github.com/ElevenID/.github/blob/f1bc934f2b31e7070084aad15afb7744bd43bbeb/.github/actions/open-source-audit/private_forks_policy.py)
  and the [Core helper](https://github.com/ElevenID/marty-core/blob/fb294fe6aa67fdd6b188978005170c060dde3269/.github/scripts/private-forks.py)
  already bind the future application name to retained repository ID 1140864197.
  The application release owner verifies the protected workflows under that name.
- [Integration harness #536](https://github.com/ElevenID/marty-integration-tests/pull/536)
  is on protected main. The official interoperability caller and verifier admit
  both names through ID 1140864197. Existing verifier image coordinates are
  retained. The application release owner verifies the selected image and a
  genuine renamed signer through the official harness.
- The [website migration workflow](https://github.com/ElevenID/website/blob/693c8ae79508bb26c6181a0a2a51ed5f8cae29fb/.github/workflows/migration-qualification.yml)
  resolves the application by ID and checks out historical source
  df6ec6c4bfee803d89c54e9333297f29f378cee3. The website owner verifies that
  acquisition and the pinned asset digests after the name changes.
- The [public self-host guide](https://github.com/ElevenID/marty-docs/blob/3b9c10dbf5e97498f95bd71cbab6fd96038a1417/src/content/docs/guides/self-hosted-deployment.md)
  links Platform ownership and keeps the current application release guides.
  Six mutable documentation links point to four application paths, all present
  on the protected application checkpoint above. The documentation owner
  verifies those URLs across the rename and updates installer guidance after the
  deployment owner accepts the first signed Platform release. The published
  API and Open Badges examples retain their historical source pins.

### Packager and native qualification inputs

[Platform #74](https://github.com/ElevenID/platform/pull/74) qualifies the
native amd64 operator from authenticated immutable application releases and the
Platform-owned frozen catalog. Its packager and two source-assembly Compose
cases share a 301-file subset from the pinned historical application commit,
including the standalone Cloudflare overlay. The source-free Compose case runs
without that subset. The prepared stable and nightly ZIPs contain rendered
Compose. The packager checks also require raw Compose inputs, the bundle
descriptor, catalog declarations, and the source lock. All three Compose cases
passed locally on [the refreshed #78 candidate](https://github.com/ElevenID/platform/pull/78)
with the pinned renderer and synthetic compile inputs. The
[protected Platform candidate](https://github.com/ElevenID/platform/actions/runs/47185693112/job/144536897755)
also passed the hosted packager suite with staged Application inputs.
[Application #2137](https://github.com/ElevenID/marty-ui/pull/2137) now runs
the Platform-owned packager during stable and nightly preparation.

The November 15 snapshot below records repository creation and the original
classification. The current delivery gates are recorded above and in the linked
PRs.

### Repository creation

On November 15, 2026 (America/Denver), the public [`ElevenID/platform`](https://github.com/ElevenID/platform) destination existed with a README-only `main` branch. Its repository ID is `1459541945`; active default-branch ruleset `27350361` and Actions restrictions are recorded in the [restructuring checkpoint](README.md#destination-repository-checkpoint). No required status check is configured yet.

Repository creation and initial branch/Actions policy are complete. Installer source ownership classification, destination CI and release/provenance migration remain pending. Bootstrap CI in a small platform-specific PR, verify its actual check names and results, then add the required status gates. Keep each subsequent installer extraction batch separate from website and Canvas work, and commit/push its validated checkpoint before starting the next batch.

## Architectural responsibility

The new `platform` repository is the customer/operator entry point for obtaining, verifying, installing, configuring, upgrading, diagnosing and recovering an ElevenID product release.

It consumes signed immutable artifacts. It must not become a monorepo for application, backend, protocol, Canvas or private commerce source.

## Current installer and deployment surface

The current monorepo contains a large installer-related implementation. Candidate areas include:

- Installer bootstrap entry point: `install.sh`.
- Installer/self-host docs: `QUICK_START.md`, `SELFHOST_BUNDLE.md`, `SELFHOST_DEPLOYMENT_CHECKLIST.md`, `SELFHOST_OPENBAO.md`, `SELFHOST_PRODUCTION.md`, `ORACLE_DEPLOYMENT.md`, plus installer and hosting documents under `docs/`.
- Deployment catalogs: `deploy-config/catalog/`, `deploy-config/stacks/`, `deploy-config/bundles/`, `deploy-config/schemas/`.
- Installer Compose overlays: `deploy-config/compose/selfhost-installer/`.
- Production deployment definitions: `docker-compose.selfhost*.yml`, `docker-compose.ui-*.yml` and referenced runtime overlays, subject to ownership review.
- Kubernetes packaging: `deploy/helm/`, `deploy/k3s/`, selected `k8s/` manifests.
- OpenBao operator and host integration: selected `openbao/`, `docker/openbao*`, `deploy-config/host/` and bootstrap assets.
- Installer/release scripts: `scripts/installer_*.py`, `scripts/installer-*.sh`, `scripts/verify_installer_provenance.py`, `scripts/installer_channel.py`, `scripts/installer_promote.py`, `scripts/installer_publish_admission.py`, `scripts/product_*.py`, `scripts/release_*.py`, `scripts/package_production_deployment.py`, `scripts/build_selfhost_image_lock.py`, `scripts/prepare_kubernetes_helm_values.py`, and selected self-host/Kubernetes lifecycle helpers.
- Relevant workflows: `.github/workflows/installer-acceptance.yml`, `installer-promote.yml`, `installer-publish-admission.yml`, `installer-publish-channel.yml`, `kubernetes-chart.yml`, `nightly-release.yml`, `prepare-nightly-claim.yml`, `prepare-stack-tag.yml`, `product-authenticated-intake.yml`, `product-packages.yml`, `product-verification.yml`, `publish-stable-candidate.yml`, `release-environment-preflight.yml`, `release-pipeline.yml`, `release-tag-handoff.yml`, `selfhost-prepared-consumer.yml`, `tombstone-stack-release.yml`.
- Relevant tests: installer, self-host, Kubernetes, product package, release transaction, provenance, Windows lifecycle, backup and recovery tests.

The historical `manage-ui.sh` launched a Vite development server in a
detached screen session from a single Mac checkout path. It had no tracked
caller at `07e1c687e9749f5bd8a9441e6459610b5f5f30d5`. The application still
provides its normal Vite development command through `ui/package.json`.
The original wrapper is retained in Git history at that checkpoint.

These are candidate inventories, not a blanket transfer list. The current installer-related path search returns hundreds of files because installer qualification shares test fixtures, runtime service definitions, product packaging and CI. Each path needs explicit ownership and dependency classification.

## Critical separation: installer vs product runtime

The current `deploy-config/catalog/services.json` describes actual runtime service roles, including gateway, auth, organization, credential-template, trust-profile, issuance, applicant, notification, verification, revocation and others. These are product deployment inputs, not service implementation source.

`deploy-config/bundles/selfhost.json` lists deployment bundle assets, including Compose files, OpenBao config, secret templates, Nginx configuration and operator helpers. Some referenced files are product-owned runtime artifacts and some are installer-owned orchestration. Split ownership carefully:

- `platform`: installation UX/CLI, host preflight, deployment orchestration, artifact verification, release catalog, deployment profiles, upgrade/recovery orchestration and platform-owned templates.
- Product/application/service repositories: service images, service implementation, database migrations and service-specific runtime behavior.
- `core` / `protocol`: protocol implementation and normative contracts.
- `subscriptions`: private billing and commerce.
- [`canvas-integration`](https://github.com/ElevenID/canvas-integration): provider-specific source/runtime components in the completed independent source split. Integration uses only the public Common Gateway, with canonical identity and authority retained by Core/platform. Deployment qualification and unsupported adapters remain separate owned TODOs; extraction does not qualify a connector release.
- Shared release contract: versioned service catalog/schema and product release manifest, with a single declared owner and compatibility policy.

Do not copy service source into `platform`. Do not move a deployment file until its owner, consumers and update cadence are known.

## Current bootstrap contract

`install.sh` is a GitHub-hosted bootstrap shim. It verifies and invokes the signed operator rather than embedding the complete installer. It currently documents Linux amd64, regular non-root user, no-new-privileges and an already-running rootless Docker daemon. Managed OpenBao is default; optional foundation/external OIDC and typed application settings are explicit inputs.

The new `platform` repository must preserve this trust chain and rootless behavior. Its bootstrap must fetch the operator from the `platform` release, verify exact source-bound signatures/provenance before execution, and verify remaining payloads before provisioning. It must not silently fall back to unverified source or moving tags.

## CI/CD migration risks

Many current workflows are scoped to `github.repository == 'ElevenID/marty-ui'` and use its repository identity, environment secrets, artifact names and release tags. Moving them requires:

- New repository identity and protected environments.
- Recreated secrets/variables through an administrator, without copying secret values into files.
- New OIDC/Sigstore workflow identities and attestation policies.
- Explicit permissions for cross-repository artifact reads and dispatches.
- Updated workflow repository guards and source lineage checks.
- Updated release tags, artifact coordinates and documentation.
- Separate ownership for app/backend builds versus installer/package verification.
- Retained audit evidence and old release verification during transition.

Do not assume that moving a workflow YAML file alone transfers its environment secrets or trust.

## Tests and evidence

The current repository has extensive installer/self-host/Kubernetes test coverage. Candidate test families include `tests/test_installer_*.py`, `tests/test_selfhost_*.py`, `tests/test_kubernetes_*.py`, `tests/test_product_*.py`, `tests/test_release_*.py`, `tests/test_verify_installer_provenance.py`, `tests/test_windows_*.py`, plus fixtures and Node-based acceptance tests.

The migration must preserve test ownership and test data provenance. Tests that need live product services should consume published test images or controlled fixtures, not pull application source into the installer repository.

## Acceptance gates

1. Clean checkout of `platform` can build/test the installer and deployment tooling without `marty-ui`.
2. Bootstrap verifies signed installer/operator before execution.
3. Release catalog selects exact immutable compatible components.
4. Rootless Docker, no-new-privileges and managed OpenBao contracts remain intact.
5. Compose and Kubernetes render from platform-owned deployment inputs and versioned product contracts.
6. External OIDC, origin/TLS, diagnostics and automatic-stop safeguards remain qualified.
7. Upgrade, rollback, backup and recovery pass on disposable installations.
8. Fresh install and upgrade tests do not mutate existing production data.
9. Cross-repository provenance validates original producer repository, workflow, commit, run and attempt.
10. Production migration occurs only after separate explicit qualification and cutover approval.

This inventory records the initial classification. The execution checkpoint tracks integrated batches and remaining gates.

## Kubernetes chart asset boundary

The signed application nightly for source `07e1c687e9749f5bd8a9441e6459610b5f5f30d5`
carries byte-identical copies of 29 chart theme files, the three Keycloak
scripts, and the Postgres initialization script in its installer bundle. The
bundle's Compose realm differs from the chart realm in `clients`,
`displayName`, `displayNameHtml`, `sslRequired`, and `users`.

The application maintains the Kubernetes realm at
`config/keycloak-kubernetes/11id-realm.json`. Its service-account record has
no stored credential. The API client uses an environment placeholder. The
standalone chart consumes a generated copy, and the installer bundle manifest
includes the canonical file. Platform chart packaging can adopt the exact
signed member once the application bundle qualifies.
