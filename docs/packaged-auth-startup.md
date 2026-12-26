# Packaged Auth startup fixture

The implementation is available in
[`scripts/smoke_auth_image.py`](../scripts/smoke_auth_image.py). It has **not been
executed** against a matching prepared bundle. A [local Linux run](managed-authentication-qualification.md#native-auth-startup-and-binding-enforcement)
started the Auth executable with the registry entrypoint and verified all ten
health components. Auth refused to start with a missing or disabled binding.
The run used locally compiled binaries and a Flow test driver. It leaves
prepared image identity and the full Compose startup sequence unqualified.

The runner uses the exact prepared self-host service images and the existing
OpenBao workload bootstrap. It creates fresh PostgreSQL, Redis and service
containers, establishes an organization-owned application binding, and starts
Auth last. Auth uses its normal packaged UID, secret projection and entrypoint.
Flow, Organization and Event Stream are real services. Flow's additional policy,
credential-template, issuance, signing and reference-catalogue dependencies are
included in the same dependency order.

## What the fixture observes

The fixture records a narrow packaged startup result:

- The selected prepared bundle, source revision and digest-pinned image lock.
- The actual local image IDs, runtime user and startup command inventory.
- Empty application storage before the migration owners run, including a
  live Redis keyspace check across all logical databases.
- The existing full workload identity inventory and private Auth-to-Organization
  listener configuration.
- Organization's seed inspection and explicit fixture administrator identity
  link, followed by Flow's definition creation, activation, binding update and
  exact binding readback.
- Auth's image healthcheck, `/health`, `/ready`, `/version`, runtime UID and owned
  schema. All ten required Auth components must report healthy.
- HTTPS discovery and JWKS requests made during Auth startup, with the issuer CA
  and served document hashes.
- Cleanup of this invocation's containers, named volumes and private bridge.

The synthetic issuer exposes discovery and a real public JWKS only. It refuses
authorization and token requests, and deletes its temporary token-signing key
before serving. Its required registry capability declarations are fixture
configuration; they are not evidence of a completed provider journey. The CA is
mounted into Auth through its ordinary native-root TLS configuration, preserving
certificate and hostname validation. Product workload keys stay in OpenBao.

Every record keeps `signed_bootstrap_qualified`, `installed_journey_qualified`
and `installation_ready` false. A successful invocation reports
`startup_observed`, not a signed installer or login qualification. It does not
exercise Gateway, browser login, callback, token exchange, credential
presentation, human approval, logout, or Keycloak issuer enforcement.

## Preparation

The [disposable image-lock tool](../scripts/build_auth_preview_image_lock.py)
checks the local images needed to prepare an unmerged source revision. Its
inputs are a clean source checkout, the rendered base self-host Compose model
with the bundle override applied, the built role digests, and the independent
image digests. The four roles built from the candidate use a loopback
registry. The selected OpenBao DIDComm image retains its canonical repository.
Every image must already be present on the engine. The tool verifies digest
identity, Linux/amd64 and source revision before it writes a lock for the
Platform packager. A lock alone does not satisfy preparation or installer
authorization. The packaged fixture still requires a verified preparation
receipt and the complete ZIP.

[Preview assembly](../scripts/package_auth_preview.py) runs the pinned Platform
packager against that lock and verifies the ZIP with the existing inventory
checker. It prints the verified image references as a JSON-only record prefixed
with `AUTH_PREVIEW_IMAGE_LOCK`. The lock and role references can be retained from
the producer log and checked against the attested lock and input-file hashes.
It writes an unqualified receipt and a separate
`auth-preview-preparation.json` binding for producer attestation. The binding
covers the ZIP, image lock, preparation receipt and preview inputs for one
source commit and producer run. A trusted producer still needs to attest
those bytes before the fixture can admit them. For an attested preview, pass
`--auth-preview-run-id` with the exact producer run to both staging and
startup. The verifier checks the binding's digest and pins the signer to the
dedicated protected-main workflow and first attempt. Omit the option for
existing release and nightly preparations.

A successful attested startup prints a bounded JSON record prefixed
with `PACKAGED_AUTH_HOSTED_AUDIT`. It includes exact engine and container
identities, the active binding observed through Flow, HTTPS document hashes,
and confirmed retirement of the startup fixture. The hosted workflow separately
records retirement of its OpenBao project and loopback registry.

No workflow calls this runner automatically. Use a fresh private staging
root on Linux/amd64. The [disposable OpenBao procedure](selfhost-disposable-qualification-runbook.md)
requires a **rootful Docker Engine** shared by the non-root preview operator
and the privileged workload TLS helper. The signed rootless installer uses
a separate procedure.

Before downloading a candidate, the non-root operator can run the following
read-only check from the source checkout.

```sh
python3 scripts/smoke_auth_image.py --check-host-only
```

This checks the operator, local Unix socket, engine platform and mode, and
Compose availability. It needs no bundle or private inputs. It prints the
engine ID and Compose version without starting a container or invoking
`sudo`. Compare that ID with `sudo docker info --format '{{.ID}}'` in the
TLS helper's environment before provisioning. Stop if they differ.
Startup repeats the operator check and compares the engine ID before image
inspection and after preview OpenBao verification.

The Python issuer must also be able to bind the new private bridge's gateway
IP in its own network namespace. A Docker socket alone cannot establish
that. Only the actual bridge and issuer startup exercise this requirement.

Before staging private inputs, check the five preparation files and all
distinct locked images on the intended engine. Run this from the matching
checkout with an absolute assets path and the full source commit.

```sh
python3 scripts/smoke_auth_image.py --check-inputs-only \
  --assets-dir /absolute/path/to/prepared-assets \
  --expected-source-sha FULL_40_CHARACTER_SOURCE_COMMIT
```

This mode verifies the receipt, descriptor, ZIP and embedded lock, then
inspects the local Linux/amd64 images including OpenBao DIDComm. It checks
the four core services' OCI revision and packaged `MARTY_UI_SHA`. It does
not pull images, create Docker resources, stage secrets or write startup
evidence. It can inspect images on a rootless daemon independently of host
suitability. Startup repeats the image checks and matches the running
OpenBao image ID against the inspected digest.

For staging, the [preview helper](../scripts/stage_selfhost_disposable_preview.py)
also verifies `SELFHOST-PREVIEW-README.md` and `SHA256SUMS` covering all six
files, and checks the clean source checkout. The five-file image check alone
does not authorize staging. Follow the runbook for the selected producer's
checksums and provenance.

Use the existing [disposable preparation procedure](selfhost-disposable-qualification-runbook.md)
to obtain and stage one exact prepared bundle, start its owned preview OpenBao,
and provision the full self-host workload TLS inventory from the extracted
bundle. The runner consumes these existing outputs:

| Input | Required relationship |
| --- | --- |
| Prepared assets directory | Original ZIP, image lock, preparation transaction, receipt and product descriptor from the same preparation. |
| `private-root/stage.json` | Identifies that preparation, source revision and extracted bundle. |
| `private-root/install/selfhost-prepared` | Exact verified extraction, including its matching image lock. |
| `private-root/openbao.json` and `openbao-state` | Existing owned preview OpenBao from that bundle, healthy at its recorded loopback endpoint. |
| `private-root/secrets` | Fresh disposable application credentials, scoped KMS tokens and the existing public workload certificates. No customer credentials. |
| `private-root/selfhost-tls-kms-roles.json` | Existing bootstrap's verified full role inventory. |
| `private-root/state` | Private application state root. PostgreSQL and Redis directories must be empty; required bind directories must already exist with the bundle's expected permissions. |
| Private Compose environment file | Complete environment for the exact bundle, using that private secret/state root and `https://openbao:8200` for its scoped KMS consumers. |

The Compose environment is a complete reviewed input, not merely
`selfhost-tls-kms.env.fragment`. It still needs the normal organization, callback,
issuer-DID, owner-token, storage and service settings required by the bundle.
Set `BAO_ADDR` and all workload `*_TLS_KMS_ADDR` values to
`https://openbao:8200`. Set `AUTH_APPLICATION_ID=oidc-login`, and use the same canonical organization
UUID for `AUTH_ORGANIZATION_ID` and `MARTY_ORG_ID`. Configure the synthetic public
origin as HTTPS. The runner does not open a public listener or contact that
callback origin.

The environment must also satisfy the existing installer and external-OIDC
Compose layers' render-time inputs, including their installation-directory,
external-provider and helper-image settings. Rendering them does not authorize
installation. Provider registry files, provider credentials, callback selection
and the Auth registry projection are inspected before services start. The
runner replaces the registry and credential input paths with new files under
the private secret root, then selects its metadata-only issuer. It does not
modify the extracted bundle or invoke `marty-deploy external-oidc`.

All locked images must already be present locally. The runner neither builds
nor pulls them. Auth, Flow, Organization and Event Stream must carry the exact
expected source revision in their inspected OCI metadata. Their reported build
revision cannot be established by an environment override. Qualification of
older reused images through separate signed reuse provenance is outside this
fixture's current source-equality contract.

Preparation of OpenBao and workload identities is a prerequisite. The runner
still runs the original database migrations and per-tenant `kms-initialize`
against the fresh application database; preparing workload TLS does not replace
that initialization.

## Explicit invocation

This command is a future runtime operation. It was not run for the source
checkpoint:

```sh
python3 scripts/smoke_auth_image.py \
  --assets-dir /absolute/path/to/prepared-assets \
  --private-root /absolute/path/to/operator-private/new-run \
  --env-file /absolute/path/to/operator-private/new-run/auth-startup.env \
  --expected-source-sha FULL_40_CHARACTER_SOURCE_COMMIT
```

The runner renders only the verified bundle's fixed Compose files, in order:
the prepared base, OpenBao lifecycle, installer, ordinary runtime,
external-OIDC and provider-registry layers. It does not accept an arbitrary
replacement service model or arbitrary initialization commands. The source
render and environment hashes are retained privately. The disposable projection
selects the actual dependency closure, replaces host ports with a private bridge,
restores fresh-install initialization dependencies, and keeps Auth stopped until
its owner binding is active.

The existing owned OpenBao container is temporarily connected to the new
bridge under its normal `openbao` alias. Its original network, state, scoped
tokens and lifecycle stay with the preview that created it. The runner does not
remove that container or claim to qualify a KMS restart. It disconnects its added
network connection when finished.

Organization and Flow operations use the existing owners. Organization's local
`oidc-bootstrap-inspect` and `oidc-identity-link` commands identify and explicitly
link the fresh administrator. Flow then makes the real membership/permission
decision for its ordinary management API. Provider selection comes from Flow's
scoped catalog, including its canonical configuration digest. No active binding
is inserted with SQL, no installer authorization is synthesized, and mutations
are not automatically retried after an ambiguous response.

## Evidence and interruption

The runner creates `private-root/auth-startup-evidence` exclusively. An existing
directory prevents another invocation from overwriting an interrupted attempt.
`started.json` binds the engine, preview OpenBao container, preparation run
and archive, lock and transaction hashes. `configuration.json` records the
planned order. Each numbered `runtime-NN.json` records one observed startup
group with inspected identities and health or successful initializer exit.
PostgreSQL and Redis start together. Auth is last, after Flow binding readback.
The directory also includes the private frozen Compose model, fresh-storage
observation, owner operation records, before/after issuer observations on
success, and cleanup result. The provider inputs live in a separate new private directory
under `secrets`. The runner does not print secrets, Docker diagnostic output or
service logs.

A failure leaves a bounded failure record and any earlier owner receipts.
Cleanup uses inspected container IDs, project ownership labels and the exact
owned bridge. If cleanup cannot establish ownership or encounters unexpected
consumers, it stops and writes `cleanup-required.json`. Preserve that attempt
for inspection. Application state and private evidence remain available even
after the disposable containers and named volumes have been removed. Use a new
staging root for a later attempt; this fixture is not a recovery or replay tool.

Implementation is split into the orchestrator and three focused helpers:

| File | Responsibility |
| --- | --- |
| [`auth_startup_stack.py`](../scripts/auth_startup_stack.py) | Actual dependency closure, prepared image identity, workload/input ownership and configuration inventory. |
| [`auth_startup_owner.py`](../scripts/auth_startup_owner.py) | Existing Organization and Flow owner operations and retained binding evidence. |
| [`auth_startup_issuer.py`](../scripts/auth_startup_issuer.py) | Owned HTTPS discovery/JWKS lifecycle and request observations. |

The next acceptance work remains execution of this fixture, followed by the
protected signed-bootstrap and installed provider/credential journeys described
in the [integration milestone record](managed-authentication-integration.md).
