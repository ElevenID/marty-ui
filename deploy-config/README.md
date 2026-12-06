# Deployment Config Layout

This directory separates deployment concerns by target environment to reduce accidental cross-domain or cross-stack configuration drift.

## Choose an installation entry point

| Target | Entry point | Configuration inputs |
| --- | --- | --- |
| Signed Linux installer candidate | [Linux tester quickstart](../docs/linux-installer-tester.md) | Private hosting JSON and typed application-settings JSON; managed OpenBao is the default |
| Existing AWS/K3s development node | [Kubernetes development milestone](../docs/kubernetes-first-milestone.md) and [installation configuration](../docs/kubernetes-installation-configuration.md) | Authenticated release values, generated registry-reference values, and one nonsecret installation values file |
| Existing manual Compose deployment | [Self-host production configuration](compose/selfhost-production/README.md) | `.env.selfhost.production.example` copied outside version control, plus external secret files |
| Existing legacy Kubernetes manifests | `scripts/deploy-kubernetes.sh` | The selected reviewed manifest tree; its historical default is `k8s/oracle` |

The AWS/K3s path uses the Helm chart in `deploy/helm/marty`. It does not use the
legacy manifest script. The sample production hostnames below describe the
maintained ElevenID environments; customer installations select their own origin.

See the [complete installation-path map](../docs/installation-paths.md) for
hosting variants, Windows recovery, development tooling and verification limits.
The legacy script's `--help` is available without cluster access. Its explicit
flags override the selected environment file; `status` requires only kubectl
access. The reviewed legacy manifests must already match the namespace and
image-pull Secret selected by those flags. Failed required image updates and
rollouts return nonzero and must be investigated before retrying.

## Structure

- compose/selfhost-production
- compose/tunnel-beta
- catalog/services.json
- catalog/secrets.json
- catalog/license-policies.json
- catalog/artifacts.json
- stacks/*.json
- bundles/*.json

## Rules

- selfhost-production uses elevenidllc.com values.
- tunnel-beta uses beta.elevenidllc.com values.
- tunnel-beta-d11 extends the generic beta development stack with the separately
  branded Northstar Admissions partner. It requires a run-scoped secret file
  created only through the public Gateway.
- Do not reuse one env file across both targets.
- Do not put a separate beta/staging hostname in selfhost production `UI_ADDITIONAL_BASE_URLS`; that makes the secondary hostname use the production Keycloak issuer.
- Keep secrets in external secret directories, not in this repo.
- Do not layer the development-oriented `docker-compose.base.yml` into a production deployment. The former `docker-compose.profile.prod.yml` overlay was retired because it inherited development infrastructure, credentials, and host-published internal ports. Use a canonical production target below.

## Canonical Runtime Files

- Beta tunnel runtime env: .env.tunnel.beta.local
- Beta tunnel make targets: beta-up, beta-public-ui, beta-tunnel-start, beta-check
- Selfhost production runtime env: .env.selfhost.production.local
- Selfhost production make targets: selfhost-prod-up, selfhost-prod-check, selfhost-prod-logs
- Selfhost production compose: docker-compose.selfhost.prod.yml
- Tunnel overlay compose: docker-compose.profile.tunnel.yml
- Current Kubernetes development chart: deploy/helm/marty
- Legacy Kubernetes manifest script: scripts/deploy-kubernetes.sh
- Registry image build/push script: scripts/build-push-registry.sh

## Deployment catalog

The catalog files are the canonical source for deployment metadata that is shared by Make targets, bundle packaging, checks, and future Kubernetes/image release flows.

External providers own their deployment, storage and credentials. See the
[external connector boundary](../docs/architecture/external-connector-boundary.md).
Provider profiles and seed/bootstrap targets are outside the platform catalog.

Useful commands:

- `sh scripts/marty-deploy.sh validate`
- `sh scripts/marty-deploy.sh plan selfhost-production`
- `sh scripts/marty-deploy.sh plan tunnel-beta-d11` for the D-11 external admissions recording stack
- `sh scripts/marty-deploy.sh plan selfhost-beta-tunnel` only when beta intentionally routes into the same self-host production stack
- `sh scripts/marty-deploy.sh plan kubernetes-production`
- `sh scripts/marty-deploy.sh compose-command selfhost-production config`
- `sh scripts/marty-deploy.sh secrets kubernetes-production --field env`

For an operator host without Rust, install the release binary with
`bash scripts/install-marty-deploy.sh <tag> <source-sha> <destination>` and source
the resulting `marty-deploy.lock` before running these commands. The installer
requires `gh`, `jq`, and `cosign`; it checks the annotated tag, exact release
asset list, checksum, Sigstore signature, GitHub provenance, and embedded
source/tag identity. The wrapper verifies the binary digest and embedded
identity on every call. A source checkout uses Cargo when no release binary is
selected.

Registry authentication uses Docker's credential store: run `docker login ghcr.io`
with the operator account and a least-privilege package token, or provide the
existing registry credential inputs to `scripts/build-push-registry.sh`. Keep
tokens outside the checkout. The standalone login wrapper and its absent Make
target are retired.

Local image builds use `scripts/build-push-registry.sh` with the signed operator
binary and the exact API-core version, release URI and digest. The first-party
service image build targets `linux/amd64` and uses the shared Ubuntu 26.04 LTS
Rust image. The default builds and pushes. Use `--build-only` for local images or
`--push-only` to publish existing images. Use an explicit reviewed release tag.

`make package-selfhost-bundle` remains the Rust bundle staging entry point.
The old `selfhost-images-*` Make targets are absent; they do not provide local
artifact, signing or verification commands. Published image signing, SBOMs,
provenance and release manifests belong to the current
[CD workflow](../.github/workflows/cd.yml) and its release checks. A local build
or registry login does not create that release evidence.

Use the templates in this directory as documentation and copy sources for new operators.
