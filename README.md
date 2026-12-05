# Marty UI

<!-- cspell:ignore CBOR usermod prerendering prerendered bunx -->

Marty is a customer-operated credential platform. The console manages
organizations, credential templates, trust and presentation policies. Wallets
and API clients use the public gateway for credential issuance and presentation.

See the [release notes](https://github.com/ElevenID/marty-ui/releases),
[installation paths](docs/installation-paths.md), and
[private security reporting](https://github.com/ElevenID/marty-ui/security).

```mermaid
flowchart LR
    Console[Operator console] --> Gateway[Public gateway]
    Wallet[Wallet or API client] --> Gateway
    Gateway --> Issuance[Credential issuance]
    Gateway --> Flow[Presentation flows]
    Flow --> Verification[Credential verification]
```

## Repository navigation

| Start here | Location |
| --- | --- |
| Documentation and operator guides | [Documentation index](docs/README.md) |
| Console and applicant UI | [ui/](ui/) |
| Canonical Rust backend services | [rust/services/](rust/services/) |
| Remaining Python services and compatibility code | [services/](services/) |
| gRPC definitions and service contracts | [proto/](proto/) · [contracts/](contracts/) |
| Installation and deployment | [Installation paths](docs/installation-paths.md) · [deploy/](deploy/) · [k8s/](k8s/) |
| Tests and developer tools | [tests/](tests/) · [scripts/](scripts/) |
| File-placement conventions and remaining cleanup | [Repository layout](docs/development/repository-layout.md) |

Marty is one customer-operated product with education/workforce credential,
applicant/document-verification, and Travel Trust use cases. The customer or
their selected integrator owns production operation. The current commercial
direction is a bounded annual software license; managed deployment, guaranteed
support response, uptime SLAs, and 24/7 operations are not included. Applicable
orders and component licenses define the released scope and rights.

For custom applications and CLI consumers, see
[machine API authentication](docs/API_MACHINE_AUTHENTICATION.md), including
organization-scoped API keys, credential lifecycle and the current OAuth
limitation.

## 🚀 Quick Start

Choose the [installation path and configuration owner](docs/installation-paths.md)
before starting. The signed Linux candidate, AWS/K3s development chart, manual
Compose operations and retained Windows recovery have different prerequisites.

### Linux installer testing

Start with the [Linux installer tester quickstart](docs/linux-installer-tester.md).
It covers rootless Docker preparation, the download-free `--check-host` check,
an exact signed nightly selected with `--candidate-test TAG`, certificate setup,
browser access, and feedback. No source checkout or organization credentials
are required. Use a disposable Ubuntu 24.04 LTS amd64 host with rootless Docker.
The [reference host profile](docs/compose-installer.md#host-and-toolchain)
specifies the test resources and Docker versions.

Candidate testing preserves diagnostics and does not grant installer admission,
Ready status, or production qualification. Normal `--channel nightly`,
`--channel stable`, and `--version TAG` installation require separate signed
admission and remain held; they are not the current external tester entry point.

See [bootstrap usage and platform support](docs/installer-bootstrap.md) for
requirements and the boundary between the bootstrap and deployment operations.
Use the optional `--hosting-file ABSOLUTE_PATH` for direct VM hosting or an
external proxy, including an explicitly selected Cloudflare Tunnel connector.
Managed OpenBao and private localhost access remain the defaults. See
[hosting configuration and browser trust](docs/installer-hosting.md).
Use `--settings-file ABSOLUTE_PATH` for typed application choices such as
registration, Keycloak email, organization creation and optional integrations;
see the [application settings and credential matrix](docs/installer-application-settings.md).

After the candidate starts, run the guide's `trust-info` and `validate`
commands from the installation directory. Open the HTTPS `origin` reported by
`trust-info` after completing the guide's certificate trust steps. Use
`validate` to check runtime readiness before trying a credential journey.

### Local Development (Recommended)

```bash
# Clone the active service plane
cd ~/workspace
git clone https://github.com/ElevenID/marty-ui.git

# Start the local microservice stack
cd marty-ui
make dev
```

Then, if you want the UI running natively in a separate terminal:

```bash
make run-ui
```

Primary local URLs:

- Gateway: <http://localhost:8000>
- Gateway docs: <http://localhost:8000/docs>
- Keycloak: <http://localhost:8180>
- UI dev server: <http://localhost:5173>

### Production Deployment

The [console-free self-host source profile](docs/SELFHOST_API_ONLY.md) separates
API routing from console startup. Its published installer and artifact
qualification status is documented in that guide.

```bash
# Production deployment is environment-specific.
# For local production-like verification, build the UI and run the backend stack:
cd marty-ui/ui
bun run build
```

📖 **Full setup guide:** [DEVELOPMENT_SETUP.md](DEVELOPMENT_SETUP.md)

---

## Overview

This repository hosts the active `marty-ui` application stack:

- **Gateway** for public and authenticated API routing
- **Auth** and **Organization** services for identity and tenancy
- **Trust Profile**, **Compliance Profile**, **Presentation Policy**, and
  **Deployment Profile** services
- **Applicant**, **Flow**, **Notification**, **Verification**, and
  **Device Registration** services
- **React/Vite UI** for operator workflows and console experiences

## Architecture

```text
┌───────────────┐
│  React / Vite │
└───────┬───────┘
   │
┌───────▼───────┐
│    Gateway    │
└───────┬───────┘
   │
 ┌──────┼─────────────────────────────────────────────┐
 │      │                                             │
▼▼▼    ▼▼▼                                           ▼▼▼
Auth  Organization  Trust/Profile/Policy services  Flow/Applicant/etc.
   │
   ▼
   Postgres / Redis / Keycloak / MailHog
```

Locally, the stack is orchestrated with `docker-compose.base.yml` plus profile overlays.
Provision public workload certificates, the trusted OpenBao CA, scoped token
files, and versioned non-exportable Transit key references before starting the
stack. Signing Keys serves its integration-secret HTTPS endpoint with a remote
TLS signer; Issuance consumes its public CA. Workload TLS
private-key files are unsupported. The beta deployment validates these inputs
with `scripts/ensure-beta-workload-identity.ps1`.

The [external connector boundary](docs/architecture/external-connector-boundary.md)
defines the public Common Gateway as the sole integration point and keeps
canonical identity, ownership, approval and signing in Core.

## Runtime inputs

- **[marty-microservices-framework](https://github.com/ElevenID/marty-microservices-framework)**
  owns the shared Rust crate platform pinned in `rust/Cargo.toml`.
- **[marty-core](https://github.com/ElevenID/marty-core)** owns shared protocol,
  policy, verification, and cryptographic Rust kernels.
- **[marty-credentials](https://github.com/ElevenID/marty-credentials)**
  publishes the issuance service as an immutable OCI image.
- **[marty-common](https://github.com/ElevenID/Marty/tree/main/packages/marty-common)**
  and the `marty-core` Python binding are retained compatibility wheels selected
  by immutable release URI and digest where Python adapters still require them.

The Compose services do not mount sibling source repositories. Release images
are built from pinned Rust revisions and immutable compatibility artifacts; they
do not install a Python MMF package.

## Workflow scope and qualification

Choose one useful workflow and verify its exact release, profile, inputs, and
limitations. These use cases share a product and backlog; they are not three
independently qualified distributions.

| Use case | Evidence required for the selected scope |
| --- | --- |
| Education and workforce credentials | Synthetic issuance, holder delivery, policy-based verification, and applicable rejected/revoked cases |
| Applicant and document verification | Named supported input and demonstrated checks; structural checks, cryptographic authenticity, and holder binding distinguished |
| Travel Trust | Customer-operated trust-material import, provenance, validation, policy, and verification using synthetic or authorized sources |

Travel Trust does not include an ElevenID-operated CA, shared trust network,
redistributed certificate feed, or automatic international acceptance. Confirm
source rights, freshness rules, and customer trust decisions for any real
material.

Repository modules and demo screens describe implementation areas. They do not
establish blanket ISO conformance, certified identity proofing, secure wallet
storage, zero-knowledge proofs, network-free replay protection, or support for
every wallet, transport, and document format. Link each external capability claim
to the specific component/version, test, evidence, and known limitations.

Linux amd64 and API/CLI operation are the initial delivery focus. The
[console-free source composition](docs/SELFHOST_API_ONLY.md) is not yet a
qualified distribution in published self-host bundles or installers. Built-in
[read-only installer validation](docs/installer-bootstrap.md#deployment-validation)
reports the optional credential journey as `SKIP` and retains
`installation_ready: false`. The separately recorded disposable journey result
covers its stated release and workflow; it does not change that validator result
or grant signed installer admission, independent customer acceptance, or
production authorization. Read-only health and metadata checks do not establish
those outcomes either.

Use the exact release's
[disposable qualification runbook](docs/selfhost-disposable-qualification-runbook.md)
to obtain independent installation and workflow evidence. Evaluate with synthetic
data; real-data and production authorization require the applicable customer
operator, security/privacy review, and recovery evidence. Source tests, CI smoke
results, artifact signatures, and commercial payment each establish different
facts and do not substitute for this qualification.

## Detailed local start

### 1. Start backend services

```bash
cd marty-ui
make dev
```

### 2. Start the UI locally

```bash
cd ui
bun install --frozen-lockfile
bun run dev
```

### 3. Open the app

- UI: <http://localhost:5173>
- Gateway: <http://localhost:8000>
- API docs: <http://localhost:8000/docs>

## Local development prerequisites

These prerequisites and commands are for the source-based development stack.
For the published Linux installer, follow the separate
[rootless host setup](docs/linux-installer-tester.md#1-prepare-the-linux-host).

- **Docker Desktop** or Docker Engine with Compose support
- **Node.js 24 and Bun 1.4.4** for native UI development. Bun is the package
  manager; the existing Node-based build scripts and Vitest runner are retained.
- **Sibling Marty repositories** when working in editable local mode

### macOS Installation

```bash
# Install Node.js 24 using your preferred version manager.
# Install Bun 1.4.4 using the versioned installation instructions:
# https://bun.com/docs/installation
node --version
bun --version

# Docker Desktop is recommended on macOS
```

### Ubuntu/Debian Installation

```bash
sudo apt update
sudo apt install docker.io docker-compose-plugin
sudo systemctl start docker
sudo usermod -aG docker $USER
```

Install Node.js 24 and Bun 1.4.4 separately, then verify their versions with
`node --version` and `bun --version`. Use the committed Bun lock for UI installs;
`package-lock.json` remains a dependency audit and historical evidence input.

## Start the development stack

1. **Start the backend stack:**

   ```bash
   make dev
   ```

2. **Start the UI locally (optional but common):**

   ```bash
   cd ui
   bun install --frozen-lockfile
   bun run dev
   ```

3. **Access the local apps:**
   - UI: <http://localhost:5173>
   - Gateway: <http://localhost:8000>
   - Gateway docs: <http://localhost:8000/docs>
   - Keycloak: <http://localhost:8180>

4. **Clean up when done:**

   ```bash
   make down
   ```

## Detailed Usage

### Local stack commands

```bash
# start everything
make dev

# stop everything
make down

# inspect logs
make logs

# backend services only
make services-logs

# infra only
make infra

# restart backend services
make services-restart
```

### Main local endpoints

- Gateway: `http://localhost:8000`
- Gateway docs: `http://localhost:8000/docs`
- Auth docs: `http://localhost:8001/docs`
- Organization docs: `http://localhost:8002/docs`
- Keycloak: `http://localhost:8180`
- MailHog: `http://localhost:9025`

### Active service groups

The current Compose stack centers on the gateway plus backend microservices
such as:

- `auth`
- `organization`
- `trust-profile`
- `credential-template`
- `presentation-policy`
- `deployment-profile`
- `compliance-profile`
- `notification`
- `flow`
- `issuance`
- `verification`
- `event-stream`

## Configuration

### Environment Variables

The local stack supports a number of environment variables via `.env` and
Compose defaults. Common examples include:

- `PUBLIC_API_URL`
- `CORS_ORIGINS`
- `KEYCLOAK_REALM`
- `OIDC_ISSUER_URL_EXTERNAL`
- `POSTGRES_*`
- `REDIS_URL`

### Database Configuration

The default local Postgres container is configured via Compose and is intended
for development use.

- External port: `5433`

### Compose files

- `docker-compose.base.yml` - base stack definition
- `docker-compose.profile.dev.yml` - dev-mode overlay
- `docker-compose.profile.tunnel.yml` - optional public tunnel support
- `docker-compose.profile.obs.yml` - optional observability profile
- `docker-compose.profile.conformance.yml` - project-scoped official
  interoperability isolation

## Development

### Current local development setup

For an isolated worktree feedback loop, use `python scripts/dev/worktree_stack.py up`
from that worktree to start its own PostgreSQL and Redis. The helper derives a
Compose project, network, volumes, and loopback ports from the resolved worktree
path; `config` prints its identity and `ps` shows its containers. Install UI
dependencies in that worktree with `cd ui && bun install --frozen-lockfile`, then run
`python scripts/dev/worktree_stack.py ui` from the repository root for Vite live
reload. The UI points only at this worktree's Gateway port; until a Gateway is
started there, API calls fail rather than reaching another local Marty stack.
Stop Vite with Ctrl+C and use `python scripts/dev/worktree_stack.py down` to
stop this worktree's containers without deleting their database volumes.
`--port-base` can select another eight-port loopback range if the derived range
is occupied. This focused local loop is not a full product installation or
protected CI/release evidence.

Use the microservice stack managed by the Makefile and compose files:

```bash
# backend stack
make dev

# or infra only
make infra

# frontend in another terminal
cd ui
bun install --frozen-lockfile
bun run dev
```

Default local Rust dev and test builds use line-table debug information. For full local-variable
inspection in a debugger, run `cargo build --profile debugging` or
`cargo test --profile debugging` from `rust/`.

Useful helper targets:

```bash
make logs
make status
make services-build
make services-restart
make grpc-health
```

### Customizing Services

#### Adding or updating backend capabilities

New backend features should be implemented in the relevant canonical Rust
service, then surfaced through the native gateway and the UI as needed.

Typical areas:

- `rust/services/trust-profile/`
- `rust/services/presentation-policy/`
- `rust/services/revocation-profile/` (canonical Rust service)
- `rust/services/notification/`
- `rust/services/auth/`
- `rust/services/gateway/`

## Troubleshooting

### Common Issues

1. **Port conflicts:**

   ```bash
   lsof -i :5173
   lsof -i :8000
   lsof -i :8180
   ```

2. **Containers or services not starting:**

   ```bash
   make status
   make logs
   ```

3. **API/gRPC checks:**

   ```bash
   curl http://localhost:8000/health
   make grpc-health
   ```

4. **Database connection issues:**

   ```bash
   docker logs marty-postgres
   docker exec -it marty-postgres psql -U postgres
   ```

### Logs and Monitoring

View service logs:

```bash
# All services
make logs

# Backend services only
make services-logs
```

Monitor resource usage:

```bash
docker stats
```

## Security Considerations

### Production hardening

This repository contains active development infrastructure, but the default
local configuration is still development-oriented. For production use:

1. **Use proper certificates**: Replace self-signed certificates with CA-issued
   ones
2. **Implement authentication**: Add proper API authentication and authorization
3. **Secure database**: Use encrypted connections and strong passwords
4. **Network security**: Implement proper network policies and TLS
5. **Key management**: Use hardware security modules (HSMs) for key storage
6. **Audit logging**: Implement comprehensive audit trails
7. **Update dependencies**: Regularly update all dependencies for security patches

### Known Limitations

- Default compose settings are development-focused
- Some services rely on sibling repository checkouts during editable local development
- Local certificates and identity settings should not be treated as production defaults

## Standards and Compliance

This project works across standards and service domains including:

- **OID4VCI**
- **OpenID4VP**
- **W3C VC Data Model**: Verifiable Credentials specification
- **Trust / policy / revocation profile services** used by the Marty platform

Verify the exact standards version and interoperability profile against release
evidence. This list does not establish certification or regulatory compliance.

## 📋 Future Work - SEO & Analytics

The marketing site infrastructure is complete with prerendering, sitemap, and
structured data. The following action items need to be completed before
production deployment:

### Required Setup

1. **Google Search Console Verification**
   - Visit [Google Search Console](https://search.google.com/search-console)
   - Add property for `https://elevenidllc.com`
   - Uncomment verification meta tag in `ui/index.html` (line 9)
   - Add your verification code from Search Console
   - Deploy and verify ownership

2. **Google Analytics (GA4)**
   - Create GA4 property at [Google Analytics](https://analytics.google.com/)
   - Copy your Measurement ID (format: `G-XXXXXXXXXX`)
   - Add to `.env.production`: `VITE_GA_MEASUREMENT_ID=G-XXXXXXXXXX`
   - See `ui/src/utils/analytics.example.js` for integration code

3. **Analytics Integration**
   - Add analytics hooks to `ui/src/App.jsx` (see example file)
   - Three useEffect hooks needed: init, page tracking, web vitals
   - Test in development with browser console

4. **Deploy & Verify**
   - Build production: `cd ui && bunx vite build`
   - Deploy `dist/` directory to production hosting
   - Submit sitemap in Search Console: `https://elevenidllc.com/sitemap.xml`
   - Verify pages are being indexed (check Index Coverage report)
   - Monitor Core Web Vitals in Search Console

### Documentation

- **Full setup guide**: `ui/SEO_MONITORING_GUIDE.md`
- **Analytics utilities**: `ui/src/utils/analytics.js`
- **Integration examples**: `ui/src/utils/analytics.example.js`
- **Environment config**: `ui/.env.example`

### Current Status

✅ **Complete:**

- 14 pages prerendered with full SEO metadata
- Meta tags, Open Graph, Twitter Cards configured
- JSON-LD structured data for all pages
- robots.txt and sitemap.xml generated
- Core Web Vitals monitoring utilities ready
- Analytics tracking code implemented
- web-vitals package installed

🔲 **Pending:**

- Search Console verification code
- GA4 Measurement ID configuration
- Analytics integration in App.jsx
- Production deployment
- Sitemap submission

## Contributing

To contribute to this project:

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests for new functionality
5. Submit a pull request

### Development Guidelines

- Follow PEP 8 for Python code
- Use TypeScript for new UI components
- Add comprehensive error handling
- Include unit tests for new features
- Update documentation for changes

## License

This project is released under the GNU Affero General Public License v3.0
(AGPL-3.0-only). See the [LICENSE](LICENSE) file for details.

## Resources

- [OID4VCI](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html)
- [OpenID4VP Specification](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html)
- [W3C Verifiable Credentials Data Model](https://www.w3.org/TR/vc-data-model/)

---

For questions or support, create an issue in the repository or contact the
development team.