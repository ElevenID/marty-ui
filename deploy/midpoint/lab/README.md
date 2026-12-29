# Disposable midPoint lifecycle lab

This is an isolated manual experiment, **not** an installed Marty deployment.
Use only synthetic identities on a disposable local Docker host. No paid runner
or cloud resource is needed. PostgreSQL is private to this Compose project;
the console binds only to loopback on port 18080. Never tunnel it publicly.
The initial administrator credential and database password are lab secrets,
not production identities or OpenBao credentials.

From this directory on a host with Docker Compose v2 and sufficient RAM:

```sh
export MIDPOINT_LAB_DB_PASSWORD="$(openssl rand -hex 32)"
docker compose config --quiet
docker compose up -d repository
docker compose --profile initialize run --rm initialize
# Run only once against fresh, empty lab volumes. Stop on any error.
docker compose up -d midpoint
docker compose ps
```

Keep the same generated password for the lifetime of the lab volumes. The
environment variable is visible to the local Docker operator; do not put real
secrets here. For a clean restart of existing volumes, omit the initialize
command. For a partially failed initialization, inspect privately and use fresh
disposable storage rather than rerunning schema creation on unknown state.

Open http://127.0.0.1:18080/midpoint/ after startup. Retrieve the randomly
generated administrator initial password from the private container logs
(search for "Administrator initial password"), change it immediately, and do
not upload logs or credentials. Import the eight XML files in numerical order
via the native object import UI. They are independently authored synthetic
objects, not a production schema or a security policy.

Confirm the same user has two ordinary organization assignments. Before removing
either link, qualify the read-only REST role candidates:

- The reviewer manages Academy only. It can get a shared person's name, but
  cannot read their assignments, other organization references, credentials,
  or the Workforce-only user. It has no REST mutation or proxy authorization.
- The separate technical observer manages both synthetic organizations. It
  can observe effective organization references and resolve the two orgs;
  this global visibility is never delegated to a tenant administrator.
- Set distinct temporary passwords for the two test accounts in the native
  admin console. Do not grant additional roles or reuse administrator
  credentials to make the checks pass. Ensure any automatic role assignments
  are included in the qualification.
- Run `python3 check-governance.py` and enter the two passwords when prompted.
  The script is loopback-only and attempts denied changes to the synthetic
  shared user's name. If a write unexpectedly succeeds, stop and discard
  the lab. A 401, redirect, or server error is not an authorization pass.

Then remove one assignment as the lab administrator and verify the other
survives. Restore the original assignments before rerunning the smoke test.
These are REST read-role candidates only, not admitted UI or write roles.
 Record startup time, service memory
and CPU with Docker stats. This does not qualify tenant console login, search, assignment writes, or the
Marty revocation fence. Do not use these roles in a shared deployment.

Stop with `docker compose down`. Only when the disposable data is no longer
needed, `docker compose down --volumes` removes the two lab volumes. Unset
the password afterward.

midPoint is version-pinned to 4.11.2; PostgreSQL tracks the 17-alpine lab tag.
These are not immutable production release digests. The laboratory uses the
upstream native repository initialization workflow (4.11 requires explicit
schema setup); see [upstream container instructions](https://docs.evolveum.com/midpoint/get-started/install/containers/).
No Marty service, gateway, authentication provider, production Compose file
is changed by the lab.


Reference: [4.11 authorization configuration](https://docs.evolveum.com/midpoint/reference/support-4.11/security/authorization/configuration/),
[org relation selectors](https://docs.evolveum.com/midpoint/reference/master/security/authorization/configuration/selectors/orgRelation/),
[REST service authorizations](https://docs.evolveum.com/midpoint/reference/master/security/authorization/service/).

### Conditional assignment-write qualification

After passing the read-only governance check and restoring the **fresh synthetic**
fixture, run `python3 check-governance.py --qualify-conditional-revoke`.
This explicitly modifies the disposable shared user's description and, only
if the stale-token probe succeeds, removes its Academy assignment. The script
will refuse to write if no strong ETag is supplied. A stale token that is not
rejected, changed scope, or unexpected response fails qualification; discard
that lab rather than retrying the mutation. The Workforce assignment must
survive. Use the lab administrator only for the synthetic test; this is not
an admitted write credential, concurrency proof, or production dispatcher.
Recreate the disposable fixture before any further governance qualification.

### Automated disposable qualification

Run `bash run-qualification.sh` on a Docker Compose v2 host with free port
18080 and at least 8 GiB RAM. The runner creates a new, uniquely named
Compose project with generated lab-only credentials, imports the same eight
fixtures via REST, and reuses the scoped governance and conditional-write
checks. It removes its own volumes on exit; it does not reuse or reset a
manual lab. Initialization output and responses are not published. A failed
check is a qualification blocker, not permission to bypass it.

The independent, path-filtered `midPoint Live Lab` GitHub Actions workflow
runs on a standard public-repository runner for same-repository PRs. It is
not a replacement for normal CI or evidence of production readiness. The
elapsed authenticated startup check measures startup, not full installation
or steady-state latency.

### Native approval qualification

The automated runner also imports six independent synthetic approval fixtures
and installs one lab-only global policy matching a specific synthetic person
and organization. It verifies pending removal, denial of an unrelated reviewer
and of direct assignment writes by the gate identity, then native rejection and
approval with the unrelated membership preserved. The approved decision is a
synthetic checkpoint, not a Marty acknowledgement. The subsequent stock REST
CAS probe remains intentionally fail-closed. Do not import the policy or gate
credential into production. See the architecture checkpoint for live evidence
and remaining scope, bypass, correlation and recovery qualifications.

The requester is a separate native manager account. The role separates
request-phase subject/target restrictions from execution-only assignment
modification. The test rejects mixed and raw-mode unauthorized mutations,
checks the exact native case delta, and verifies actual membership state
after both decisions. The broad execution-phase candidate is lab-only;
no runtime Marty fence acknowledgement or production case dispatch exists.

### Native console qualification

For the automated qualification, install Playwright 1.51.0 in a disposable
Python virtual environment and set MIDPOINT_LAB_PYTHON to its Python executable.
Use locally installed Chrome or Chromium. The automated public runner does
this before starting the disposable Compose project.

The five console fixtures are lab-only. A distinct Academy manager receives
native list/read authorization, not membership or role write privileges.
The probe checks permitted direct REST reads, denial of Workforce-only users
and roles, and denial of synthetic mutations. It then signs in to the stock
GUI with the same account and verifies native Users and Roles lists. The
browser may only contact the disposable loopback origin. No GUI artifacts or
credentials are published. Passing this test would establish a read-only
console baseline, not admission of production tenant administrators.
