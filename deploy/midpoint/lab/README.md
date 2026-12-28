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
not upload logs or credentials. Import the three XML files in numerical order
via the native object import UI. They are independently authored synthetic
objects, not a production schema or a security policy.

Confirm the same user has two ordinary organization assignments, remove one
assignment and verify the other survives. Record startup time, service memory
and CPU with Docker stats. This validates structure only: before using any
shared installation, implement and exercise explicit organization-scoped
authorization, including cross-organization negative tests.

Stop with `docker compose down`. Only when the disposable data is no longer
needed, `docker compose down --volumes` removes the two lab volumes. Unset
the password afterward.

midPoint is version-pinned to 4.11.2; PostgreSQL tracks the 17-alpine lab tag.
These are not immutable production release digests. The laboratory uses the
upstream native repository initialization workflow (4.11 requires explicit
schema setup); see [upstream container instructions](https://docs.evolveum.com/midpoint/get-started/install/containers/).
No Marty service, gateway, authentication provider, production Compose file,
or CI workflow is changed by the lab.
