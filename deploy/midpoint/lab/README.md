# Disposable midPoint lifecycle lab

This lab runs an isolated midPoint instance without installing Marty.
Use only synthetic identities on a disposable local Docker host. No paid runner
or cloud resource is needed. PostgreSQL is private to this Compose project.
the console binds only to loopback on port 18080. Never tunnel it publicly.
Use disposable credentials for the administrator and database.

## Manual read-only check

Start from this directory on a Docker Compose v2 host.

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
environment variable is visible to the local Docker operator. Do not put real
secrets here. For a clean restart of existing volumes, omit the initialize
command. For a partially failed initialization, inspect privately and use fresh
disposable storage rather than rerunning schema creation on unknown state.

Open http://127.0.0.1:18080/midpoint/ after startup. Retrieve the randomly
generated administrator initial password from the private container logs
(search for "Administrator initial password"), change it immediately, and do
not upload logs or credentials. Import the nine XML files in numerical order
via the native object import UI. Use only the synthetic objects in `fixtures/`.

Confirm the same user has two ordinary organization assignments. Before removing
either link, check the read-only REST roles.

- The reviewer manages Academy only. It can get a shared person's name, but
  cannot read their assignments, other organization references, credentials,
  or the Workforce-only user. It has no REST mutation or proxy authorization.
- The separate technical observer manages both synthetic organizations. It
  can observe effective organization references and resolve the two orgs.
  This global visibility is never delegated to a tenant administrator.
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
The manual check covers REST visibility only. Stop the lab with
 `docker compose down`.
Use `docker compose down --volumes` only to discard this lab's data and
unset `MIDPOINT_LAB_DB_PASSWORD` when finished.

## Automated disposable qualification

Use a Docker Compose v2 host with at least 8 GiB RAM, a free loopback port
18080, OpenSSL, Python 3 and local Chrome or Chromium. From this directory
run the following in a disposable Python environment.

```sh
python3 -m pip install playwright==1.51.0
export MIDPOINT_LAB_PYTHON="$(command -v python3)"
bash run-qualification.sh
```

The runner creates a unique Compose project with fresh credentials and
removes its own volumes on exit. It imports nine base fixtures, thirteen
[reusable governance objects](../governance/), eight approval fixtures
and seven console fixtures. It binds the reader, reviewer, editor and bootstrap roles to Academy
only in the lab. Never import the lab policy or grant its
execution privileges to a deployed account.

- The reviewer sees only allowed fields of shared people. The technical
  observer verifies organization links, role ownership and assignments.
- A separate Academy manager signs in to the stock GUI. Users, Roles
  and the Marty agents collection must show Academy entries and exclude
  Workforce-only entries. Match the Academy registration UUID in the same
  service row and exclude the Workforce UUID. Verify native service ownership
  and deny changes to the identifier under both temporary grants.
  The collection requires `servicesView`. The data scope is enforced by
  the model independently of menu visibility.
- A temporary manager grant selects one Academy agent. A separate native
  service owner rejects and then approves the proposed display name and
  description. Recheck both fields after each decision. A fresh GUI
  session checks that both fields are editable. The lab tests
  same-tenant and other-tenant exclusions, protected fields, membership and
  loss of edit rights after revocation. No request goes to a Marty instance.
- After removing profile editing, temporarily assign the separate service
  lifecycle fixture. It covers a single synthetic service under the direct
  manager. The manager requests administrative disablement and then archival.
  For each operation the service owner first rejects and then approves.
  Verify the exact fields held for review, unchanged pending values, final
  effective status, original assignments, opposite-decision replay and
  revocation of the temporary role. Only the execution phase can finish
  the lifecycle change on that exact service after its assignments become
  inactive. Request authorization still requires the direct manager,
  organization, archetype and service OID. The fixture grants access to fields,
  including changes in the reverse direction. Keep it out of real tenants.
- A new applicant registers through the stock form. The runner follows
  one native confirmation link from redirected mail in a fresh browser.
  The account must be disabled before confirmation and enabled after it.
  Neither step may grant an organization, assignment or effective role.
  The runner separately grants the test request permission and a Workforce
  membership for the original cross-tenant case.
- The applicant can discover only the governed organization and update
  their own language preference. The native Request access wizard defaults
  to organizations, the current person and the ordinary membership relation.
  The lab checks the catalog after revocation and exercises decisions via
  native REST.
  Its single first-order inducement gives ordinary members
  a default role. A separate requester submits the removal. The observer
  checks the default becomes effective on admission and disappears on
  removal without adding a direct role assignment. Workforce stays intact.
- A manager invites a different existing user. The native approval work item
  belongs to that invitee. Neither the manager nor the ordinary reviewer can
  accept it. Rejection leaves access unchanged. Acceptance adds membership
  and its default role while preserving the existing Workforce assignment.
  The native notifier redirects mail into the disposable container. Only
  the count for the synthetic recipient is checked. No external SMTP server
  receives mail. A scoped native recomputation then replaces the invitee's
  default role without modifying any direct assignment.
- With Compliance Profile Reader removed, the requester grants and removes
  the dedicated Academy bootstrap role under native approval. Verify the
  exact direct grant and read-only observer scope. The reader menu must
  stay absent throughout. The Organization HTTP contract exercises the
  matching owner, database transaction and retries with synthetic REST data.
- A manager requests removal of the Academy Compliance reader. The
  member then requests Compliance, Trust and Credential Template reading separately. The approver
  rejects the initial REST submission for each. The member selects the
  exact role in the stock wizard and submits a second request for review.
  The catalog lists exactly the three approved readers. Managers cannot
  grant them and a nonmember cannot request them. The reusable policy
  selects an independent approver. Test-only REST transport is separate.
- Deny self-assignment of the editor and all three reviewers. A manager
  separately nominates the same member for Credential Template Editor,
  Presentation Policy Reviewer, Deployment Profile Reviewer and Agent
  Inventory Reviewer. For each,
  test rejection and approval, confirm the extra menu, then withdraw
  the duty before nominating the next one. Preserve all three readers.
  Withdraw Template Reader and Trust while retaining Compliance. Check unrelated assignments
  and their identifiers across rejection, approval and opposite-decision
  replay. Check each fresh browser session for the exact menu set and
  intercept navigation to the fixed inert destination. The browser can
  reach loopback only. Gateway authorization is tested separately.
- After manual withdrawal, nominate the editor again with a 90-second
  expiry. Only this subject and target permit a manager-supplied end time.
  Refuse an activation override. Verify the exact end time on the pending
  case and the scoped observer read. Wait for the deadline and recompute
  the one person in midPoint. Require the effective editor link and menu
  to disappear while preserving assignment IDs and Compliance reading.

The path-filtered `midPoint Live Lab` workflow also applies the Organization
schema and midPoint migrations twice to a fresh PostgreSQL cluster. This
checks repeatability. The Rust integration tests exercise the actual Marty
membership and permission logic separately.

The lab pins midPoint 4.11.2 and uses the PostgreSQL 17-alpine tag. See
[upstream container instructions](https://docs.evolveum.com/midpoint/get-started/install/containers/)
and the [migration status and rollout gates](../../../docs/architecture/midpoint-integration.md).
