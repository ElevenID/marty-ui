# Service timestamp migration

> Branch scope: the initial sections record the main-based dependency PR #2270.
> The final section records its integration into the organization-managed
> authentication PR #2253, including that branch's additional OAuth2 dependency.
> PR #2270 has since merged as `aef2b17f`; the current authentication integration
> retains the historical receipts below and is tracked in the
> [production integration record](../managed-authentication-integration.md).

This continues the clock migration in #2139 and the first managed-evidence
parser change in #2270. It is independent of the managed authentication work
in #2253.

## Source changes

The twelve remaining workspace consumers now use the existing pinned
`time = 0.3.55` dependency: Auth, Organization, Trust Profile, Signing Keys,
Issuance, Delegated Authority, Delegated Use, Flow, Presentation Policy,
OID4VP Contract, Machine Credential Source, and Flow Acceptance. The standalone
feature regression probe uses the same timestamp type. Workspace SQLx requests
its `time` integration. PostgreSQL columns and migrations are unchanged.

Shared wire fields and service-owned clocks use `OffsetDateTime`. Existing
UTC serialization helpers preserve zero, three, six, or nine fractional
digits for retained JSON. Former explicit-offset responses continue to use
`+00:00`. Fixed second, millisecond, and microsecond outputs keep their previous
widths. Unix millisecond and microsecond conversions round toward the preceding
unit for times before 1970, with checked integer/range conversion.

Serialized fields, optional fields, tagged enum fields, and direct JSON
construction use explicit timestamp serializers. This preserves string/null
wire representations and canonical digest inputs instead of allowing `time`'s
default representation to select an incompatible shape. Auth's date-only birth
date field remains an ISO calendar-date string.

The pinned Core interfaces still expose some Chrono values. Those exact
boundaries retain typed Core APIs, with inferred outbound conversion through
`SystemTime` and checked seconds/nanoseconds conversion on returned timestamps.
Out-of-range upstream timestamps return the existing domain error. No
compatibility clock wrapper or new external date library is introduced.

## Qualification and remaining dependency work

Locked Cargo metadata (including all workspace features) and both lockfile
package inventories show zero direct workspace Chrono consumers after this
change. This does not establish removal of Chrono from the resolved graph.
The Linux release-target normal/build graph still contains fourteen transitive
parents. Metadata also lists an optional `serde_with` Chrono edge, but its
Chrono feature is not enabled in that graph.

The existing `unmaintained = "workspace"` policy permits retirement once direct
workspace consumers are gone and the full cargo-deny gate passes without this
advisory skip. This change removes only the expired Chrono ignore. It retains
the expiry checker, scanner version and digest, other advisory settings,
licenses, source restrictions, and crate bans. Transitive maintenance work
remains tracked independently:

| Owner | Remaining direct parents of Chrono | Follow-up |
| --- | --- | --- |
| Marty MMF | `mmf-security` | Replace the isolated application-event timestamp formatter, preserving its integer-seconds API and fixed `+00:00` output. |
| Marty Core | `marty-oid4vci`, `marty-verification` | Migrate public timestamp interfaces under Core #26; the boundary constructors from Core #465 are already pinned. |
| Maintained SSI fork | `did-pkh`, `did-tz`, `ssi-data-integrity`, `ssi-data-integrity-suites` | Qualify removal of unused direct declarations in their owner before repinning. |
| Maintained SSI fork and upstream XSD | `ssi-claims-core`, `ssi-data-integrity-core`, `ssi-jwt`, `ssi-vc`, `xsd-types` | Coordinate verification clocks, numeric dates, and XSD timestamp interfaces. |
| Maintained SSI fork / ASN.1 | `simple_asn1 0.5.4` | Qualify the callers' ASN.1 API transition; a lock refresh cannot cross the existing `^0.5.2` requirement. |
| Cedar | `cedar-policy-core` | Preserve supported datetime policy behavior while qualifying an owner dependency update. |

Cargo regenerated both Rust application lockfiles for the timestamp migration.
Full dependency qualification then required `serde_json = 1.0.157`; the workspace,
standalone feature probe, and official-suite validator locks now select that
version. The probe's explicit version pin is updated with its lock. This is the
only package version change, and upstream Git revisions remain unchanged.

The unchanged `scripts/ci/run-cargo-deny.sh` entrypoint passed locally on
December 9, 2026 with the Chrono ignore removed: advisories, bans, licenses,
and sources all passed. The existing expiry-checker regression suite passed
all 21 tests. This result retires the expired exception without a deadline
extension or replacement ignore.

Focused checks compare the production UTC helper with the previous pinned
Chrono implementation across whole seconds, all retained fractional widths,
numeric offsets, negative Unix timestamps, and range boundaries. Existing
service and PostgreSQL suites remain the qualification authority for the
coordinated migration. The feature regression probe must still reproduce its
frozen behavioral observations with both lockfiles resolved by Cargo.

The draft must remain unmerged until locked resolution, formatting, compilation,
affected runtime/contract tests, PostgreSQL behavior, and the original
supply-chain gate are qualified. This source change does not activate an
installation or deploy a service.

## Local qualification checkpoint — December 9, 2026

| Check | Result |
| --- | --- |
| Locked all-features metadata | 49 workspace packages, zero direct Chrono consumers, `serde_json 1.0.157`. |
| Workspace formatting and Clippy | Rust 1.95.0; complete workspace and all targets; warnings treated as errors. Passed. |
| Timestamp runtime contracts | 24 passed, zero failed or ignored. Covers the shared UTC helpers, Auth event serialization, registry date responses, credential renewal, frozen signing times, overflow refusal, and seven managed-evidence contracts. |
| Existing policy tests | 21 expiry tests plus 10 probe/dependency-boundary tests passed. |
| Frozen standalone probe | Locked fetch and frozen/offline Clippy-driver compilation passed. Two executions produced byte-identical output: 120 observations across 40 cases. The existing Python oracle passed. |
| Probe storage budget | 1,786,877,916 bytes used against the unchanged 2,013,265,920-byte target limit. |
| Standalone official-suite validator | Locked compilation and the seven-lane CLI smoke check passed. This standalone package defines no unit tests. |
| Full dependency gate | Advisories, bans, licenses, and sources passed without the Chrono ignore. |

The probe outputs both have SHA-256
`cb114974c71c5f8a6d84dd5947f18e286ff8e59c973cd8c3a9ea280b9a6ea035`.
The earlier UTC compatibility harness additionally compared the production helper
against the previously pinned Chrono formatter across fractional widths,
offsets, and negative epochs; all six harness tests passed.

These local checks do not substitute for PostgreSQL, image, and selfhost CI
qualification on the published candidate. The authentication draft also needs
the migration integrated with its newer OIDC admission and revocation clocks;
those changes are qualified separately from this main-based dependency PR.

## Standalone harness and PostgreSQL follow-up — December 9, 2026

Two standalone manifest generators still selected the removed workspace Chrono
declaration. The external-observation journal and Gateway application-ownership
harnesses now select the exact production `time` declaration and explicitly
include the shared service-contracts crate. Registry/source restrictions and the
production-lock package identity/checksum checks are unchanged. The two
non-Gateway ownership modes generate byte-identical manifests and module inputs.

The corrected journal harness resolved against the production lock and compiled
all 163 tests with warnings denied. All 163 then passed against an isolated,
loopback-only PostgreSQL 16.10 instance: zero failures, ignored tests, or filtered
tests. This includes journal, authority, ingress, lifecycle, materialization,
schema-owner, and restricted-role contracts. The exact journal source, tests,
and generator are identical in the authentication integration.

The generated Gateway harnesses for both branches resolved and compiled their
test binaries offline with their locks preserved. The existing production-lock
identity and checksum checks passed. Their complete runtime wrapper retains the 8 GiB free-space
requirement; that runtime qualification was not claimed in this smaller local
workspace. Fresh CI remains required on the published correction.

Two existing regression expectations also needed their prior JSON string
representation preserved after the timestamp type changed. Flow's fixed
pending-start deadline now has an independent literal UTC-string expectation;
Trust Profile's dynamic issuer-expiry fixture uses the existing UTC formatter.
Both changes are test-only. Production projection, expiry comparisons,
reconciliation requirements, and authority-policy assertions are unchanged.

After these corrections, the complete default Flow library suites passed with
PostgreSQL 16.10 configured: 121 tests on the dependency branch and 129 on the
authentication integration. Each suite retained its existing 26 ignored tests
requiring separate fixtures. All 25 Trust Profile HTTP tests passed on each
branch, with no failures, ignored tests, or filters. Both corrected regression
assertions ran as part of these complete target suites.

## Organization-managed authentication integration — December 9, 2026

The authentication draft now includes the dependency migration and its installer
JSON expectation correction. Ten merge conflicts were resolved while retaining
organization-managed authentication and the removal of retired provisioning
paths. New authentication revocation markers and Flow admission/database clocks
also use the shared timestamp types. The retained OIDC admission record preserves
UTC strings, null values, and the omitted-field default for `consumed_at`.

The combined all-features graph still has zero direct workspace Chrono consumers.
It has fifteen active transitive parents: the fourteen recorded above plus
`oauth2 5.0.0`, introduced by the authentication SDK. That owner dependency does
not change the existing maintenance policy. The full pinned dependency gate
passed without the Chrono exception.

| Combined-branch check | Result |
| --- | --- |
| Formatting and workspace/all-target Clippy | Passed with Rust 1.95.0 and warnings denied. |
| Auth and installer runtime suites | 76 passed, zero failed or ignored, covering application, cache, gRPC, transport, startup, frozen CLI, and installer CLI behavior. |
| OIDC admission completion | Existing Flow test passed with added checks for string/null/omitted timestamps and refusal exactly at expiry. |
| Installer JSON boundary | Five tests passed with `installer-development`, including the corrected expectation for the patched JSON dependency. |
| Existing policy tests | 31 passed. |
| Combined frozen probe | 123 observations over 41 cases, including 28 Auth HTTP-session cases. Locked fetch, frozen/offline Clippy-driver build, both runs, byte comparison, and existing Python assertions all passed. |
| Combined probe storage budget | 1,792,977,108 bytes used against the unchanged 2,013,265,920-byte limit. |

Both combined-probe outputs have SHA-256
`88c81a2e7960b7bc439debb26b8860011a1d9fff7d50eebe780e01a658dab1f1`.
The integration preserves the previously reviewed installer and catalog
corrections, and updates four obsolete installer diagnostic expectations while
retaining argument validation and all refusal checks.

These local checks preceded the hosted baseline recorded below. Earlier CI
runs were allowed to finish before publishing corrections.

The integrated OIDC admission completion/consumption PostgreSQL test subsequently
passed against the isolated PostgreSQL 16.10 instance with the real database
configured. This exercises atomic admission, completion, and single-consumer
transactions, including the retained expiry and binding checks. The test ran
successfully rather than taking its unconfigured-database early return. The
disposable database server was stopped after both database suites completed.

The combined baseline
[`d7fbbb27`](https://github.com/ElevenID/marty-ui/commit/d7fbbb273f82c3f7a6a268b9c80e2476ac5060f1)
subsequently passed all six workflows, including
[CI 48389038750](https://github.com/ElevenID/marty-ui/actions/runs/48389038750)
and [Contracts 148607716822](https://github.com/ElevenID/marty-ui/actions/runs/48389038750/job/148607716822).
This evidence is scoped to that baseline. The later
[packaged Organization checkpoint](../managed-authentication-provider-portability.md#packaged-organization-process-checkpoint)
was rejected by pinned repository-policy checks in
[CI 48449411945](https://github.com/ElevenID/marty-ui/actions/runs/48449411945)
before image runtime. Its revised host-build path awaits hosted qualification;
successful Auth process startup remains a separate M1 gate. Neither draft is
qualified for merge by earlier-commit results alone.
