# Dependency maintenance exception history

## December 9, 2026 retirement candidate

The [service timestamp migration](https://github.com/ElevenID/marty-ui/pull/2270)
removes the remaining twelve direct workspace Chrono consumers and switches
SQLx to its existing `time` integration. The all-features release graph has no
direct workspace Chrono dependency. Fourteen active transitive parents remain
tracked in [the migration record](rust-migrations/service-timestamp-retirement.md).

The candidate removes only the expired Chrono ignore. The unchanged pinned
cargo-deny entrypoint passed locally on December 9 after updating `serde_json`
to 1.0.157 in the three maintained lockfiles. Advisory, ban, license, and source
checks all passed. The expiry checker and its 21 passing regression tests remain
in place, and no deadline is extended. Required source and CI qualification
still govern merging this draft migration.

## Historical temporary exception

RUSTSEC-2026-0543 identifies `chrono` as unmaintained, affects every version,
and provides no patched version. It is an informational maintenance advisory,
not a reported vulnerability. The approved exception is limited to this ID.
All other advisory settings, vulnerability checks, license checks, source
restrictions and crate bans remain in effect.

The previous exception expired at **2026-12-01 00:00 UTC**. The repository
owner approved a seven-day extension to unblock signed deployment recovery
while [the Chrono migration](https://github.com/ElevenID/marty-ui/pull/2139)
continues. The extension expires at **2026-12-08 00:00 UTC** and applies only
to RUSTSEC-2026-0543.

The ordinary cargo-deny
entrypoint checks that deadline before downloading or invoking its unchanged,
digest-pinned tool. While this ID remains ignored, checks fail from the deadline
onward. The checker has no command-line or environment clock override. Removing
the ignore permits the ordinary audit to continue; expiry is not remediation.

The Marty platform maintainers own the migration before this deadline. Replace
the workspace's `chrono` consumers and SQLx integration, coordinate compatible
versions of pinned upstream dependencies, and verify timestamp serialization,
UTC/offset behavior and PostgreSQL timestamp compatibility. Remove this exception
after qualification. The temporary exception does not claim that migration is
complete or that the dependency is maintained. Changing the deadline requires
another reviewed policy decision through the normal protected source workflow.

Sources: [RustSec advisory](https://github.com/RustSec/advisory-db/blob/main/crates/chrono/RUSTSEC-2026-0543.md)
and [upstream maintenance announcement](https://github.com/chronotope/chrono/issues/1768).

## Chrono migration and exception retirement

The release gate uses cargo-deny 0.20.2 with `unmaintained = "workspace"`
and the full feature set. This policy fails a maintenance advisory when a
workspace crate directly depends on the affected crate. Transitive paths
still need maintenance tracking and remain subject to the other configured
advisory checks. A transitive chrono entry in Cargo.lock alone can coexist
with retirement of this maintenance exception. [Pinned scanner configuration](https://github.com/EmbarkStudios/cargo-deny/blob/0.20.2/docs/src/checks/advisories/cfg.md#the-unmaintained-field-optional)

The pre-migration workspace lock lists 33 direct package consumers. Migrate
the wire-format and in-memory consumers with their existing contracts first.
For PostgreSQL consumers, preserve the column types, UTC behavior, precision
and API serialization when changing Rust types and the SQLx feature. Review
cross-crate interfaces shared with Marty Core and MMF before switching their
callers. Keep the feature-regression lock synchronized with the types and
features actually used by its separately frozen graph.

Before retiring the exception, confirm no workspace package directly depends
on chrono in the all-features release graph, then run the existing full
cargo-deny gate with the advisory skip removed. Record transitive parents as
follow-up dependencies where they remain. This migration leaves the expiry
enforcement in place while direct dependencies remain.

## Retired frontend development risk disposition

On November 19, 2026, the source review for
[UI #2001](https://github.com/ElevenID/marty-ui/pull/2001) rechecked the
[primary GitHub advisory](https://github.com/advisories/GHSA-fc5q-39xc-vjpf).
GitHub marks GHSA-fc5q-39xc-vjpf withdrawn on November 18 and updated on
November 19, with the stated reason that it is not a security issue.
The temporary picomatch acceptance introduced in
[UI #1987](https://github.com/ElevenID/marty-ui/pull/1987) is retired.
This records an advisory withdrawal; it does not establish a patched package
version, bundle absence or general non-exploitability.

The review confirmed actual clean scanner results before removing admission:

- The [Security Scanning job](https://github.com/ElevenID/marty-ui/actions/runs/44575464897/job/135741771895)
  ran both real scanners successfully on November 19. Its PR source was
  `89bd5c6712f6739f5c1196b66d3de13980c00618`, checked out through integration
  commit `1fd80fcaffb9fc65fd1216974288eddba8c9bfa9`. The audit explicitly
  reported success without using the temporary disposition.
- Fresh local scans on the same candidate used Bun `1.4.4+38afee6c8` and the
  same scanner commands shown below. Both exited zero; Bun returned `{}`
  and npm returned an empty vulnerability map with every severity count zero.
  The raw JSON SHA-256 values were
  `ca3d163bab055381827226140568f3bef7eaac187cebd76878e0b63e9e442356`
  for Bun and `c9a500aa694ae53fd484f38ec7ecf58c3036df89e88fd9dc13f39347f07a0f09`
  for npm. The policy retirement changes no dependency versions or lockfiles.

The entrypoint still runs these exact scopes:

```sh
bun audit --json --ignore GHSA-vfj7-8cjw-p6xm
npm audit --json --omit=optional --package-lock-only --audit-level=low
```

Every returned finding now fails, including the historical picomatch fixture
reports. The obsolete source-hash and expiry acceptance path is removed, so a
source change cannot inherit or renew that acceptance. There is no new ignore,
source-hash approval or deadline extension. The existing optional-prerenderer
braces ignore remains unchanged; npm continues to include nonoptional development
dependencies at its existing low threshold.

Duplicate JSON fields, malformed or incomplete reports, inconsistent vulnerability
counts, scanner errors and inconsistent exit statuses refuse admission. Both
scanner processes retain their timeout and noninteractive execution. The CLI
accepts no arguments and does not echo untrusted scanner documents. Regression
tests preserve these refusals and reject both historical advisory reports.
