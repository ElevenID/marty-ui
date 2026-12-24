# GitHub automation and releases

Marty Application uses standard GitHub-hosted runners. Routine application tests and release builds run on Ubuntu 26.04 LTS for Linux AMD64. Fork pull requests use a read-only token with access limited to public inputs.

## Pull requests

[Application CI](../../.github/workflows/ci.yml) selects tests and builds from changed inputs. Draft pull requests run source preflight and applicable workflow checks. Ready pull requests run their selected test and image jobs. The protected merge queue qualifies the exact merge candidate. The default `GITHUB_TOKEN` permission is read-only. Marketplace actions and reusable workflows use full commit SHA pins.

Repository settings must require approval before an outside collaborator's workflow runs. Required CI checks, dependency review, secret scanning with push protection, and branch protection are configured in GitHub rather than bypassed in workflow code. CodeQL is manual-only and not a required merge or release check.

## Component inputs

The [stack lock](../../release/stack-lock.json) identifies exact component versions, source commits and OCI digests. Python and JavaScript packages use the released PyPI and npm inputs. Protected native builds follow the [downstream fork access policy](../private-native-builds.md).

## Stack release

Start the [Release pipeline](../../.github/workflows/release-pipeline.yml) on protected `main` with the stable channel and the original successful merge-queue CI run for that exact source. The driver validates the stack lock, opens a source-bound release claim and starts the [Stack release workflow](../../.github/workflows/cd.yml).

The Stack release workflow builds or safely reuses verified inputs for the UI, Services and Migrations images. It reconstructs the candidate from immutable image digests, runs the stack smoke checks, and uses the pinned Integration harness for seven official interoperability suites against the exact signed Gateway. Publication requires the qualifying evidence and uses the protected `stack-release` environment. The release includes the signed stack manifest, provenance, checksums and software bills of materials.

Installer channel admission has its own installed evidence requirements. See the [installation paths](../installation-paths.md) for current installer availability.

## Cost and runner policy

Public pull-request workflows use standard GitHub-hosted runners. Application CI uses explicit Ubuntu 26.04 labels. The protected queue compares Windows custody inputs on Linux and runs native NTFS checks when those inputs change or the comparison requires verification. Passport acceptance workflows have separate, restricted self-hosted runners.

## Release order

Publish changed component artifacts first, then review their immutable references in the next Application stack lock. Commerce overlays have separate private release automation.
