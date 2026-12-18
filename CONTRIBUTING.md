# Contributing to Marty Application

Thank you for helping improve Marty. Keep pull requests focused, explain the
user-visible effect, and include tests for behavior changes.

## Development checks

Application CI runs on Ubuntu 26.04 LTS for Linux AMD64. Run the checks for
the part of the application you changed. Python checks use Python 3.12 and
the console uses Node.js 24 with Bun 1.4.4.

```bash
python scripts/check_oss_boundary.py
python -m pytest tests packages/tests
(cd rust && cargo fmt --all -- --check && cargo test --locked -p marty-gateway)
(cd ui && bun install --frozen-lockfile && bun run test && bun run build)
```

Native Rust builds require the locked dependencies described in
[Native build access](docs/private-native-builds.md). Some integration suites
also require Docker or sibling Marty repositories. In the pull request,
include the checks you ran and call out any that need hosted qualification.

[Application CI](https://github.com/ElevenID/marty-ui/actions/workflows/ci.yml)
selects pull request checks from the changed inputs. Drafts run source preflight
and applicable workflow checks. Mark a pull request ready for review to start
its selected test and image jobs. Protected merges run the full Linux
application qualification. Stable releases bind interoperability evidence to
the exact candidate Gateway image.

For workflow and CI script changes, use Bash and uv from the repository root
to run the same [early contract tests](scripts/ci/early-workflow-contract-tests.txt)
as hosted CI. Use Python 3.12.

```bash
mapfile -t workflow_tests < scripts/ci/early-workflow-contract-tests.txt
uv run --no-project --python 3.12 --with pytest==8.3.5 --with pytest-asyncio==0.26.0 --with PyYAML==6.0.3 \
  python -m pytest -q --tb=short "${workflow_tests[@]}"
```

Run the standalone issuance-format and template-wallet diagnostic tests when
changing those scripts or their gateway client behavior. These tests use
mocked HTTP responses and do not require a running Marty stack.

```bash
python -m pytest tools/diagnostics/tests
```

## Public/private boundary

Web-only builds and public source checks must remain independent of private
code. Native Rust builds follow the downstream fork access policy in
[Native build access](docs/private-native-builds.md). CI confines the private
reader to dependency fetches and excludes private source from public caches
and artifacts. Payment
providers, subscriptions, commercial prices, checkout UI, payment credentials,
and commercial release inputs belong in a separately distributed commerce
extension. Changes that intentionally add a commerce extension point should
provide a working public no-op implementation and a boundary test.

Never commit credentials, production data, private repository snapshots, or
generated build output.

## Pull requests

- Link the issue or explain the motivation.
- Describe testing and deployment impact.
- Update documentation when configuration or public APIs change.
- Accept the repository's license terms for your contribution.
