# Contributing to Marty UI

Thank you for helping improve Marty. Keep pull requests focused, explain the
user-visible effect, and include tests for behavior changes.

## Development checks

Run these checks before opening a pull request:

```bash
python scripts/check_oss_boundary.py
python -m pytest tests packages/tests
cd rust
cargo test --locked -p marty-gateway
cd ..
cd ui
npm install
npm test
npm run build
```

Some integration suites require Docker or coordinated Marty repositories. The
pull request should identify any checks that could not be run locally.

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
