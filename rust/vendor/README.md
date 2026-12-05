# Rust vendor directory

The ACME client now gets its patched instant-acme dependency from the pinned
ElevenID/platform revision in the Cargo lockfile. The existing reviewed Docker
recipes still copy this directory during dependency staging, so keep this path
until those recipes and their organization policy pins are updated together.
