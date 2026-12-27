# Keycloak login test fixtures

These unmodified FreeMarker templates come from the Keycloak project,
release [26.8.3](https://github.com/keycloak/keycloak/releases/tag/26.8.3),
under the [Apache License 2.0](LICENSE.txt).

- [passkeys.ftl](https://github.com/keycloak/keycloak/blob/877a59c2b810b774b743818e805d132983803b0c/themes/src/main/resources/theme/base/login/passkeys.ftl)
- [error.ftl](https://github.com/keycloak/keycloak/blob/877a59c2b810b774b743818e805d132983803b0c/themes/src/main/resources/theme/base/login/error.ftl)

Only the rendering tests use these files. When upgrading the pinned Keycloak
release, verify the upstream files and update the hashes in
`tests/test_keycloak_passkey_theme.py` along with the fixtures.
