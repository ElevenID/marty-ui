"""Contracts for generating prepared-image runtime recipes without builders."""

from pathlib import Path

import pytest

from scripts.generate_local_runtime_dockerfiles import application_runtime, render


ROOT = Path(__file__).resolve().parents[1]
ASSET_COPY = "COPY --from=local_assets / /usr/share/nginx/html"


def test_prepared_recipe_uses_current_application_target():
    recipes, binaries = render(ROOT)

    ui = recipes["ui"]
    assert " AS runtime-base" in ui
    assert "FROM runtime-base AS application" in ui
    assert 'io.elevenid.ui.audience="production"' in ui
    assert 'io.elevenid.ui.surface="application"' in ui
    assert "AS selfhost" not in ui and "AS console" not in ui
    assert ui.count(ASSET_COPY) == 1
    services = recipes["services"]
    assert "selfhost-issuance-acceptance" not in services
    assert "--from=rust-service-acceptance-builder" not in services
    assert "${SERVICE_NAME}" in services
    assert len(binaries["services"]) == len(set(binaries["services"])) == 34
    assert "marty-oid4vcgo-issuer" in binaries["services"]
    assert (
        "COPY --chmod=555 --from=local_binaries /marty-oid4vcgo-issuer "
        "/usr/local/bin/marty-oid4vcgo-issuer"
    ) in services
    assert {
        "marty-delegated-use",
        "marty-delegation-approval",
        "marty-delegation-commands",
    } <= set(binaries["services"])
    for role in ("services", "migrations"):
        assert binaries[role]
        assert "COPY --chmod=755 --from=local_binaries" in recipes[role]


def test_historical_public_target_has_priority_and_excludes_later_stages():
    original = (ROOT / "docker/ui.Dockerfile").read_text(encoding="utf8")
    source = original + "\nFROM runtime-base AS public\nRUN publish-fixture\nFROM runtime-base AS unrelated\nRUN unrelated-fixture\n"

    recipe = application_runtime(source)

    assert "FROM runtime-base AS public" in recipe
    assert "RUN publish-fixture" in recipe
    assert "AS application" not in recipe
    assert "AS unrelated" not in recipe


def test_runtime_rejects_a_different_ancestor_and_ambiguous_targets():
    original = (ROOT / "docker/ui.Dockerfile").read_text(encoding="utf8")
    with pytest.raises(ValueError, match="does not use"):
        application_runtime(original.replace("FROM runtime-base AS application", "FROM builder AS application"))
    with pytest.raises(ValueError, match="target is ambiguous"):
        application_runtime(original + "\nFROM runtime-base AS application\n")
