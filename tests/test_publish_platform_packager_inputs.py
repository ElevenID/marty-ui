from pathlib import Path
import sys
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import publish_platform_packager_inputs as fixture


SOURCE = "a" * 40
TAG = f"platform-packager-inputs-{SOURCE}-r123-a2"


@pytest.fixture
def selected(tmp_path):
    folder = tmp_path / "selected"
    folder.mkdir(mode=0o700)
    for name in fixture.LIMITS:
        (folder / name).write_bytes(("fixture " + name).encode())
    expected = fixture.expected_assets(folder)
    release = {
        "tag_name": TAG, "draft": False, "prerelease": True, "immutable": True,
        "assets": [
            {"name": name, "state": "uploaded", "size": size, "digest": digest}
            for name, (size, digest) in expected.items()
        ],
    }
    return folder, expected, release


@pytest.mark.parametrize(
    ("key", "value"),
    (("draft", True), ("immutable", False), ("prerelease", False), ("tag_name", "v1.1.292")),
)
def test_reject_release_at_wrong_coordinate_or_tier(selected, key, value):
    _, expected, release = selected
    release[key] = value
    with pytest.raises(ValueError, match="fixture release"):
        fixture.verify_release(release, TAG, expected)


def test_reject_different_asset_bytes_or_extra_asset(selected):
    _, expected, release = selected
    release["assets"][0]["digest"] = "sha256:" + "0" * 64
    with pytest.raises(ValueError, match="digest differs"):
        fixture.verify_release(release, TAG, expected)
    release["assets"].append({"name": "install.sh"})
    with pytest.raises(ValueError, match="roster differs"):
        fixture.verify_release(release, TAG, expected)


class FakeClient:
    repository = "ElevenID/application"
    repo_path = "/repos/" + repository

    def __init__(self, release, *, immutable=True, tag_source=SOURCE):
        self.release = release
        self.immutable = immutable
        self.tag_source = tag_source
        self.calls = []

    def verify_repository(self):
        self.calls.append("identity")

    def request(self, method, path, body=None, **options):
        self.calls.append((method, path))
        if path.endswith("/immutable-releases"):
            assert options.get("policy")
            return {"enabled": self.immutable}
        if path.endswith("/git/ref/tags/" + TAG):
            return {"ref": f"refs/tags/{TAG}", "object": {"type": "tag", "sha": "b" * 40}}
        if path.endswith("/git/tags/" + "b" * 40):
            return {"tag": TAG, "object": {"type": "commit", "sha": self.tag_source}}
        if path.endswith("/releases/tags/" + TAG):
            return self.release
        if path.endswith("/releases?per_page=10&page=1"):
            return []
        raise AssertionError(path)


def test_matching_existing_immutable_release_is_read_only(selected, tmp_path):
    folder, _, release = selected
    client = FakeClient(release)
    def verify(subject, bundle, **identity):
        assert subject.name == fixture.ARCHIVE and bundle.name == fixture.PROVENANCE
        assert identity["producer_repository"] == client.repository
        assert (identity["workflow"], identity["source_sha"], identity["run_id"], identity["run_attempt"]) == (
            fixture.WORKFLOW, SOURCE, 123, 2,
        )
        assert not client.calls
    def unexpected_exec(*args, **kwargs):
        pytest.fail("existing release must never be modified")
    assert fixture.publish(client, folder, tmp_path / "gh", SOURCE, 123, 2,
                           verify=verify, execute=unexpected_exec) == TAG
    assert all(call[0] == "GET" for call in client.calls[1:])


@pytest.mark.parametrize(("immutable", "source"), ((False, SOURCE), (True, "c" * 40)))
def test_refuse_bad_policy_or_existing_tag(selected, tmp_path, immutable, source):
    folder, _, release = selected
    client = FakeClient(release, immutable=immutable, tag_source=source)
    with pytest.raises(ValueError):
        fixture.publish(client, folder, tmp_path / "gh", SOURCE, 123, 2, verify=lambda *a, **k: None)
    assert all(call[0] == "GET" for call in client.calls[1:])


def test_create_only_exact_prerelease_with_two_assets(selected, tmp_path):
    folder, _, release = selected
    client = FakeClient(None)

    def create(args, **kwargs):
        assert args[1:4] == ["release", "create", TAG]
        assert {"--verify-tag", "--prerelease", "--latest=false"} <= set(args)
        assert set(args[-2:]) == {str(folder / name) for name in fixture.LIMITS}
        client.release = release
        return SimpleNamespace(returncode=0)

    assert fixture.publish(client, folder, tmp_path / "gh", SOURCE, 123, 2,
                           verify=lambda *a, **k: None, execute=create) == TAG


def test_draft_visible_only_in_paginated_list_is_refused_before_tag_or_upload(selected, tmp_path):
    folder, _, release = selected
    client = FakeClient(None)
    draft = release | {"id": 101, "draft": True, "immutable": False}
    underlying_request = client.request
    pages = []

    def request(method, path, body=None, **options):
        if path.endswith("/releases?per_page=10&page=1"):
            pages.append(1)
            return [{"id": n, "tag_name": f"v1.1.{n}", "draft": False} for n in range(1, 11)]
        if path.endswith("/releases?per_page=10&page=2"):
            pages.append(2)
            return [draft]
        if "/git/" in path or method != "GET":
            pytest.fail("an existing draft must be preserved")
        return underlying_request(method, path, body, **options)

    client.request = request
    with pytest.raises(ValueError, match="unpublished or mutable fixture release"):
        fixture.publish(client, folder, tmp_path / "gh", SOURCE, 123, 2,
                        verify=lambda *a, **k: None, execute=lambda *a, **k: pytest.fail("upload attempted"))
    assert pages == [1, 2]


def test_matching_release_cannot_recreate_a_missing_tag(selected, tmp_path):
    folder, _, release = selected
    client = FakeClient(release)
    underlying_request = client.request

    def request(method, path, body=None, **options):
        if method != "GET":
            pytest.fail("tag mutation attempted for an existing release")
        if "/git/ref/tags/" in path:
            return None
        return underlying_request(method, path, body, **options)

    client.request = request
    with pytest.raises(ValueError, match="exact annotated ref"):
        fixture.publish(client, folder, tmp_path / "gh", SOURCE, 123, 2, verify=lambda *a, **k: None)
