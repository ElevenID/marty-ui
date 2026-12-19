"""Inventory the complete attested preview image closure on its disposable rootless engine."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

from check_managed_auth_staged_runtime import LOCK, locked_images, observe_staged_runtime
from verify_completed_auth_preview import require, verify_preparation_binding


REGISTRY = ("docker.io/library/registry@sha256:"
            "d0fc43ca211844e3b8a41aed0c6c5c98306d4766d550d105e75b76b4a3a7c684")
REGISTRY_CONFIG = """version: 0.1
storage:
  filesystem:
    rootdirectory: /var/lib/registry
  maintenance:
    readonly:
      enabled: true
    uploadpurging:
      enabled: false
http:
  addr: "[::1]:5000"
"""


def package_inputs(work: Path, source: str, run_id: str) -> tuple[dict, str]:
    prepared = work / "prepared"
    binding = prepared / "auth-preview-preparation.json"
    raw = binding.read_bytes()
    value = json.loads(raw)
    verify_preparation_binding(value, source, run_id)
    for name, expected in sorted(value["files"].items()):
        with (prepared / name).open("rb") as file:
            require(hashlib.file_digest(file, "sha256").hexdigest() == expected,
                    f"Prepared {name} differs from the already verified preview")
    return {"size": (prepared / LOCK).stat().st_size, "sha256": value["files"][LOCK]}, hashlib.sha256(raw).hexdigest()


def pull(docker: list[str], image: str) -> None:
    for attempt in range(3):
        result = subprocess.run([*docker, "pull", "--platform", "linux/amd64", image],
                                check=False, timeout=240)
        if result.returncode == 0:
            return
        if attempt < 2:
            time.sleep(2)
    raise ValueError(f"Could not pull locked rootless image: {image}")


def observe(work: Path, source: str, run_id: str, engine: str) -> dict:
    lock, preparation = package_inputs(work, source, run_id)
    refs = locked_images(work / "prepared", lock)
    require(any(ref.startswith("localhost:5000/marty-auth-preview/") for ref in refs),
            "Prepared preview does not contain local candidate images")
    root = work / "registry-data"
    uid = os.geteuid()
    require(root.resolve(strict=True) == root and root.stat().st_uid == uid
            and root.stat().st_mode & 0o777 == 0o700
            and not (work / "registry-id").exists()
            and (work / "retired-rootful-registry-id").is_file(),
            "Expected the owned registry data after retiring its rootful process")
    docker = ["/usr/bin/docker", "--host", f"unix:///run/user/{uid}/docker.sock",
              "--config", os.environ["DOCKER_CONFIG"]]
    require(subprocess.check_output([*docker, "info", "--format", "{{.ID}}"], timeout=15).decode().strip()
            == engine, "Rootless engine changed after initial readiness")
    pull(docker, REGISTRY)
    name = f"managed-auth-rootless-registry-{run_id}"
    with tempfile.TemporaryDirectory(prefix="rootless-registry-", dir=work) as temp:
        config = Path(temp) / "registry.yml"
        config.write_text(REGISTRY_CONFIG, encoding="utf-8")
        registry = subprocess.check_output([
            *docker, "run", "--detach", "--pull", "never", "--network", "host", "--name", name,
            "--mount", f"type=bind,source={root},target=/var/lib/registry,readonly",
            "--mount", f"type=bind,source={config},target=/etc/distribution/config.yml,readonly",
            REGISTRY,
        ], timeout=30).decode().strip()
        try:
            require(re.fullmatch(r"[a-f0-9]{64}", registry), "Unexpected rootless registry identity")
            for image in sorted(refs):
                pull(docker, image)
                if image.startswith("localhost:5000/marty-auth-preview/"):
                    label = subprocess.check_output([
                        *docker, "image", "inspect", "--format",
                        '{{index .Config.Labels "org.opencontainers.image.revision"}}', image,
                    ], timeout=15).decode().strip()
                    require(label == source, "Rootless image revision differs from the draft")
            runtime = observe_staged_runtime(work / "prepared", lock, engine)
        finally:
            subprocess.run([*docker, "stop", name], check=True, timeout=20)
            subprocess.run([*docker, "rm", name], check=True, timeout=20)
            remaining = subprocess.check_output([*docker, "ps", "-aq", "--filter", f"name=^/{name}$"], timeout=15)
            require(not remaining.strip(), "Owned rootless registry is still registered")
    return {"schema": "elevenid.auth-preview-rootless-images/v1", "source_sha": source, "run_id": int(run_id),
            "preparation_sha256": preparation, "registry_retired": True, "rootless_observation": runtime}


def main() -> None:
    work = Path(sys.argv[1]).resolve(strict=True)
    source, run_id, engine = (os.environ[name] for name in
                             ("AUTH_PREVIEW_SHA", "GITHUB_RUN_ID", "AUTH_PREVIEW_ROOTLESS_ENGINE"))
    require(os.environ.get("AUTH_PREVIEW_PR") == "2253" and os.environ.get("GITHUB_REF") == "refs/heads/main"
            and os.environ.get("GITHUB_REF_PROTECTED") == "true"
            and os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
            and os.environ.get("GITHUB_RUN_ATTEMPT") == "1"
            and re.fullmatch(r"[a-f0-9]{40}", source) and re.fullmatch(r"[1-9][0-9]*", run_id),
            "Rootless image staging requires the protected Auth draft preview")
    result = observe(work, source, run_id, engine)
    with (work / "auth-preview-rootless-images.json").open("x", encoding="utf-8") as out:
        json.dump(result, out, indent=2, sort_keys=True)
        out.write("\n")


if __name__ == "__main__":
    main()
