"""On-demand test of cleanup in the Kubernetes publication test harness."""

import os
import subprocess
import sys

import pytest

from tests import test_kubernetes_token_hmac_secret as kubernetes_harness

harness = kubernetes_harness.harness
native_tools = kubernetes_harness.native_tools


@pytest.mark.skipif(os.name != "posix", reason="POSIX process-group ownership")
def test_harness_timeout_stops_native_client_descendants(harness, tmp_path):
    import fcntl
    import time

    # The actual shell -> native publisher -> wrapper chain starts this owned
    # client. A lock held by the client proves it has exited after the deadline.
    client = tmp_path / "hanging-kubectl"
    client.write_text(
        f"#!{sys.executable}\n"
        "import fcntl, os, time\n"
        "from pathlib import Path\n"
        "root = Path(os.environ['TEST_ROOT'])\n"
        "with (root / 'client.lock').open('w') as lock:\n"
        "    fcntl.flock(lock, fcntl.LOCK_EX)\n"
        "    (root / 'client-ready').write_text('ready')\n"
        "    time.sleep(30)\n"
        "raise SystemExit(1)\n",
        encoding="utf-8",
    )
    client.chmod(0o700)
    started = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired):
        harness({"TOKEN_HMAC_KEY": kubernetes_harness.TOKEN, "TEST_REAL_KUBECTL": str(client),
                 "TEST_API_SERVER": "http://127.0.0.1:1",
                 "TEST_KUBECONFIG": str(tmp_path / "unused-kubeconfig")}, timeout=5)
    assert (tmp_path / "client-ready").read_text() == "ready"
    with (tmp_path / "client.lock").open() as lock:
        # SIGKILL delivery to the descendant is asynchronous even after its
        # parent has exited. Require release within the original total budget;
        # a surviving client still fails instead of extending or retrying it.
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                assert time.monotonic() - started < 15, "timed-out descendants were not stopped promptly"
                time.sleep(0.01)
    assert time.monotonic() - started < 15, "timed-out descendants were not stopped promptly"
    assert len((tmp_path / "native-manifest.json").read_text().splitlines()) == 1
