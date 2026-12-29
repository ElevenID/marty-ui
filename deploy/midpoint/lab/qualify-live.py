#!/usr/bin/env python3
"""Bootstrap synthetic fixtures and run the existing loopback-only probes."""

import base64
import os
from pathlib import Path
import runpy
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

LAB = Path(__file__).resolve().parent
probe = runpy.run_path(str(LAB / "check-governance.py"))
BASE = probe["BASE"]
NS = "{http://midpoint.evolveum.com/xml/ns/public/common/common-3}"
ADMIN = ("administrator", os.environ["MIDPOINT_LAB_ADMIN_PASSWORD"])
REVIEWER = ("marty-lab-academy-reviewer", os.environ["MIDPOINT_LAB_REVIEWER_PASSWORD"])
OBSERVER = ("marty-lab-lifecycle-observer", os.environ["MIDPOINT_LAB_OBSERVER_PASSWORD"])


def wait_for_admin():
    start = time.monotonic()
    while time.monotonic() - start < 420:
        try:
            status, _ = probe["request"](*ADMIN, "users/00000000-0000-0000-0000-000000000002")
            if status == 200:
                print(f"PASS: authenticated startup in {time.monotonic() - start:.1f}s")
                return
        except (OSError, urllib.error.URLError):
            pass
        time.sleep(5)
    raise SystemExit("FAIL: authenticated administrator startup timed out")


def import_fixtures(directory="fixtures", count=8, extra_passwords=None):
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), probe["NoRedirect"]()
    )
    token = base64.b64encode(":".join(ADMIN).encode()).decode()
    passwords = {REVIEWER[0]: REVIEWER[1], OBSERVER[0]: OBSERVER[1]}
    collections = {NS + "org": "orgs", NS + "role": "roles", NS + "user": "users"}
    passwords.update(extra_passwords or {})
    files = sorted((LAB / directory).glob("*.xml"))
    if len(files) != count:
        raise SystemExit("FAIL: unexpected fixture inventory")
    for path in files:
        source = path.read_text(encoding="utf-8")
        root = ET.fromstring(source)
        password = passwords.get(root.findtext(NS + "name"))
        if password and root.tag == NS + "user":
            # Preserve QName namespace declarations in original fixture XML.
            # Generated passwords contain only XML-safe ASCII characters.
            if not all(c.isascii() and (c.isalnum() or c == "!") for c in password):
                raise SystemExit("FAIL: invalid synthetic password format")
            source = source.replace("</user>", "<credentials><password><value>"
                                    f"<clearValue>{password}</clearValue>"
                                    "</value></password></credentials></user>")
        request = urllib.request.Request(
            BASE + collections[root.tag],
            headers={"Authorization": f"Basic {token}", "Accept": "application/json",
                     "Content-Type": "application/xml"},
            data=source.encode(), method="POST",
        )
        try:
            with opener.open(request, timeout=60) as response:
                status = response.status
        except urllib.error.HTTPError as error:
            status = error.code
        if status != 201:
            raise SystemExit(f"FAIL: import {path.name}: HTTP {status}")
        print(f"PASS: imported {path.name}")


if __name__ == "__main__":
    wait_for_admin()
    import_fixtures()
    probe["qualify"](REVIEWER, OBSERVER)
    native = runpy.run_path(str(LAB / "check-native-approval.py"))
    gate = ("marty-lab-fence-approver", os.environ["MIDPOINT_LAB_GATE_PASSWORD"])
    requester = ("marty-lab-org-removal-requester", os.environ["MIDPOINT_LAB_REQUESTER_PASSWORD"])
    import_fixtures("approval-fixtures", 6, {gate[0]: gate[1], requester[0]: requester[1]})
    native["qualify"](ADMIN, REVIEWER, gate, requester)
    console = ("marty-lab-console-manager", os.environ["MIDPOINT_LAB_CONSOLE_PASSWORD"])
    import_fixtures("console-fixtures", 5, {console[0]: console[1]})
    runpy.run_path(str(LAB / "check-native-console.py"))["qualify"](console, OBSERVER)
    for scope in (native["ROLE"], native["ROLE_GRANT"]):
        native["qualify"](ADMIN, REVIEWER, gate, requester, scope, observer=OBSERVER)
    # Native approval does not depend on a direct, conditional REST write.
    # Keep testing the latter capability separately. Only a missing header on
    # the verified initial GET is unsupported. Bad tokens and failed writes fail.
    try:
        probe["conditional_revocation"](ADMIN)
    except probe["MissingConditionalWriteSupport"]:
        print("::warning::Direct REST revocation unavailable (no ETag). No direct write attempted.")
