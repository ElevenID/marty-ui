#!/usr/bin/env python3
"""Bootstrap synthetic fixtures and run the existing loopback-only probes."""

import os
from pathlib import Path
import runpy
import secrets
import time
import urllib.error
import xml.etree.ElementTree as ET

LAB = Path(__file__).resolve().parent
probe = runpy.run_path(str(LAB / "check-governance.py"))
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


def import_fixtures(directory="fixtures", count=9, extra_passwords=None):
    passwords = {REVIEWER[0]: REVIEWER[1], OBSERVER[0]: OBSERVER[1]}
    collections = {NS + "org": "orgs", NS + "role": "roles", NS + "user": "users",
                   NS + "service": "services", NS + "archetype": "archetypes"}
    passwords.update(extra_passwords or {})
    files = sorted((LAB / directory).glob("*.xml"))
    if len(files) != count:
        raise SystemExit("FAIL: unexpected fixture inventory")
    for path in files:
        source = path.read_text(encoding="utf-8")
        if path.name == "06-application-requester.xml":
            source = source.replace("00000000-0000-0000-0000-000000000000", probe["ACADEMY"])
        if path.name == "05-agent-profile-editor.xml":
            source = source.replace("00000000-0000-0000-0000-000000000000",
                                    "b5d89432-0ac7-45a5-9977-1d761ccf1007")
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
        status, _ = probe["request"](*ADMIN, collections[root.tag], source.encode(), method="POST")
        if status != 201:
            raise SystemExit(f"FAIL: import {path.name}: HTTP {status}")
        print(f"PASS: imported {path.name}")


if __name__ == "__main__":
    wait_for_admin()
    import_fixtures()
    probe["qualify"](REVIEWER, OBSERVER)
    native = runpy.run_path(str(LAB / "check-native-approval.py"))
    enrollment = runpy.run_path(str(LAB / "enroll.py"))
    gate = ("marty-lab-fence-approver", os.environ["MIDPOINT_LAB_GATE_PASSWORD"])
    requester = ("marty-lab-org-removal-requester", os.environ["MIDPOINT_LAB_REQUESTER_PASSWORD"])
    invitee = ("marty-lab-invitee", "Aa1!" + secrets.token_hex(24))
    import_fixtures("../governance", 12)
    bootstrap = native["BOOTSTRAP"]
    for scope in (*native["READERS"], *native["NOMINATED"], bootstrap):
        status, _ = probe["request"](*ADMIN, "roles/" + scope.target,
                                     native["assignment_change"](probe["ACADEMY"]))
        probe["check"](status == 204, f"{scope.target_name} organization assignment HTTP {status}")
    import_fixtures("approval-fixtures", 8, dict([gate, requester, invitee]))
    member, applicant = enrollment["register"](ADMIN, native)
    membership = native["AssignmentChange"](member, native["ORG"], native["OTHER"], "OrgType",
                                            applicant[0], "marty-lab-governed-org")
    admission = membership._replace(operation="add", requester=member)
    # Prepare the original cross-tenant case only after identity activation.
    for target, kind in [(native["SELF_SERVICE"], "RoleType"), (native["APPLICANT"], "RoleType"),
                         (native["OTHER"], "OrgType")]:
        status, _ = probe["request"](*ADMIN, "users/" + member,
                                    native["assignment_change"](target, kind))
        probe["check"](status == 204, f"independent fixture assignment HTTP {status}")
    native["self_service"](applicant, member)
    native["configure_default"](ADMIN, OBSERVER)
    native["qualify"](ADMIN, REVIEWER, gate, applicant, admission, OBSERVER)
    native["qualify"](ADMIN, REVIEWER, gate, requester, membership, OBSERVER)
    native["invitation_notifications"](ADMIN)
    native["qualify"](ADMIN, gate, invitee, requester, native["INVITATION"], OBSERVER)
    native["replace_default"](ADMIN, OBSERVER)
    console = ("marty-lab-console-manager", os.environ["MIDPOINT_LAB_CONSOLE_PASSWORD"])
    reader = ("marty-lab-academy-visible-member", "Aa1!" + secrets.token_hex(24))
    import_fixtures("console-fixtures", 7, dict([console, reader]))
    import_fixtures("lifecycle-fixtures", 1)
    browser = runpy.run_path(str(LAB / "check-native-console.py"))
    ownership = native["assignment_change"](native["CONSOLE"] + "7", "ServiceType")
    ownership["objectModification"]["itemDelta"]["value"]["targetRef"]["relation"] = "org:owner"
    status, _ = probe["request"](*ADMIN, "users/" + native["GATE"], ownership)
    probe["check"](status == 204, f"independent service ownership HTTP {status}")
    browser["qualify"](console, OBSERVER, ADMIN, native["GATE"])
    browser["agent_profile"](ADMIN, console, native, gate)
    for scope in (native["ROLE"], bootstrap, bootstrap._replace(operation="delete")):
        native["qualify"](ADMIN, REVIEWER, gate, requester, scope, OBSERVER)
        if scope == bootstrap:
            browser["verify_role"](OBSERVER, bootstrap.person, bootstrap.target, probe["ACADEMY"])
        browser["reader_access"](reader)
    browser["request_catalog"](applicant)
    native["prepare_catalog"](ADMIN, requester, reader, applicant, member)
    granted = []

    def check_access():
        browser["reader_access"](reader, *(role.target_name for role in granted))

    for grant in native["READER_GRANTS"]:
        native["qualify"](ADMIN, REVIEWER, gate, reader, grant, OBSERVER, retained=granted,
                          submit_in_console=lambda role=grant: browser["request_catalog"](reader, role.target_name))
        browser["verify_role"](OBSERVER, grant.person, grant.target, probe["ACADEMY"])
        granted.append(grant)
        check_access()
    # A manager nominates each restricted duty independently. Neither
    # reviewer receives template editing or any other nominated role.
    for role in native["NOMINATED"]:
        native["qualify"](ADMIN, REVIEWER, gate, requester, role._replace(operation="add"), OBSERVER, retained=granted)
        browser["verify_role"](OBSERVER, role.person, role.target, probe["ACADEMY"])
        granted.append(role)
        check_access()
        granted.pop()
        native["qualify"](ADMIN, REVIEWER, gate, requester, role, OBSERVER, retained=granted)
        check_access()
    for removal in (native["TEMPLATE"], native["TRUST"]):
        granted.pop()
        native["qualify"](ADMIN, REVIEWER, gate, requester, removal, OBSERVER, retained=granted)
        check_access()

    # Use the same manager and approver a second time. Do not unassign,
    # patch the grant or change the clock to simulate expiry.
    editor = native["EDITOR"]._replace(operation="add", expires=int(time.time()) + 90)
    native["qualify"](ADMIN, REVIEWER, gate, requester, editor, OBSERVER, retained=granted)
    before = native["links"](OBSERVER, editor)
    browser["reader_access"](reader, *(role.target_name for role in [*granted, editor]))
    time.sleep(max(0, editor.expires + 1 - time.time()))
    native["recompute"](ADMIN, editor, native["PREFIX"] + "c")
    probe["check"](native["links"](OBSERVER, editor, expired=True) == before,
                   "expiry changed direct assignments")
    check_access()
    print("PASS: native expiration withdrew only editing and retained the approved reader")
