#!/usr/bin/env python3
"""Qualify the stock GUI with a non-admin, read-only synthetic principal."""

from contextlib import contextmanager
import re
from pathlib import Path
import runpy
import shutil
from urllib.parse import urlsplit

from playwright.sync_api import sync_playwright, expect

probe = runpy.run_path(str(Path(__file__).with_name("check-governance.py")))
ROOT = "http://127.0.0.1:18080/midpoint/"
PREFIX = "b5d89432-0ac7-45a5-9977-1d761ccf100"


@contextmanager
def local_page():
    chrome = shutil.which("google-chrome") or shutil.which("chromium")
    probe["check"](chrome, "no local Chromium executable for console test")

    def local_only(route):
        url = urlsplit(route.request.url)
        if url.scheme == "http" and url.netloc == "127.0.0.1:18080":
            route.continue_()
        else:
            route.abort()

    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=chrome, headless=True)
        context = browser.new_context(service_workers="block", locale="en-US")
        context.route("**/*", local_only)
        page = context.new_page()
        page.set_default_timeout(20000)
        try:
            yield page
        finally:
            context.close()
            browser.close()


def qualify(credentials, observer):
    # A shared user must be visible without revealing the other tenant's links.
    for collection, oid, key in (("users", PREFIX + "5", "user"),
                                 ("roles", PREFIX + "2", "role")):
        obj = probe["get_object"](credentials, collection, oid, key)
        probe["check"](set(obj) <= {"oid", "@version", "@type", "@ns", "version",
                                    "name", "fullName" if key == "user" else "displayName"},
                       "tenant reader received private lifecycle fields")
    shared = probe["get_object"](observer, "users", PREFIX + "5", "user")
    refs = probe["one_or_many"]
    for index, org in (("2", probe["ACADEMY"]), ("3", probe["WORKFORCE"])):
        oid = PREFIX + index
        role = probe["get_object"](observer, "roles", oid, "role")
        tenant = probe["get_object"](observer, "orgs", org, "org")
        for obj in (shared, role, tenant):
            probe["check"](obj.get("version") and obj.get("activation", {}).get("effectiveStatus") == "enabled",
                           "observer missing object version or enabled status")
        def ordinary(ref, kind):
            return (ref.get("type") in (kind, "c:" + kind)
                    and ref.get("relation") in (None, "org:default", "default"))

        owners = refs(role["parentOrgRef"])
        probe["check"](len(owners) == 1 and owners[0]["oid"] == org and ordinary(owners[0], "OrgType"),
                       "role must belong to one exact organization")
        for target, kind in ((org, "OrgType"), (oid, "RoleType")):
            assignments = [a for a in refs(shared["assignment"]) if a["targetRef"]["oid"] == target]
            effective = [r for r in refs(shared["roleMembershipRef"]) if r["oid"] == target]
            probe["check"](len(assignments) == len(effective) == 1 and assignments[0]["@id"] > 0
                           and ordinary(assignments[0]["targetRef"], kind) and ordinary(effective[0], kind),
                           "observer missing an ordinary direct and effective " + kind)
    print("PASS: two native roles, distinct tenant ownership and effective assignments")
    probe["denied"](credentials, "users/" + probe["EXCLUSIVE"])
    probe["denied"](credentials, "roles/" + PREFIX + "3")
    for collection, oid in (("users", PREFIX + "5"), ("roles", PREFIX + "2")):
        probe["denied"](credentials, collection + "/" + oid, {
            "objectModification": {"itemDelta": {
                "modificationType": "replace", "path": "name",
                "value": "unexpected-lab-write"
            }}
        })
    print("PASS: console principal scoped REST reads and write denial")
    with local_page() as page:
        stage = "login"
        try:
            page.goto(ROOT, wait_until="domcontentloaded")
            page.locator('input[name="username"]:visible, input[type="text"]:visible').first.fill(credentials[0])
            password = page.locator('input[type="password"]:visible')
            password.fill(credentials[1])
            password.press("Enter")
            for section, positive, negative in (
                ("Users", r"marty-lab-academy-visible-member|Lab Academy Visible Member",
                 r"marty-lab-workforce-only|Lab Workforce Member"),
                ("Roles", r"marty-lab-academy-visible-role|Lab Academy Visible Role",
                 r"marty-lab-workforce-hidden-role|Lab Workforce Hidden Role"),
            ):
                stage = section + " navigation"
                menu = page.get_by_text(section, exact=True).first
                menu.click()
                stage = section + " list"
                link = page.get_by_text(re.compile(r"^(All|List) " + section + "$", re.I)).first
                if link.is_visible():
                    link.click()
                expect(page.get_by_text(re.compile(positive, re.I)).first).to_be_visible(timeout=20000)
                expect(page.get_by_text(re.compile(negative, re.I))).to_have_count(0)
                print("PASS: native " + section + " list is tenant scoped")
        except Exception:
            # Avoid publishing form values, screenshots or browser trace artifacts.
            raise SystemExit("FAIL: native console " + stage) from None
