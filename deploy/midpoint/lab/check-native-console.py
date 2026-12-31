#!/usr/bin/env python3
"""Qualify the stock GUI with scoped synthetic principals."""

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


def sign_in(page, credentials):
    page.goto(ROOT, wait_until="domcontentloaded")
    page.locator('input[name="username"]:visible, input[type="text"]:visible').first.fill(credentials[0])
    password = page.locator('input[type="password"]:visible')
    password.fill(credentials[1])
    password.press("Enter")
    expect(page.locator(".sidebar-brand").first).to_be_visible(timeout=20000)


def request_catalog(credentials):
    with local_page() as page:
        stage = "applicant sign-in"
        try:
            sign_in(page, credentials)
            stage = "self-service request catalog"
            page.goto(ROOT + "self/requestAccess", wait_until="domcontentloaded")
            expect(page.get_by_text("marty-lab-governed-org", exact=True).first).to_be_visible(timeout=20000)
            expect(page.get_by_text(re.compile("marty-lab-(academy|workforce)", re.I))).to_have_count(0)
            print("PASS: applicant sees the governed organization in Request access")
        except Exception:
            raise SystemExit("FAIL: native console " + stage) from None


def compliance_access(credentials, allowed):
    with local_page() as page:
        stage = "reader sign-in"
        try:
            sign_in(page, credentials)
            stage = "reader menu after " + ("grant" if allowed else "revocation")
            link = page.get_by_text("Compliance Profiles", exact=True)
            if allowed:
                # Wicket redirects on click. Catch the navigation before any
                # external traffic can leave this loopback-only context.
                expect(link.first).to_be_visible()
                stage = "fixed Compliance Profiles destination"
                with page.context.expect_event("request", predicate=lambda r: r.is_navigation_request()
                                               and r.url == "https://console.example.invalid/console/org/policies/compliance"):
                    link.first.click(no_wait_after=True)
            else:
                expect(link).to_have_count(0)
            print("PASS: " + stage)
        except Exception:
            raise SystemExit("FAIL: native console " + stage) from None


def verify_role(observer, person, oid, org):
    shared = probe["get_object"](observer, "users", person, "user")
    refs = probe["one_or_many"]
    role = probe["get_object"](observer, "roles", oid, "role")
    tenant = probe["get_object"](observer, "orgs", org, "org")
    for obj in (shared, role, tenant):
        probe["check"](obj.get("version") and obj.get("activation", {}).get("effectiveStatus") == "enabled",
                       "observer missing object version or enabled status")
    if org == probe["ACADEMY"]:
        name = tenant.get("name")
        probe["check"]((name.get("orig") if isinstance(name, dict) else name) == "marty-lab-academy",
                       "technical organization name missing")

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


def qualify(credentials, observer, admin):
    # A shared user must be visible without revealing the other tenant's links.
    for collection, oid, key in (("users", PREFIX + "5", "user"),
                                 ("roles", PREFIX + "2", "role"),
                                 ("services", PREFIX + "7", "service")):
        obj = probe["get_object"](credentials, collection, oid, key)
        allowed = {"oid", "@version", "@type", "@ns", "version", "name",
                   "fullName" if key == "user" else "displayName"}
        if key == "service":
            allowed.add("archetypeRef")
            archetypes = probe["one_or_many"](obj.get("archetypeRef", []))
            probe["check"]([r["oid"] for r in archetypes] == [PREFIX + "6"], "agent archetype mismatch")
        probe["check"](set(obj) <= allowed, "tenant reader received private lifecycle fields")
    refs = probe["one_or_many"]
    for index, org in (("2", probe["ACADEMY"]), ("3", probe["WORKFORCE"])):
        verify_role(observer, PREFIX + "5", PREFIX + index, org)
    print("PASS: two native roles, distinct tenant ownership and effective assignments")
    probe["denied"](credentials, "users/" + probe["EXCLUSIVE"])
    probe["denied"](credentials, "roles/" + PREFIX + "3")
    probe["denied"](credentials, "services/" + PREFIX + "8")
    manager = probe["get_object"](admin, "users", PREFIX + "4", "user")
    owners = [a["targetRef"] for a in refs(manager["assignment"])
              if a.get("targetRef", {}).get("oid") == PREFIX + "7"]
    probe["check"](len(owners) == 1 and owners[0].get("relation") in ("org:owner", "owner"),
                   "service ownership must use the native owner relation")
    for collection, oid in (("users", PREFIX + "5"), ("roles", PREFIX + "2"),
                            ("services", PREFIX + "7")):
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
            sign_in(page, credentials)
            for section, positive, negative in (
                ("Users", r"marty-lab-academy-visible-member|Lab Academy Visible Member",
                 r"marty-lab-workforce-only|Lab Workforce Member"),
                ("Roles", r"marty-compliance-profile-reader|Compliance Profile Reader",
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
            stage = "agent service collection"
            page.get_by_text("Services", exact=True).first.click()
            stage = "Marty agents menu"
            page.get_by_text("Marty agents", exact=True).first.click()
            stage = "Marty agents list"
            expect(page.get_by_text(re.compile("marty-lab-academy-agent|Lab Academy Agent", re.I))
                   .first).to_be_visible(timeout=20000)
            stage = "agent list tenant isolation"
            expect(page.get_by_text(re.compile("marty-lab-workforce-agent|Lab Workforce Agent", re.I))).to_have_count(0)
            print("PASS: scoped agent collection and service ownership")
        except Exception:
            # Never publish page contents, form values or trace artifacts.
            raise SystemExit("FAIL: native console " + stage) from None


def agent_profile(admin, manager, assignment_change):
    """Exercise the two writable service items with a separate, removable grant."""
    service, editor = PREFIX + "7", "b5d89432-0ac7-45a5-9977-1d761ccf1011"
    second = "b5d89432-0ac7-45a5-9977-1d761ccf1012"
    manager_id = PREFIX + "4"
    path = "services/" + service
    change = {"objectModification": {"itemDelta": [
        {"modificationType": "replace", "path": "displayName", "value": "Academy inventory helper"},
        {"modificationType": "replace", "path": "description", "value": "Reviewed lab service"},
    ]}}
    probe["denied"](manager, path, change)
    status, _ = probe["request"](*admin, "users/" + manager_id, assignment_change(editor, "RoleType"))
    probe["check"](status == 204, f"agent editor assignment HTTP {status}")
    probe["get_object"](manager, "services", second, "service")
    for other in (second, PREFIX + "8"):
        probe["denied"](manager, "services/" + other, change)
    probe["denied"](manager, path + "?options=raw", change)
    for field, value in (("name", "new-id"), ("activation/administrativeStatus", "disabled")):
        probe["denied"](manager, path, {"objectModification": {"itemDelta": {
            "modificationType": "replace", "path": field, "value": value,
        }}})
    probe["denied"](manager, path, assignment_change(probe["WORKFORCE"]))
    owner = assignment_change(service, "ServiceType")
    owner["objectModification"]["itemDelta"]["value"]["targetRef"]["relation"] = "org:owner"
    probe["denied"](manager, "users/" + PREFIX + "5", owner)
    original = probe["get_object"](admin, "services", service, "service")
    status, _ = probe["request"](*manager, path, change)
    probe["check"](status == 204, f"scoped agent label and description HTTP {status}")
    def profile_matches(obj, source):
        matches = []
        for delta in change["objectModification"]["itemDelta"]:
            field, expected = delta["path"], delta["value"]
            value = obj.get(field)
            if isinstance(value, dict) and "@value" in value:
                value = value["@value"]
            if field == "displayName" and isinstance(value, dict):
                value = value.get("orig")
            matches.append(value == expected)
            if value != expected:
                raw = obj.get(field)
                shape = sorted(raw) if isinstance(raw, dict) else type(raw).__name__
                print(f"Diagnostic: {source} {field} shape={shape} unchanged={raw == original.get(field)}")
        return all(matches)

    current = probe["get_object"](manager, "services", service, "service")
    updated = probe["get_object"](admin, "services", service, "service")
    observed = [profile_matches(current, "manager"), profile_matches(updated, "service")]
    for field in ("name", "archetypeRef", "parentOrgRef", "assignment"):
        probe["check"](original[field] == updated[field], "agent binding changed")
    # Read the exact native fields in a fresh GUI session with the editor.
    with local_page() as page:
        stage = "agent editor sign-in"
        try:
            sign_in(page, manager)
            stage = "agent editor collection"
            page.get_by_text("Services", exact=True).first.click()
            page.get_by_text("Marty agents", exact=True).first.click()
            stage = "agent service details"
            page.get_by_text(re.compile("marty-lab-academy-agent|Academy inventory helper", re.I)).first.click()
            stage = "editable native profile"
            page.wait_for_function("""values => values.every(value =>
                Array.from(document.querySelectorAll("input,textarea")).some(el =>
                    el.value === value && el.offsetWidth && !el.disabled && !el.readOnly))""",
                arg=["Academy inventory helper", "Reviewed lab service"], timeout=20000)
            print("PASS: native agent profile fields are editable in the service console")
        except Exception:
            controls = page.locator("input:visible,textarea:visible")
            editable = controls.evaluate_all("els => els.filter(e => !e.disabled && !e.readOnly).length")
            print(f"Diagnostic: visible fields={controls.count()} editable={editable}")
            raise SystemExit("FAIL: native console " + stage) from None
    probe["check"](all(observed), "agent profile readback")
    user = probe["get_object"](admin, "users", manager_id, "user")
    ids = [a["@id"] for a in probe["one_or_many"](user["assignment"]) if a["targetRef"]["oid"] == editor]
    probe["check"](len(ids) == 1, "expected one temporary agent editor grant")
    status, _ = probe["request"](*admin, "users/" + manager_id, assignment_change(editor, "RoleType", ids[0]))
    probe["check"](status == 204, f"agent editor revocation HTTP {status}")
    change["objectModification"]["itemDelta"][0]["value"] = "Revoked change"
    probe["denied"](manager, path, change)
    print("PASS: two native agent fields, same-tenant and cross-tenant exclusions, and revoked access")
