#!/usr/bin/env python3
"""Qualify the stock GUI with scoped synthetic principals."""

from contextlib import contextmanager
import re
from pathlib import Path
import runpy
import shutil
import time
from urllib.parse import urlsplit

from playwright.sync_api import sync_playwright, expect

probe = runpy.run_path(str(Path(__file__).with_name("check-governance.py")))
ROOT = "http://127.0.0.1:18080/midpoint/"
PREFIX = "b5d89432-0ac7-45a5-9977-1d761ccf100"
ACADEMY_REGISTRATION = "6dd701cb-038c-4c02-a64d-8d6b4ec569a6"
WORKFORCE_REGISTRATION = "01946c37-f943-435d-884b-e86b9fe8b750"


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


READERS = {
    "marty-compliance-profile-reader": ("Compliance Profiles", "policies/compliance"),
    "marty-trust-profile-reader": ("Trust Profiles", "trust/profiles"),
    "marty-credential-template-reader": ("Credential Templates", "templates/credentials"),
    "marty-credential-template-editor": ("Edit Credential Templates", "templates/credentials"),
    "marty-presentation-policy-reviewer": ("Presentation Policies", "policies/presentation"),
    "marty-deployment-profile-reviewer": ("Deployment Profiles", "deploy/profiles"),
    "marty-agent-inventory-reviewer": ("Agent Identities", "agents"),
}


def request_catalog(credentials, application=None):
    with local_page() as page:
        stage = "applicant sign-in"
        try:
            sign_in(page, credentials)
            stage = "self-service request catalog"
            page.goto(ROOT + "self/requestAccess", wait_until="domcontentloaded")
            stage = "reader catalog" if application else "organization catalog"
            expected = (application + "|" + READERS[application][0].removesuffix("s") + " Reader"
                        if application else r"^marty-lab-governed-org$")
            title = page.get_by_text(re.compile(expected, re.I)).first
            expect(title).to_be_visible(timeout=20000)
            stage += " exclusions"
            hidden = (r"^marty-lab-(academy|workforce)$|marty-tenant-bootstrap|Approve Marty tenant creation"
                      r"|marty-lab-workforce-hidden-role|Lab Workforce Hidden Role|marty-credential-template-editor|Credential Template Editor"
                      r"|marty-presentation-policy-reviewer|Presentation Policy Reviewer"
                      r"|marty-deployment-profile-reviewer|Deployment Profile Reviewer"
                      r"|marty-agent-inventory-reviewer|Agent Inventory Reviewer")
            expect(page.get_by_text(re.compile(hidden, re.I))).to_have_count(0)
            print("PASS: native Request access " + stage)
            if application:
                # Select by the requested tile, independent of ordering or existing grants.
                stage = "add " + application + " to cart"
                tile = title.locator("xpath=ancestor::*[.//button[contains(@class,'btn-info')]][1]")
                add = tile.locator("button.btn-info:visible").filter(has_text=re.compile(r"^\s*Add", re.I))
                expect(add).to_have_count(1)
                add.click()
                stage = "review reader cart"
                page.locator("a:visible:has(i.fa-arrow-right)").filter(has_text=re.compile("next|cart", re.I)).click()
                stage = "submit reader request"
                submit = page.locator("a.btn-success:visible").filter(has_text=re.compile("submit", re.I))
                expect(submit).to_have_count(1)
                expect(title).to_be_visible()
                submit.click()
                expect(submit).to_have_count(0)
                print(f"PASS: member submitted {application} through the native wizard")
        except Exception:
            # Report known categories only. Never print a page, username or error payload.
            body = page.locator("body").inner_text().lower()
            labels = ("access denied", "no data", "add to cart", "request access", "all roles",
                      "not authorized", "not allowed", "search", "failed", "couldn't", "error",
                      "parentorgref", "assignment", "requestable", "no results", "no objects",
                      "no matching", "no records", "compliance", "next", "select relation")
            print("Diagnostic: catalog labels", [label for label in labels if label in body])
            raise SystemExit("FAIL: native console " + stage) from None


def reader_access(credentials, *granted):
    with local_page() as page:
        stage = "reader sign-in"
        try:
            sign_in(page, credentials)
            for name, (label, _) in READERS.items():
                stage = label + " menu"
                link = page.get_by_text(label, exact=True)
                if name in granted:
                    expect(link.first).to_be_visible()
                else:
                    expect(link).to_have_count(0)
            if granted:
                label, path = READERS[granted[-1]]
                stage = "fixed " + label + " destination"
                # Wicket redirects on click. Intercept before leaving loopback.
                with page.context.expect_event("request", predicate=lambda r: r.is_navigation_request()
                                               and r.url == "https://console.example.invalid/console/org/" + path):
                    page.get_by_text(label, exact=True).first.click(no_wait_after=True)
            print("PASS: exact reader menus and destination", list(granted))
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


def qualify(credentials, observer, admin, owner_id):
    # A shared user must be visible without revealing the other tenant's links.
    for collection, oid, key in (("users", PREFIX + "5", "user"),
                                 ("roles", PREFIX + "2", "role"),
                                 ("services", PREFIX + "7", "service")):
        obj = probe["get_object"](credentials, collection, oid, key)
        allowed = {"oid", "@version", "@type", "@ns", "version", "name",
                   "fullName" if key == "user" else "displayName"}
        if key == "service":
            allowed.update(("archetypeRef", "identifier"))
            probe["check"](obj.get("identifier") == ACADEMY_REGISTRATION, "agent registration mismatch")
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
    owner = probe["get_object"](admin, "users", owner_id, "user")
    owners = [a["targetRef"] for a in refs(owner["assignment"])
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
            row = page.locator("tr").filter(has_text=re.compile("marty-lab-academy-agent|Lab Academy Agent", re.I))
            expect(row.get_by_text(ACADEMY_REGISTRATION, exact=True).first).to_be_visible(timeout=20000)
            expect(page.get_by_text("Marty registration ID", exact=True).first).to_be_visible()
            stage = "agent list tenant isolation"
            expect(page.get_by_text(WORKFORCE_REGISTRATION, exact=True)).to_have_count(0)
            expect(page.get_by_text(re.compile("marty-lab-workforce-agent|Lab Workforce Agent", re.I))).to_have_count(0)
            print("PASS: scoped agent collection and service ownership")
        except Exception:
            # Never publish page contents, form values or trace artifacts.
            raise SystemExit("FAIL: native console " + stage) from None


def agent_profile(admin, manager, native, owner_credentials):
    """Exercise the two writable service items with a separate, removable grant."""
    assignment_change = native["assignment_change"]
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
    for field, value in (("name", "new-id"), ("identifier", WORKFORCE_REGISTRATION),
                         ("activation/administrativeStatus", "disabled")):
        probe["denied"](manager, path, {"objectModification": {"itemDelta": {
            "modificationType": "replace", "path": field, "value": value,
        }}})
    probe["denied"](manager, path, assignment_change(probe["WORKFORCE"]))
    owner = assignment_change(service, "ServiceType")
    owner["objectModification"]["itemDelta"]["value"]["targetRef"]["relation"] = "org:owner"
    probe["denied"](manager, "users/" + PREFIX + "5", owner)
    def read(credentials):
        obj = probe["get_object"](credentials, "services", service, "service")
        name = obj.get("displayName")
        return (name.get("orig") if isinstance(name, dict) else name), obj.get("description")

    def review(label, payload, fields, observe, after, check_manager=True):
        def verify(case):
            probe["check"](case.get("requestorRef", {}).get("oid") == manager_id, "unexpected service requester")
            changes = case["approvalContext"]["deltasToApprove"]
            delta = changes.get("focusPrimaryDelta", {})
            probe["check"](set(changes) == {"focusPrimaryDelta"} and delta.get("oid") == service
                           and delta.get("objectType") in ("ServiceType", "c:ServiceType")
                           and delta.get("changeType") == "modify", "unexpected service approval delta")
            items = probe["one_or_many"](delta["itemDelta"])
            paths = [d["path"].replace("c:", "") for d in items]
            probe["check"](sorted(paths) == sorted(fields)
                           and all(d["modificationType"] == "replace" for d in items), "unexpected service fields")

        def pending():
            return native["pending_items"](admin, service, native["GATE"], verify)

        before = observe(admin)
        probe["check"](before != after, "service change must advance state")
        for outcome, expected in (("reject", before), ("approve", after)):
            status, _ = probe["request"](*manager, path, payload)
            probe["check"](status == 204, f"scoped {label} HTTP {status}")
            for _ in range(30):
                items = pending()
                if items:
                    break
                time.sleep(1)
            probe["check"](len(items) == 1 and observe(admin) == before, "service edit requires one owner decision")
            probe["check"](native["complete"](manager, items[0], "approve") in (403, 404),
                           "service editor could approve their own request")
            status = native["complete"](owner_credentials, items[0], outcome)
            probe["check"](status == 204, f"service owner decision HTTP {status}")
            for _ in range(30):
                if not pending() and observe(admin) == expected and (not check_manager or observe(manager) == expected):
                    break
                time.sleep(1)
            else:
                case = probe["get_object"](admin, "cases", items[0][0], "case")
                print("Diagnostic: pending", len(pending()), "closed", case.get("state") == "closed")
                if not check_manager:
                    parent = case.get("parentRef", {}).get("oid")
                    if parent:
                        root = probe["get_object"](admin, "cases", parent, "case")
                        result = str(root.get("result", {})).lower()
                        print("Diagnostic: root closed", root.get("state") == "closed",
                              [word for word in ("success", "fatal_error", "authorization", "denied",
                                                 "securityviolation", "schemaexception", "policyviolation",
                                                 "objectnotfound", "expressionevaluation", "illegalstate")
                               if word in result])
                    state = observe(admin)
                    print("Diagnostic: lifecycle, administrative and effective status",
                          [v if v in (None, "enabled", "disabled", "archived", "active") else "other" for v in state])
                raise SystemExit(f"FAIL: service owner {outcome} {label} readback")
            native["complete"](owner_credentials, items[0], "reject" if outcome == "approve" else "approve")
            probe["check"](not pending() and observe(admin) == expected, "closed service decision replay changed state")
            print(f"PASS: independent native service owner {outcome} and {label} readback")

    original = probe["get_object"](admin, "services", service, "service")
    review("profile", change, ["description", "displayName"], read,
           ("Academy inventory helper", "Reviewed lab service"))
    updated = probe["get_object"](admin, "services", service, "service")
    for field in ("name", "identifier", "archetypeRef", "parentOrgRef", "assignment"):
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
            page.wait_for_url(re.compile(r"/admin/service(/|[?#]|$)"))
            stage = "editable native profile"
            page.wait_for_function("""values => values.every(value =>
                Array.from(document.querySelectorAll("input,textarea")).some(el =>
                    el.value === value && el.offsetWidth && !el.disabled && !el.readOnly))""",
                arg=["Academy inventory helper", "Reviewed lab service"], timeout=20000)
            print("PASS: native agent profile fields are editable in the service console")
        except Exception:
            controls = page.locator("input:visible,textarea:visible")
            editable = controls.evaluate_all("els => els.filter(e => !e.disabled && !e.readOnly).length")
            present = controls.evaluate_all("""els => ['Academy inventory helper', 'Reviewed lab service']
                .map(value => els.some(e => e.value === value))""")
            print(f"Diagnostic: visible fields={controls.count()} editable={editable} expected values={present}")
            raise SystemExit("FAIL: native console " + stage) from None
    def withdraw(role):
        user = probe["get_object"](admin, "users", manager_id, "user")
        ids = [a["@id"] for a in probe["one_or_many"](user["assignment"]) if a["targetRef"]["oid"] == role]
        probe["check"](len(ids) == 1, "expected one temporary agent grant")
        status, _ = probe["request"](*admin, "users/" + manager_id, assignment_change(role, "RoleType", ids[0]))
        probe["check"](status == 204, f"agent role revocation HTTP {status}")

    withdraw(editor)
    change["objectModification"]["itemDelta"][0]["value"] = "Revoked change"
    probe["denied"](manager, path, change)
    print("PASS: two native agent fields, same-tenant and cross-tenant exclusions, and revoked access")

    # Separate the native service's activation from its profile and from
    # Marty authorization. This manager never gets a Marty credential.
    lifecycle = "b5d89432-0ac7-45a5-9977-1d761ccf1018"
    def update(field, value):
        return {"objectModification": {"itemDelta": {
            "modificationType": "replace", "path": field, "value": value,
        }}}

    def observe(credentials):
        obj = probe["get_object"](credentials, "services", service, "service")
        for key in ("name", "identifier", "assignment", "displayName", "description"):
            probe["check"](obj[key] == updated[key], "service binding or profile changed")
        activation = obj["activation"]
        return obj.get("lifecycleState"), activation.get("administrativeStatus"), activation["effectiveStatus"]

    field = "activation/administrativeStatus"
    disable = update(field, "disabled")
    archive = update("lifecycleState", "archived")
    probe["denied"](manager, path, disable)
    status, _ = probe["request"](*admin, "users/" + manager_id, assignment_change(lifecycle, "RoleType"))
    probe["check"](status == 204, f"agent lifecycle grant HTTP {status}")
    probe["denied"](manager, path, change)
    probe["denied"](manager, path, assignment_change(probe["WORKFORCE"]))
    probe["denied"](manager, path, update("identifier", WORKFORCE_REGISTRATION))
    for payload in (disable, archive):
        for other in (second, PREFIX + "8"):
            probe["denied"](manager, "services/" + other, payload)
        probe["denied"](manager, path + "?options=raw", payload)
    initial, _, effective = observe(admin)
    probe["check"](effective == "enabled", "service must start enabled")
    review("suspension", disable, [field], observe, (initial, "disabled", "disabled"), False)
    review("archival", archive, ["lifecycleState"], observe, ("archived", "disabled", "disabled"), False)
    withdraw(lifecycle)
    probe["denied"](manager, path, update("lifecycleState", "active"))
    probe["check"](observe(admin) == ("archived", "disabled", "disabled"), "archived service changed")
    print("PASS: owner-governed native agent suspension, archival and loss of lifecycle access")
