"""Enroll the synthetic membership applicant in stock midPoint over loopback."""

import json
import os
from pathlib import Path
import re
import runpy
import secrets
import subprocess
import time
import uuid

LAB = Path(__file__).resolve().parent
console = runpy.run_path(str(LAB / "check-native-console.py"))
probe = console["probe"]
check = probe["check"]
OUTBOX = "/tmp/marty-lab-invitations.txt"
ADDRESS = "applicant@example.org"


def configure(admin, native):
    def policy(name):
        return json.loads((LAB.parent / "enrollment" / f"{name}.json").read_text())

    local = {"objectModification": {"itemDelta": [
        {"modificationType": "replace", "path": "infrastructure/publicHttpUrlPattern",
         "value": console["ROOT"].rstrip("/")},
        {"modificationType": "replace", "path": "messageTransportConfiguration",
         "value": {"mail": {"name": "mail", "defaultFrom": "lab@example.invalid",
                            "redirectToFile": OUTBOX, "server": {"host": "127.0.0.1", "port": 1}}}}
    ]}}
    status, _ = probe["request"](*admin, native["SYSTEM"], local)
    check(status == 204, f"enrollment local delivery HTTP {status}")
    for path, name in [("valuePolicies", "mail-code-policy"), ("objectTemplates", "registration-name")]:
        status, _ = native["post"](admin, path, policy(name))
        check(status == 201, f"{name} HTTP {status}")
    security = "securityPolicies/00000000-0000-0000-0000-000000000120"
    for path, name in [(native["SYSTEM"], "registration-system"), (security, "registration-policy")]:
        status, _ = probe["request"](*admin, path, policy(name))
        check(status == 204, f"{name} HTTP {status}")
    print("PASS: stock midPoint registration configured with local mail capture")


def delivery():
    # Consume only the confirmation sent to this disposable outbox.
    base = console["ROOT"] + "auth/registration?user="
    for _ in range(20):
        mail = subprocess.run(["docker", "exec", os.environ["MIDPOINT_LAB_CONTAINER"], "cat", OUTBOX],
                              text=True, capture_output=True, timeout=5)
        match = re.search(re.escape(base) + r"([A-Za-z0-9]{40})&token=[A-Za-z0-9]{40}(?![A-Za-z0-9])", mail.stdout)
        if match:
            check(mail.stdout.count(base) == 1 and ADDRESS in mail.stdout, "unexpected confirmation delivery")
            return match[1], match[0]
        time.sleep(1)
    raise SystemExit(f"FAIL: missing native confirmation (recipient present={ADDRESS in mail.stdout}, "
                     f"expected path present={base in mail.stdout})")


def register(admin, native):
    configure(admin, native)
    password = "Aa1!" + secrets.token_hex(24)
    stage = "form"
    try:
        with console["local_page"]() as page:
            page.goto(console["ROOT"] + "registration", wait_until="networkidle")

            def enter(field, value):
                # Wicket replaces the field after validation. Wait for the
                # response before continuing to the next input.
                with page.expect_response(lambda r: r.request.resource_type == "xhr") as validation:
                    field.fill(value)
                    field.press("Tab")
                check(validation.value.ok, "form field validation request failed")
                page.wait_for_load_state("networkidle")
                check(field.input_value() == value, "field value did not survive validation")

            names = page.locator('input[type="text"][aria-label]:visible')
            stage = "given name"
            enter(names.first, "River")
            stage = "family name"
            enter(names.nth(1), "Example")
            stage = "email"
            enter(page.locator('input[type="email"]:visible'), ADDRESS)
            stage = "password"
            fields = page.locator('input[type="password"]:visible')
            fields.first.wait_for()
            for field in fields.all():
                field.press_sequentially(password, delay=60)
                field.press("Tab")
                page.wait_for_load_state("networkidle")
                check(field.input_value() == password, "incomplete password field")
            stage = "registration action"
            page.locator('form .btn-primary.login-panel-control:visible').click()
            stage = "submission"
            try:
                fields.first.wait_for(state="hidden")
            except Exception:
                body = page.locator("body").inner_text().lower()
                print("Registration status", page.locator('[aria-invalid=true]').count(),
                      [label for label in ("invalid", "required", "error", "blocked", "try again",
                       "failed", "already", "too", "policy", "match", "characters", "please", "spam",
                       "required", "example.org", "wrong", "missing", "configuration", "wait", "later",
                       "success", "check", "incorrect", "contact", "unique", "security", "forbidden") if label in body])
                raise
            name, link = delivery()

        stage = "account lookup"
        status, body = native["post"](admin, "users/search", {"query": {"filter": {"text": f"name = '{name}'"}}})
        check(status == 200, f"registration lookup HTTP {status}")
        people = probe["one_or_many"](json.loads(body)["object"].get("object", []))
        check(len(people) == 1, "expected one registered applicant")
        oid = str(uuid.UUID(people[0]["oid"]))

        def state(lifecycle, activation):
            for _ in range(15):
                person = probe["get_object"](admin, "users", oid, "user")
                check(not any(person.get(key) for key in ("assignment", "roleMembershipRef", "parentOrgRef")),
                      "registration granted roles or memberships")
                check(person.get("emailAddress") == ADDRESS, "unexpected registration recipient")
                if person.get("lifecycleState") == lifecycle:
                    check(person.get("activation", {}).get("effectiveStatus") == activation,
                          f"unexpected {lifecycle} activation")
                    print(f"PASS: native account is {lifecycle} without tenant privileges")
                    return
                time.sleep(1)
            raise SystemExit(f"FAIL: account did not reach {lifecycle}")

        state("proposed", "disabled")
        stage = "confirmation"
        with console["local_page"]() as page:
            page.goto(link, wait_until="domcontentloaded")
            state("active", "enabled")
        return oid, (name, password)
    except Exception as e:
        # Never publish native links, form data or browser traces on failure.
        raise SystemExit(f"FAIL: native enrollment {stage} ({type(e).__name__})") from None
