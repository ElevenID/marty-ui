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
OUTBOX = "/tmp/marty-lab-enrollment.txt"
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
    print("Delivery shape", [tuple(map(len, pair)) for pair in
          re.findall(re.escape(base) + r"([^&\s]+)&token=([^\s]+)", mail.stdout)])
    raise SystemExit(f"FAIL: missing registration mail (present={bool(mail.stdout)}, "
                     f"recipient={ADDRESS in mail.stdout}, expected path={base in mail.stdout})")


def register(admin, native):
    configure(admin, native)
    password = "Aa1!" + secrets.token_hex(24)
    stage = "form"
    try:
        with console["local_page"]() as page:
            statuses = []
            page.on("response", lambda res: statuses.append(res.status) if res.request.method == "POST" else None)
            page.goto(console["ROOT"] + "registration", wait_until="networkidle")
            names = page.locator('input[type="text"][aria-label]:visible')
            for field, value in [(names.first, "River"), (names.nth(1), "Example"),
                                 (page.locator('input[type="email"]:visible'), ADDRESS)]:
                field.fill(value)
                field.press("Tab")
                page.wait_for_load_state("networkidle")
            stage = "password"
            fields = page.locator('input[type="password"]:visible')
            fields.first.wait_for()
            for field in fields.all():
                field.press_sequentially(password, delay=45)
                field.press("Tab")
            stage = "submission"
            button = page.locator('form .btn-primary.login-panel-control:visible')
            print("Registration controls", names.count(), fields.count(), button.count(),
                  page.locator('button[type="submit"]:visible').count())
            print("Password fields filled", [field.input_value() == password for field in fields.all()])
            button.click()
            try:
                name, link = delivery()
            except SystemExit:
                body = page.locator("body").inner_text().lower()
                print("Form status", statuses[-12:], names.count(), page.locator('[aria-invalid=true]').count())
                for label in page.locator('[role="alert"],.alert,.invalid-feedback,.feedbackPanel').all_inner_texts():
                    if re.fullmatch(r"[A-Za-z ,.!'’-]{1,155}", label.strip()) and password not in label:
                        print("Registration notice", label.strip())
                print("Registration feedback", [k for k in ("password", "required", "missing", "error",
                      "invalid", "characters", "unable", "validation", "name", "policy", "email", "success",
                      "technical", "register", "value", "failed", "null", "configuration", "unexpected",
                      "empty", "allowed", "cannot", "required", "no value", "unsatisfied") if k in body])
                raise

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
        raise SystemExit(f"FAIL: native enrollment {stage} ({type(e).__name__})") from None
    except SystemExit:
        log = subprocess.run(["docker", "logs", "--tail", "400", os.environ["MIDPOINT_LAB_CONTAINER"]],
                             text=True, capture_output=True, timeout=5)
        markers = ["ExpressionEvaluationException", "ConfigurationException", "Exception", "ERROR", "name", "Name",
                   "nonce", "valuePolicy", "object template", "template", "registration", "missing", "No value",
                   "null", "No name", "empty", "Unsupported", "not allowed", "denied", "not found", "unrecognized",
                   "Unable", "failed", "Error", "schema", "password", "Cannot", "registration", "UserType", "generator",
                   "mapping", "schema", "configured", "not defined", "value policy", "lifecycle", "already exists",
                   "security", "blocked", "Wicket", "honeypot", "spam", "invalid", "expired", "too fast", "rejected",
                   "validator", "session", "Form", "ajax", "page", "Missing", "invalid", "Panel", "Honeypot"]
        for line in (log.stdout + log.stderr).splitlines():
            if "ERROR" in line or "Caused by:" in line or "WARN" in line and "egistr" in line:
                print("Enrollment diagnostics", [k for k in markers if k in line])
        raise
