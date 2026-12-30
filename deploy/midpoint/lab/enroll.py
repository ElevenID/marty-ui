"""Use midPoint's invitation and confirmation screens for the disposable applicant."""

import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import time

LAB = Path(__file__).resolve().parent
console = runpy.run_path(str(LAB / "check-native-console.py"))
probe = console["probe"]
check = probe["check"]
OUTBOX = "/tmp/marty-lab-enrollment.txt"


def configure(admin, native):
    def policy(name):
        return json.loads((LAB.parent / "enrollment" / f"{name}.json").read_text())

    status, _ = native["post"](admin, "valuePolicies", policy("mail-code-policy"))
    check(status == 201, f"enrollment code policy HTTP {status}")
    security = "securityPolicies/00000000-0000-0000-0000-000000000120"
    status, _ = probe["request"](*admin, security, policy("invitation-policy"))
    check(status == 204, f"enrollment security policy HTTP {status}")
    local = {"objectModification": {"itemDelta": [
        {"modificationType": "replace", "path": "infrastructure/publicHttpUrlPattern",
         "value": console["ROOT"].rstrip("/")},
        {"modificationType": "replace", "path": "messageTransportConfiguration",
         "value": {"mail": {"name": "mail", "defaultFrom": "lab@example.invalid",
                            "redirectToFile": OUTBOX, "server": {"host": "127.0.0.1", "port": 1}}}}
    ]}}
    status, _ = probe["request"](*admin, native["SYSTEM"], local)
    check(status == 204, f"enrollment local delivery HTTP {status}")
    status, _ = probe["request"](*admin, native["SYSTEM"], policy("invitation-notifications"))
    check(status == 204, f"enrollment notifications HTTP {status}")
    print("PASS: stock midPoint invitation policy installed with local mail capture")


def delivery(path, user):
    # Only consume this test's mail from the disposable instance. No URLs,
    # message contents, browser traces or passwords are exported to the job log.
    base = console["ROOT"] + path + "?user=" + user + "&token="
    for _ in range(15):
        mail = subprocess.run(["docker", "exec", os.environ["MIDPOINT_LAB_CONTAINER"], "cat", OUTBOX],
                              text=True, capture_output=True, timeout=5)
        links = re.findall(re.escape(base) + r"[A-Za-z0-9]{40}(?![A-Za-z0-9])", mail.stdout)
        if links:
            check(len(links) == 1 and "applicant@example.invalid" in mail.stdout,
                  "unexpected enrollment delivery")
            return links[0]
        time.sleep(1)
    log = subprocess.run(["docker", "logs", "--tail", "500", os.environ["MIDPOINT_LAB_CONTAINER"]],
                         text=True, capture_output=True, timeout=5)
    markers = ["SimpleUserNotifier", "RegistrationConfirmationNotifier", "ExpressionEvaluationException",
               "MissingMethodException", "MissingPropertyException", "IllegalStateException",
               "Could not create invitation", "Could not save nonce", "Transport", "MessagingException",
               "SchemaException", "SecurityViolationException", "ConfigurationException", "Cannot create an invitation",
               "ClassCastException", "GroovyRuntimeException", "NullPointerException", "No recipient",
               "UnsupportedOperationException", "IllegalArgumentException", "ScriptExecutionException",
               "forbidden", "not allowed", "denied", "prohibited", "not supported", "not found", "profile",
               "language", "Groovy", "MEL", "undeclared", "invalid", "unknown", "parse", "no such", "evaluation",
               "requestee", "filter", "Filter", "recipient", "body", "compilation", "compile", "event",
               "conversion", "no matching", "ExpressionSyntaxException", "syntax", "subtype", "lifecycleState",
               "createInvitationLink", "emailAddress", "Unsupported", "null value", "Cannot convert", "Unrecognized",
               "org.codehaus", "CelValidationException", "ScriptException", "for evaluator", "safety"]
    for line in (log.stdout + log.stderr).splitlines():
        if "ExpressionEvaluationException" in line or "Caused by:" in line or "ERROR" in line:
            print("Enrollment diagnostics", [k for k in markers if k in line])
    raise SystemExit(f"FAIL: missing {path} delivery (mail present={bool(mail.stdout)}, "
                     f"recipient present={'applicant@example.invalid' in mail.stdout}, "
                     f"expected path present={base in mail.stdout})")


def activate(admin, native, applicant):
    def state(expected):
        for _ in range(15):
            person = probe["get_object"](admin, "users", native["MEMBER"], "user")
            check(not any(person.get(key) for key in ("assignment", "roleMembershipRef", "parentOrgRef")),
                  "registration cannot grant roles or memberships")
            if person.get("lifecycleState") == expected:
                print("Enrollment marker and mail code present", "marty-enrollment" in person.get("subtype", []),
                      bool(person.get("credentials", {}).get("nonce")))
                check(person.get("emailAddress") == "applicant@example.invalid",
                      "changed enrollment recipient")
                enabled = person.get("activation", {}).get("effectiveStatus") == "enabled"
                check(enabled == (expected == "active"), f"unexpected {expected} account activation")
                print(f"PASS: native account is {expected} without tenant privileges")
                return
            time.sleep(1)
        raise SystemExit(f"FAIL: account did not reach {expected}")

    state("draft")
    stage = "invitation"
    try:
        with console["local_page"]() as page:
            page.goto(delivery("invitation", applicant[0]), wait_until="domcontentloaded")
            stage = "registration form"
            fields = page.locator('input[type="password"]:visible')
            fields.first.wait_for()
            for field in fields.all():
                field.fill(applicant[1])
            stage = "registration submission"
            page.locator('button[type="submit"]:visible').click()
            state("proposed")
        stage = "confirmation"
        with console["local_page"]() as page:
            page.goto(delivery("auth/registration", applicant[0]), wait_until="domcontentloaded")
            state("active")
    except Exception:
        raise SystemExit("FAIL: native enrollment " + stage) from None
