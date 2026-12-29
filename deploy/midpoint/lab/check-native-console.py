#!/usr/bin/env python3
"""Qualify the stock GUI with a non-admin, read-only synthetic principal."""

import re
from pathlib import Path
import runpy
import shutil
from urllib.parse import urlsplit

from playwright.sync_api import sync_playwright, expect

probe = runpy.run_path(str(Path(__file__).with_name("check-governance.py")))
ROOT = "http://127.0.0.1:18080/midpoint/"
PREFIX = "b5d89432-0ac7-45a5-9977-1d761ccf100"


def qualify(credentials):
    for collection, oid, key in (("users", PREFIX + "5", "user"),
                                 ("roles", PREFIX + "2", "role")):
        probe["get_object"](credentials, collection, oid, key)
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
        finally:
            context.close()
            browser.close()
