# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT

"""The install script on a second run, attr1, and --dry-run, as the Rust script.

    python3 -m unittest discover -s scripts -p 'test_*.py'
"""

import contextlib
import io
import os
import unittest
from pathlib import Path

import configure_iya_sts

BASE = "https://sts.example/realm/r1"
SINGLE = "the attribute gnapBearerTokens is not one of the multi-valued attributes add takes"
DEMO_CONFIG = str(Path(__file__).resolve().parent.parent / "demo" / "gnap.json")


def plan():
    return [
        {"when": "create", "path": f"{BASE}/admin-api/applications/create", "why": "register", "body": {}},
        {"when": "exists", "path": f"{BASE}/admin-api/applications/add", "why": "add gnapFinishUri",
         "body": {"application": "c", "attribute": "gnapFinishUri", "value": "https://rp/finish"}},
        {"when": "exists", "path": f"{BASE}/admin-api/applications/add", "why": "add gnapBearerTokens",
         "body": {"application": "c", "attribute": "gnapBearerTokens", "value": "false"}},
    ]


class ApplyExistingTests(unittest.TestCase):
    def test_a_single_valued_attribute_is_set_when_add_refuses_it(self):
        sent = []

        def api(path, body):
            sent.append((path, body["attribute"]))
            if path == "/applications/add" and body["attribute"] == "gnapBearerTokens":
                return {"body": {"ok": False, "errors": [SINGLE]}}
            if path == "/applications/add":
                return {"body": {"ok": False, "errors": ["the value is already there"]}}
            return {"body": {"ok": True}}

        configure_iya_sts.apply_existing(api, plan(), BASE)
        self.assertEqual(sent, [
            ("/applications/add", "gnapFinishUri"),
            ("/applications/add", "gnapBearerTokens"),
            ("/applications/set", "gnapBearerTokens"),
        ])

    def test_a_set_that_is_refused_too_stops_the_run(self):
        def api(path, body):
            if body["attribute"] == "gnapBearerTokens":
                return {"body": {"ok": False, "errors": [SINGLE if path.endswith("/add") else "not a boolean"]}}
            return {"body": {"ok": True}}

        with self.assertRaises(RuntimeError) as raised:
            configure_iya_sts.apply_existing(api, plan(), BASE)
        self.assertIn("add gnapBearerTokens", str(raised.exception))

    def test_any_other_refusal_is_not_retried(self):
        sent = []

        def api(path, body):
            sent.append(path)
            return {"body": {"ok": False, "errors": ["the application does not exist"]}}

        with self.assertRaises(RuntimeError):
            configure_iya_sts.apply_existing(api, plan(), BASE)
        self.assertEqual(sent, ["/applications/add"])


class TestAttributeTests(unittest.TestCase):
    def files(self):
        return configure_iya_sts.files_of(DEMO_CONFIG, "")

    def test_the_plan_defines_and_sets_attr1_for_the_test_user_without_pep(self):
        calls = configure_iya_sts.plan_for(self.files(), BASE, "gnap-caep-risc-csharp-demo-user", "{}")
        attribute = [call for call in calls if call["when"] == "attribute"]
        self.assertEqual([call["path"] for call in attribute], [
            f"{BASE}/admin-api/policies/define-person-attribute",
            f"{BASE}/admin-api/users/set-attribute",
        ])
        self.assertEqual(attribute[0]["body"]["name"], "attr1")
        self.assertEqual(attribute[1]["body"], {"user": "gnap-caep-risc-csharp-demo-user", "attribute": "attr1", "value": "abc123"})

    def test_no_test_user_no_attribute_calls(self):
        calls = configure_iya_sts.plan_for(self.files(), BASE, None, "{}")
        self.assertFalse([call for call in calls if call["when"] == "attribute"])

    def test_dry_run_lists_the_attribute_calls(self):
        out = io.StringIO()
        saved = os.environ.pop("PORT", None)
        try:
            with contextlib.redirect_stdout(out):
                self.assertEqual(configure_iya_sts.main(["--config", DEMO_CONFIG, "--dry-run"]), 0)
        finally:
            if saved is not None:
                os.environ["PORT"] = saved
        text = out.getvalue()
        self.assertIn("/admin-api/policies/define-person-attribute  # attribute:", text)
        self.assertIn("/admin-api/users/set-attribute  # attribute: give gnap-caep-risc-csharp-demo-user attr1=abc123", text)

    def test_attr1_is_set_with_or_without_pep(self):
        source = Path(configure_iya_sts.__file__).read_text(encoding="utf-8")
        self.assertNotIn('if args["pep"]:\n            set_test_attribute', source)
        self.assertIn("set_test_attribute(api, args[\"test_user\"])", source)


if __name__ == "__main__":
    unittest.main()
