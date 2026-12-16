# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT

"""The install script's Iya-Transaction-ID, with the HTTP layer stubbed.

    python3 -m unittest discover -s scripts -p 'test_*.py'
"""

import contextlib
import io
import json
import unittest
from unittest import mock

import configure_iya_sts

BASE = "https://sts.example/realm/r1"
INDEX = {"operations": [
    {"method": "GET", "path": "/admin-api", "operationId": "getIndex", "transaction": None},
    {"method": "POST", "path": "/admin-api/roles/add-member", "operationId": "addRoleMember", "transaction": {"type": "api"}},
    {"method": "POST", "path": "/admin-api/users/set-password", "operationId": "setUserPassword", "transaction": {"type": "api"}},
    {"method": "POST", "path": "/admin-api/config/set", "operationId": "setConfig", "transaction": None},
]}


class Answer:
    def __init__(self, status, body):
        self.status = status
        self.body = json.dumps(body)


class Server:
    """A stub /admin-api. create: 'ok', 'forbidden' (an older iya-sts) or 'down'; enforce: on or warn."""

    def __init__(self, create="ok", enforce="on", index=True):
        self.create = create
        self.enforce = enforce
        self.index = index
        self.calls = []
        self.issued = []

    def send(self, url, method, headers, body):
        path = url[len(BASE):]
        self.calls.append({"method": method, "path": path, "headers": dict(headers), "body": body})
        token = headers.get("authorization")
        if path == "/admin-api":
            return Answer(200, INDEX) if self.index else Answer(404, {"error": "not_found"})
        if path == "/admin-api/transactions":
            if self.create == "forbidden":
                return Answer(403, {"error": "transaction_forbidden"})
            if self.create == "down":
                return Answer(500, {"error": "server_error"})
            identifier = f"txn-{len(self.issued) + 1}"
            self.issued.append({"id": identifier, "token": token, "operation": json.loads(body)["operation"], "used": False})
            return Answer(200, {"ok": True, "transactionId": identifier, "statusHandle": "handle-secret", "type": "api"})
        marked = path in ("/admin-api/roles/add-member", "/admin-api/users/set-password")
        sent = headers.get(configure_iya_sts.TRANSACTION_HEADER)
        if marked:
            good = next((one for one in self.issued if one["id"] == sent and not one["used"] and one["token"] == token), None)
            if good is not None:
                good["used"] = True
            elif self.enforce == "on":
                return Answer(400, {"error": "transaction_required"})
        return Answer(200, {"ok": True})


def make(server):
    minted = []

    def mint(scope):
        minted.append(scope)
        return f"token-{len(minted)}"

    with mock.patch.object(configure_iya_sts, "_send", server.send):
        api = configure_iya_sts.admin_api(BASE, mint)
    return api, minted


class TransactionIdTests(unittest.TestCase):
    def run_api(self, server, calls):
        api, _ = make(server)
        out = io.StringIO()
        with mock.patch.object(configure_iya_sts, "_send", server.send), contextlib.redirect_stdout(out):
            answers = [api(path, body, method, security) for path, body, method, security in calls]
        return answers, out.getvalue()

    def sent(self, server, path):
        return [call for call in server.calls if call["path"] == path]

    def test_a_marked_call_carries_the_header_and_an_unmarked_one_does_not(self):
        server = Server()
        answers, _ = self.run_api(server, [
            ("/roles/add-member", {"role": "SSF_READ"}, "POST", False),
            ("/config/set", {"key": "k"}, "POST", False),
        ])
        self.assertTrue(all(answer["body"]["ok"] for answer in answers))
        [marked] = self.sent(server, "/admin-api/roles/add-member")
        [unmarked] = self.sent(server, "/admin-api/config/set")
        self.assertEqual(marked["headers"][configure_iya_sts.TRANSACTION_HEADER], "txn-1")
        self.assertNotIn(configure_iya_sts.TRANSACTION_HEADER, unmarked["headers"])
        self.assertEqual(server.issued[0]["operation"], "addRoleMember")
        self.assertEqual(len(self.sent(server, "/admin-api")), 1)

    def test_each_call_gets_a_fresh_identifier_made_with_its_own_token(self):
        server = Server()
        self.run_api(server, [
            ("/roles/add-member", {"role": "SSF_READ"}, "POST", False),
            ("/roles/add-member", {"role": "SSF_MANAGE"}, "POST", False),
            ("/users/set-password", {"user": "u"}, "POST", True),
        ])
        ids = [call["headers"][configure_iya_sts.TRANSACTION_HEADER] for call in server.calls
               if configure_iya_sts.TRANSACTION_HEADER in call["headers"]]
        self.assertEqual(ids, ["txn-1", "txn-2", "txn-3"])
        self.assertTrue(all(one["used"] for one in server.issued))
        self.assertEqual(server.issued[2]["operation"], "setUserPassword")
        self.assertNotEqual(server.issued[2]["token"], server.issued[0]["token"])

    def test_an_older_iya_sts_is_called_without_the_header(self):
        server = Server(create="forbidden", enforce="warn")
        answers, out = self.run_api(server, [("/roles/add-member", {"role": "SSF_READ"}, "POST", False)])
        self.assertTrue(answers[0]["body"]["ok"])
        [call] = self.sent(server, "/admin-api/roles/add-member")
        self.assertNotIn(configure_iya_sts.TRANSACTION_HEADER, call["headers"])
        self.assertIn("no transaction identifier", out)

    def test_no_index_means_no_header(self):
        server = Server(index=False, enforce="warn")
        answers, _ = self.run_api(server, [("/roles/add-member", {"role": "SSF_READ"}, "POST", False)])
        self.assertTrue(answers[0]["body"]["ok"])
        self.assertEqual(self.sent(server, "/admin-api/transactions"), [])

    def test_transaction_required_without_an_identifier_says_what_to_do(self):
        server = Server(create="forbidden", enforce="on")
        with self.assertRaises(RuntimeError) as raised:
            self.run_api(server, [("/roles/add-member", {"role": "SSF_READ"}, "POST", False)])
        message = str(raised.exception)
        self.assertIn("rcbj/iya-sts#2761", message)
        self.assertIn("transactions.enforce", message)
        self.assertIn("warn", message)

    def test_the_identifier_and_status_handle_are_never_printed(self):
        server = Server()
        _, out = self.run_api(server, [("/roles/add-member", {"role": "SSF_READ"}, "POST", False)])
        self.assertNotIn("txn-1", out)
        self.assertNotIn("handle-secret", out)


if __name__ == "__main__":
    unittest.main()
