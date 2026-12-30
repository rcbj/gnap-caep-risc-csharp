#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""Sign this demo in to a fresh iya-sts and confirm two Shared Signals events.

Starts the latest main branch of iya-sts in memory mode, with persistence and
clustering off and no request workers, unless IYA_STS_URL is already set
(IYA_STS_IMAGE starts a fresh container from that image instead of cloning and
building main). Registers the demo, signs in through it, emits a
credential-change and a session-revoked event, and requires the demo's
/live-status to show both, then emits RISC account-disabled for the test
account (risc.subjectFormat iss_sub: the person's sub, which the demo indexes
as the ID token's sub) and requires it to end the local session.

--pep (or LIVE_PEP=1) has the install script set the embedded PEP up in central
mode, checks /orders/42 and /attribute-protected, then runs the same image with
a local copy of that configuration and requires a policy change to arrive as
pep-policies-changed. --ui (or LIVE_UI=1) provisions with --pep local and drives
scripts/live_ui_browser.py in the Dockerfile ui-browser stage. The image command
stays the demo's own; this script does not replace it with a Python process.

The unit suite stays `docker build --target test`. This file is the live half.
It uses only the host's Python standard library and Docker; .NET never runs on
the host. The order is the one a person follows, in a copy of the repository
(the checkout is never written):

1. the client key and its self-signed certificate are made with openssl in the
   `tools` stage of the Dockerfile, as the invoking user;
2. the install script, `scripts/configure_iya_sts.py` (standard-library Python
   on the host), registers the demo and writes iya-sts's listener CA trust
   chain to the file demo/gnap.json's `tlsCa` names, demo/generated/idp-ca.pem;
3. the demo image is built, and carries that chain from build time;
4. the demo image runs with only the client key and certificate mounted, and
   with the start-time refresh off (TLS_CA_REFRESH=0), so the demo trusts
   iya-sts through the chain the image was built with.

This script does not fetch the CA for the demo, rewrite tlsCa, or mount a CA
over it. It reads the saved chain for its own HTTPS client, and checks that the
image holds the same file.

Do not bind port 3000, 8081, or 18481 to 18495. This script never removes
iya-sts-live-main, iya-sts-live-probe, or a container whose name starts with
sts. It removes only the containers it started, iya-sts-live-gnap-caep-risc-csharp
and gnap-caep-risc-csharp-live-demo.
"""

import base64
import email.message
import http.client
import http.cookiejar
import json
import os
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STS_REPO = "https://github.com/rcbj/iya-sts.git"
CAEP = "https://schemas.openid.net/secevent/caep/event-type/"
CREDENTIAL_CHANGE = CAEP + "credential-change"
SESSION_REVOKED = CAEP + "session-revoked"
RISC = "https://schemas.openid.net/secevent/risc/event-type/"
ACCOUNT_DISABLED = RISC + "account-disabled"
FORBIDDEN_PORTS = {3000, 8081, *range(18481, 18496)}
PROTECTED_CONTAINERS = {"iya-sts-live-main", "iya-sts-live-probe"}

PROFILE = {
    "repo": "gnap-caep-risc-csharp",
    "login_path": "/login",
    "status_path": "/live-status",
    "configure": ["python3", "scripts/configure_iya_sts.py"],
    "config_file": "demo/gnap.json",
    "password_env": "GNAP_DEMO_USER_PASSWORD",
    "test_user": "gnap-caep-risc-csharp-demo-user",
}

# --pep reads its names from the install script. That import does not load this library.
sys.path.insert(0, str(ROOT / "scripts"))
from configure_iya_sts import (  # noqa: E402
    PEP_EVENT, PEP_KEY, SSF_ROLES, TEST_ATTRIBUTE, orders_policy, user_attributes,
)

PEP_LOCAL_CONFIG = "gnap.pep-local.json"
DENIED_USER = "gnap-caep-risc-csharp-demo-denied"
DENIED_VALUE = "not-abc123"
POLICY_FIXTURE = ROOT / "tests" / "demo_orders_policy.xml"
PLAYWRIGHT_IMAGE = "mcr.microsoft.com/playwright/python:v1.49.0-noble"
UI_BROWSER_IMAGE = PROFILE["repo"] + "-live:ui-browser"


class LoopbackCookiePolicy(http.cookiejar.DefaultCookiePolicy):
    """Send a Secure cookie to loopback HTTP. Browsers do this for localhost."""

    def _loopback(self, request):
        host = (request.host or "").split(":")[0].strip("[]")
        return host in ("localhost", "127.0.0.1", "::1")

    def set_ok_secure(self, cookie, request):
        if cookie.secure and self._loopback(request):
            return True
        return http.cookiejar.DefaultCookiePolicy.set_ok_secure(self, cookie, request)

    def return_ok_secure(self, cookie, request):
        if cookie.secure and self._loopback(request):
            return True
        return http.cookiejar.DefaultCookiePolicy.return_ok_secure(self, cookie, request)


class _CookieResponse:
    def __init__(self, headers):
        self._headers = email.message.Message()
        for name, value in headers:
            self._headers[name] = value

    def info(self):
        return self._headers


class FormFinder(HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms = []
        self._form = None

    def handle_starttag(self, tag, attrs):
        found = {key.lower(): value for key, value in attrs}
        if tag == "form":
            self._form = {
                "action": found.get("action") or "",
                "method": (found.get("method") or "get").lower(),
                "fields": [],
            }
        elif tag == "input" and self._form is not None and found.get("name"):
            self._form["fields"].append((found["name"], found.get("value") or ""))

    def handle_endtag(self, tag):
        if tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None


class Client:
    def __init__(self, ca_file):
        self.jar = http.cookiejar.CookieJar(policy=LoopbackCookiePolicy())
        self.ssl = ssl.create_default_context(cafile=str(ca_file))
        self.ssl.minimum_version = ssl.TLSVersion.TLSv1_2

    def request(self, method, url, body=None, headers=None, timeout=60):
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ("http", "https"):
            raise RuntimeError(f"refusing {url}")
        port = parts.port or (443 if parts.scheme == "https" else 80)
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        target = urllib.request.Request(url, headers=headers or {}, method=method)
        self.jar.add_cookie_header(target)
        sent = {key.lower(): value for key, value in (headers or {}).items()}
        cookie = target.get_header("Cookie")
        if cookie and "cookie" not in sent:
            sent["cookie"] = cookie
        if body is not None and "content-length" not in sent:
            sent["content-length"] = str(len(body))
        if parts.scheme == "https":
            conn = http.client.HTTPSConnection(parts.hostname, port, context=self.ssl, timeout=timeout)
        else:
            conn = http.client.HTTPConnection(parts.hostname, port, timeout=timeout)
        try:
            conn.request(method, path, body=body, headers=sent)
            response = conn.getresponse()
            payload = response.read()
            header_pairs = response.getheaders()
        finally:
            conn.close()
        self.jar.extract_cookies(_CookieResponse(header_pairs), target)
        return response.status, header_pairs, payload


def header_map(pairs):
    found = {}
    for name, value in pairs:
        found.setdefault(name.lower(), []).append(value)
    return found


def one_header(pairs, name):
    values = header_map(pairs).get(name.lower()) or []
    return values[-1] if values else ""


def resolve_url(base, location):
    return urllib.parse.urljoin(base, location)


def origin_of(url):
    parts = urllib.parse.urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


def path_of(url):
    return urllib.parse.urlsplit(url).path or "/"


def query_of(url):
    return urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)


def run(command, **kwargs):
    print("+ " + " ".join(command), flush=True)
    completed = subprocess.run(command, check=False, text=True, **kwargs)
    if completed.returncode != 0:
        if completed.stdout:
            print(completed.stdout, flush=True)
        if completed.stderr:
            print(completed.stderr, file=sys.stderr, flush=True)
        raise RuntimeError(f"{command[0]} exited {completed.returncode}")
    return completed


def docker(*args, **kwargs):
    return run(["docker", *args], **kwargs)


def docker_rm(name):
    if not name:
        return
    if name in PROTECTED_CONTAINERS or name.startswith("sts"):
        raise RuntimeError(f"refusing to remove {name}")
    subprocess.run(["docker", "rm", "-f", name], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def wait_port(port, timeout):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), 2):
                return
        except OSError:
            time.sleep(1)
    raise RuntimeError(f"127.0.0.1:{port} did not accept a connection")


def wait_ready(origin, secret, timeout):
    """Wait until iya-sts mints an /admin-api token. Verification is off here: this only asks whether
    the listener is up. Nothing it receives is kept, and the demo's trust comes from the install script."""
    parts = urllib.parse.urlsplit(origin)
    body = urllib.parse.urlencode({
        "grant_type": "client_credentials",
        "scope": "admin:read admin:write",
        "resource": origin + "/admin-api",
    }).encode()
    basic = base64.b64encode(f"sts-api-client:{secret}".encode()).decode()
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            tls = ssl._create_unverified_context()
            tls.minimum_version = ssl.TLSVersion.TLSv1_2
            conn = http.client.HTTPSConnection(parts.hostname, parts.port or 443,
                                               context=tls, timeout=10)
            conn.request("POST", "/oauth2/token", body=body, headers={
                "content-type": "application/x-www-form-urlencoded",
                "authorization": f"Basic {basic}",
            })
            response = conn.getresponse()
            response.read()
            conn.close()
            if response.status == 200:
                return
            last = f"the token endpoint answered {response.status}"
        except OSError as err:
            last = str(err)
        time.sleep(2)
    raise RuntimeError(f"iya-sts at {origin} did not become ready: {last}")


def copy_context(dest):
    """A copy of the repository's tracked and untracked-but-not-ignored files: the build context and
    the demo directory the install script writes into. The checkout itself is never written."""
    listed = subprocess.run(
        ["git", "-C", str(ROOT), "ls-files", "-co", "--exclude-standard", "-z"],
        check=True, capture_output=True,
    ).stdout.decode("utf-8").split("\0")
    for name in listed:
        if not name or name.startswith("demo/generated/"):
            continue
        source = ROOT / name
        if not source.is_file():
            continue
        target = dest / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)


def _swap_origin(value, origin):
    parts = urllib.parse.urlsplit(value)
    base = urllib.parse.urlsplit(origin)
    return urllib.parse.urlunsplit((base.scheme, base.netloc, parts.path or "", parts.query, parts.fragment))


def _localhost_8081(value):
    parts = urllib.parse.urlsplit(value)
    return parts.scheme == "https" and (parts.hostname or "") == "localhost" and (parts.port or 443) == 8081


def rewrite_config(source, dest, sts_origin, demo_origin):
    raw = json.loads(source.read_text(encoding="utf-8"))
    sts = sts_origin.rstrip("/")
    demo = demo_origin.rstrip("/")
    for key in ("grantEndpoint", "transmitterIssuer", "idTokenIssuer"):
        value = raw.get(key)
        if isinstance(value, str) and _localhost_8081(value):
            raw[key] = _swap_origin(value, sts)
    finish = raw.get("finishUri")
    if isinstance(finish, str) and finish:
        parts = urllib.parse.urlsplit(finish)
        if (parts.hostname or "") in ("localhost", "127.0.0.1", "::1"):
            raw["finishUri"] = demo + (parts.path or "/")
    display = raw.get("display")
    if isinstance(display, dict):
        uri = display.get("uri")
        if isinstance(uri, str) and uri:
            parts = urllib.parse.urlsplit(uri)
            if (parts.hostname or "") in ("localhost", "127.0.0.1", "::1"):
                display["uri"] = demo + (parts.path or "/")
                raw["display"] = display
    ssf = raw.get("ssf")
    if not isinstance(ssf, dict):
        ssf = {}
    transmitter = ssf.get("transmitter")
    if isinstance(transmitter, str) and _localhost_8081(transmitter):
        ssf["transmitter"] = _swap_origin(transmitter, sts).rstrip("/") or sts
    elif not transmitter:
        ssf["transmitter"] = sts
    ssf["pollIntervalMs"] = 1000
    raw["ssf"] = ssf
    dest.write_text(json.dumps(raw, indent=2) + "\n", encoding="utf-8")


def json_body(payload):
    try:
        parsed = json.loads(payload.decode() if payload else "{}")
    except json.JSONDecodeError:
        return None
    return parsed if isinstance(parsed, dict) else None


def autopost_form(payload):
    parser = FormFinder()
    try:
        parser.feed(payload.decode("utf-8", "replace"))
    except Exception:
        return None
    for form in parser.forms:
        names = {name for name, _value in form["fields"]}
        if names.intersection({"SAMLResponse", "wresult"}) and form["method"] == "post":
            return form
    return None


class Driver:
    # No request is traced. The sign-in posts the password, and every URL and
    # status after that post comes from its answers, so a trace line would log
    # values derived from it. A failure still raises with what went wrong.
    def __init__(self, client, sts_origin, demo_origin, username, password):
        self.client = client
        self.sts_origin = sts_origin.rstrip("/")
        self.demo_origin = demo_origin.rstrip("/")
        self.username = username
        self.password = password

    def sts(self, url):
        return origin_of(url).rstrip("/") == self.sts_origin

    def get(self, url):
        status, headers, payload = self.client.request("GET", url, headers={"accept": "text/html,application/json"})
        return status, headers, payload

    def post_json(self, url, body, csrf):
        raw = json.dumps(body).encode()
        status, headers, payload = self.client.request("POST", url, body=raw, headers={
            "accept": "application/json",
            "content-type": "application/json",
            "origin": self.sts_origin,
            "x-csrf-token": csrf,
        })
        return status, headers, payload

    def open_view(self, shell_url, api_url):
        status, headers, payload = self.get(shell_url)
        if status in (301, 302, 303, 307, 308):
            return {"redirect": resolve_url(shell_url, one_header(headers, "location"))}
        view_status, _headers, view_payload = self.client.request("GET", api_url, headers={"accept": "application/json"})
        parsed = json_body(view_payload) or {}
        if view_status in (301, 302, 303, 307, 308):
            return {"redirect": resolve_url(api_url, one_header(_headers, "location"))}
        if not parsed.get("csrf"):
            snippet = (view_payload or payload or b"")[:400].decode("utf-8", "replace")
            raise RuntimeError(f"{api_url} answered {view_status} without a csrf token: {snippet}")
        return {"view": parsed.get("view") or {}, "csrf": parsed["csrf"], "json": parsed}

    def act(self, url):
        """One sign-in step. Returns the next absolute URL, or None when the demo has the browser."""
        status, headers, payload = self.get(url)
        if status in (301, 302, 303, 307, 308):
            return resolve_url(url, one_header(headers, "location"))
        path = path_of(url)
        query = query_of(url)
        if self.sts(url) and path.startswith("/authn/login"):
            pending = (query.get("authn") or [""])[0]
            opened = self.open_view(url, f"{self.sts_origin}/authn-api/pending/{urllib.parse.quote(pending)}")
            if opened.get("redirect"):
                return opened["redirect"]
            posted, post_headers, post_body = self.post_json(
                f"{self.sts_origin}/authn-api/pending/{urllib.parse.quote(pending)}/password",
                {"username": self.username, "password": self.password},
                opened["csrf"],
            )
            return self.after_act(url, posted, post_headers, post_body)
        if self.sts(url) and path.startswith("/oauth2/consent"):
            pending = (query.get("consent") or [""])[0]
            opened = self.open_view(url, f"{self.sts_origin}/authn-api/consent/{urllib.parse.quote(pending)}")
            if opened.get("redirect"):
                return opened["redirect"]
            posted, post_headers, post_body = self.post_json(
                f"{self.sts_origin}/authn-api/consent/{urllib.parse.quote(pending)}",
                {"action": "allow"},
                opened["csrf"],
            )
            return self.after_act(url, posted, post_headers, post_body)
        if self.sts(url) and (path.startswith("/authn/mfa-setup") or path.startswith("/authn/post-login")):
            return self.skip_step(url, path)
        if self.sts(url) and path.startswith("/gnap/approve/"):
            return self.approve_gnap(url)
        form = autopost_form(payload) if status == 200 else None
        if form:
            action = resolve_url(url, form["action"])
            encoded = urllib.parse.urlencode(form["fields"]).encode()
            posted, post_headers, _post_body = self.client.request("POST", action, body=encoded, headers={
                "content-type": "application/x-www-form-urlencoded",
                "origin": origin_of(url),
            })
            if posted in (301, 302, 303, 307, 308):
                return resolve_url(action, one_header(post_headers, "location"))
            if origin_of(action).rstrip("/") == self.demo_origin:
                return None
            raise RuntimeError(f"the auto-posted form stayed at {action} ({posted})")
        if origin_of(url).rstrip("/") == self.demo_origin and status < 400:
            return None
        snippet = payload[:500].decode("utf-8", "replace")
        raise RuntimeError(f"the sign-in stopped at {status} {url}: {snippet}")

    def after_act(self, url, status, headers, payload):
        parsed = json_body(payload) or {}
        if status in (301, 302, 303, 307, 308):
            return resolve_url(url, one_header(headers, "location"))
        if parsed.get("location"):
            nxt = parsed.get("next")
            step = parsed.get("step")
            location = resolve_url(self.sts_origin + "/", parsed["location"])
            if nxt == "mfa" and step == "enrol":
                return self.skip_step(location, path_of(location))
            return location
        if parsed.get("ok") is False:
            raise RuntimeError(f"the sign-in act was refused: {json.dumps(parsed)[:500]}")
        snippet = payload[:500].decode("utf-8", "replace")
        raise RuntimeError(f"the sign-in act answered {status} without a location: {snippet}")

    def skip_step(self, url, path):
        query = query_of(url)
        pending = (query.get("mfa") or query.get("authn") or [""])[0]
        if not pending:
            parts = [part for part in path.split("/") if part]
            pending = parts[-1] if parts else ""
        page = "post-login" if path.startswith("/authn/post-login") else "setup"
        operation = "post-login/skip" if page == "post-login" else "skip"
        opened = self.open_view(url, f"{self.sts_origin}/authn-api/mfa/{urllib.parse.quote(pending)}?page={page}")
        if opened.get("redirect"):
            return opened["redirect"]
        view = opened["view"]
        optional = page == "post-login" or (isinstance(view.get("setup"), dict) and view["setup"].get("optional"))
        if not optional:
            raise RuntimeError(f"a required step is in the way at {url}")
        posted, post_headers, post_body = self.post_json(
            f"{self.sts_origin}/authn-api/mfa/{urllib.parse.quote(pending)}/{operation}",
            {},
            opened["csrf"],
        )
        return self.after_act(url, posted, post_headers, post_body)

    def approve_gnap(self, url):
        approval_id = path_of(url).rstrip("/").split("/")[-1]
        opened = self.open_view(url, f"{self.sts_origin}/gnap-api/approve/{urllib.parse.quote(approval_id)}")
        if opened.get("redirect"):
            return opened["redirect"]
        view = opened["view"]
        rights = []
        for token in view.get("tokens") or []:
            for right in token.get("rights") or []:
                if right.get("field"):
                    rights.append(right["field"])
        body = {"action": "allow", "right": rights}
        if view.get("subject"):
            body["subject"] = "yes"
        # The approval names what it approves: the view's digest of what the page drew, which iya-sts
        # compares with the request as it is now and refuses (409) where they differ.
        if view.get("shown"):
            body["shown"] = view["shown"]
        posted, post_headers, post_body = self.post_json(
            f"{self.sts_origin}/gnap-api/approve/{urllib.parse.quote(approval_id)}",
            body,
            opened["csrf"],
        )
        return self.after_act(url, posted, post_headers, post_body)

    def sign_in(self):
        url = self.demo_origin + PROFILE["login_path"]
        for _hop in range(24):
            nxt = self.act(url)
            if not nxt:
                return
            url = nxt
        raise RuntimeError(f"the sign-in did not finish; last URL {url}")

    def status(self):
        status, _headers, payload = self.client.request(
            "GET", self.demo_origin + PROFILE["status_path"], headers={"accept": "application/json"}
        )
        parsed = json_body(payload)
        if status != 200 or not isinstance(parsed, dict):
            raise RuntimeError(f"/live-status answered {status}: {payload[:300]!r}")
        return parsed


def mint_admin(client, sts_origin, secret):
    raw = urllib.parse.urlencode({
        "grant_type": "client_credentials",
        "scope": "admin:read admin:write",
        "resource": sts_origin + "/admin-api",
    }).encode()
    token = base64.b64encode(f"sts-api-client:{secret}".encode()).decode()
    status, _headers, payload = client.request("POST", sts_origin + "/oauth2/token", body=raw, headers={
        "content-type": "application/x-www-form-urlencoded",
        "authorization": f"Basic {token}",
        "accept": "application/json",
    })
    parsed = json_body(payload) or {}
    if status != 200 or not isinstance(parsed.get("access_token"), str):
        raise RuntimeError(f"the admin token request answered {status}: {json.dumps(parsed)[:300]}")
    return parsed["access_token"]


def admin_json(client, sts_origin, token, method, path, body=None):
    headers = {"accept": "application/json", "authorization": f"Bearer {token}"}
    raw = None
    if body is not None:
        raw = json.dumps(body).encode()
        headers["content-type"] = "application/json"
    status, _headers, payload = client.request(method, sts_origin + path, body=raw, headers=headers)
    parsed = json_body(payload)
    if parsed is None:
        raise RuntimeError(f"{method} {path} answered {status} with non-JSON: {payload[:300]!r}")
    return status, parsed


def session_id_for(client, sts_origin, token, username):
    deadline = time.time() + 20
    while time.time() < deadline:
        _status, parsed = admin_json(client, sts_origin, token, "GET", "/admin-api/caep")
        sessions = parsed.get("sessions") or []
        for row in sessions:
            if str(row.get("username") or "") == username and str(row.get("state") or "") != "revoked":
                found = row.get("sessionId")
                if found:
                    return str(found)
        time.sleep(1)
    raise RuntimeError(f"no CAEP session for {username}: {json.dumps(sessions)[:500]}")


def emit(client, sts_origin, token, session_id, event_type):
    status, parsed = admin_json(client, sts_origin, token, "POST", "/admin-api/caep/emit", {
        "session_id": session_id,
        "type": event_type,
        "initiating_entity": "admin",
    })
    if status != 200 or parsed.get("ok") is False:
        raise RuntimeError(f"emitting {event_type} answered {status}: {json.dumps(parsed)[:500]}")
    message = str(parsed.get("message") or "")
    if "Nothing was sent" in message:
        raise RuntimeError(f"emitting {event_type} reached no stream: {message}")
    print(f"emitted {event_type}: {message or json.dumps(parsed)[:200]}", flush=True)


def emit_risc(client, sts_origin, token, username, event_type):
    # iya-sts names a RISC account subject in risc.subjectFormat, iss_sub by
    # default: the person's sub, which is the person the demo indexes.
    status, parsed = admin_json(client, sts_origin, token, "POST", "/admin-api/risc/emit", {
        "account_id": username,
        "type": event_type,
    })
    if status != 200 or parsed.get("ok") is False:
        raise RuntimeError(f"emitting RISC {event_type} answered {status}: {json.dumps(parsed)[:500]}")
    message = str(parsed.get("message") or "")
    if "Nothing was sent" in message:
        raise RuntimeError(f"emitting RISC {event_type} reached no stream: {message}")
    print(f"emitted RISC {event_type}: {message or json.dumps(parsed)[:200]}", flush=True)


def wait_for(driver, predicate, what):
    deadline = time.time() + 30
    last = None
    while time.time() < deadline:
        last = driver.status()
        if predicate(last):
            return last
        time.sleep(1)
    raise RuntimeError(f"timed out waiting for {what}: {json.dumps(last)[:600]}")


def add_denied_user(client, sts_origin, token, password):
    """gnap-caep-risc-csharp-demo-denied, in the first user's groups, with attr1=not-abc123."""
    admin_ok(client, sts_origin, token, "/admin-api/users/create", {
        "username": DENIED_USER, "invent": False, "credential": "password",
        "password": password, "passwordConfirm": password, "attributes": user_attributes(DENIED_USER),
    }, f"the denied test user {DENIED_USER}")
    for role in SSF_ROLES:
        admin_ok(client, sts_origin, token, "/admin-api/groups/add-member",
                 {"group": role["group"], "member": DENIED_USER}, f"{DENIED_USER} in {role['group']}")
    admin_ok(client, sts_origin, token, "/admin-api/users/set-attribute",
             {"user": DENIED_USER, "attribute": TEST_ATTRIBUTE, "value": DENIED_VALUE},
             f"{DENIED_USER} has {TEST_ATTRIBUTE}={DENIED_VALUE}")


def admin_ok(client, sts_origin, token, path, body, what):
    status, parsed = admin_json(client, sts_origin, token, "POST", path, body)
    if status != 200 or parsed.get("ok") is False:
        raise RuntimeError(f"{what}: POST {path} answered {status}: {json.dumps(parsed)[:500]}")
    print(f"{what}: {status}", flush=True)
    return parsed


def own_policy_name(client, sts_origin, token, application):
    status, page = admin_json(client, sts_origin, token, "GET",
                              "/admin-api/applications?application=" + urllib.parse.quote(application, safe=""))
    fga = ((page.get("page") or {}).get("fga") or {}) if status == 200 else {}
    name = (fga.get("policy") or {}).get("name") or fga.get("reference")
    if not name:
        raise RuntimeError(f"{application}'s page names no policy of its own: {json.dumps(fga)[:400]}")
    return name


def stored_xacml(client, sts_origin, token, name):
    status, parsed = admin_json(client, sts_origin, token, "GET", "/admin-api/xacml/editor?policy=" + urllib.parse.quote(name))
    document = parsed.get("document") if status == 200 else None
    if not isinstance(document, str) or not document:
        raise RuntimeError(f"the editor gave no document for {name}: {status}")
    return document.rstrip("\n").split("\n")


def policy_matches_fixture(client, sts_origin, token, application):
    """Whether iya-sts stored the install script's ALFA as tests/demo_orders_policy.xml."""
    stored = stored_xacml(client, sts_origin, token, own_policy_name(client, sts_origin, token, application))
    fixture = POLICY_FIXTURE.read_text(encoding="utf-8").rstrip("\n").split("\n")
    if stored != fixture:
        print(f"iya-sts stored other XACML than {POLICY_FIXTURE.relative_to(ROOT)}:\n" + "\n".join(stored), flush=True)
    return stored == fixture


def flip_policy(client, sts_origin, token, application):
    """The application's own policy now denies read too. The realm root is not touched."""
    name = own_policy_name(client, sts_origin, token, application)
    admin_ok(client, sts_origin, token, "/admin-api/xacml/import-alfa",
             {"name": name, "alfa": orders_policy("gnapdemolocked", "deny")}, f"{name} now denies read on order")


def local_copy(config, dest):
    """The install script wrote a central pep section. This copy says local."""
    raw = json.loads(config.read_text(encoding="utf-8"))
    if not isinstance(raw.get("pep"), dict) or raw["pep"].get("mode") != "central":
        raise RuntimeError(f"the install script did not write a central pep section: {json.dumps(raw.get('pep'))}")
    raw["pep"] = dict(raw["pep"], mode="local")
    dest.write_text(json.dumps(raw, indent=2) + "\n", encoding="utf-8")


def protected_page(driver, method, path):
    status, _headers, payload = driver.client.request(
        method, driver.demo_origin + path, body=b"" if method == "POST" else None, headers={"accept": "text/html"},
    )
    print(f"{method} {status} demo {path} as {driver.username}", flush=True)
    return status, payload


def pep_state(driver):
    return driver.status().get("pep") or {}


def pep_checks(driver, mode, denied=None):
    """GET /orders/42 is 200 and POST is 403. GET /attribute-protected is 200
    for the allowed user and 403 for the denied one, whose GET /orders/42 is 200."""
    deadline = time.time() + 60
    state = {}
    while time.time() < deadline:
        state = pep_state(driver)
        if state.get("registered") and (mode == "central" or state.get("holdsPolicy")):
            break
        time.sleep(1)
    else:
        raise RuntimeError(f"the {mode} PEP did not get ready: {json.dumps(state)[:600]}")
    read_status, read_body = protected_page(driver, "GET", "/orders/42")
    write_status, write_body = protected_page(driver, "POST", "/orders/42")
    attr_status, attr_body = protected_page(driver, "GET", "/attribute-protected")
    checks = {
        "mode": state.get("mode"),
        "registered": bool(state.get("registered")),
        "readIs200": read_status == 200,
        "writeIs403": write_status == 403,
        "attributeProtected": {"allowedUser": attr_status},
    }
    if mode == "local":
        checks["policyCount"] = state.get("policyCount")
    if read_status != 200 or write_status != 403:
        why = (read_body if read_status != 200 else write_body)[:400].decode("utf-8", "replace")
        raise RuntimeError(
            f"{mode}: GET /orders/42 answered {read_status}, POST {write_status}: {why}; pep {json.dumps(pep_state(driver))[:600]}"
        )
    failures = []
    if attr_status != 200 or b"The PEP permitted it" not in attr_body:
        failures.append(
            f"GET /attribute-protected answered {attr_status} for {driver.username}: {attr_body[:400].decode('utf-8', 'replace')}"
        )
    if denied is not None:
        denied_status, denied_body = protected_page(denied, "GET", "/attribute-protected")
        denied_read, _ = protected_page(denied, "GET", "/orders/42")
        checks["attributeProtected"]["deniedUser"] = denied_status
        checks["deniedUserReadIs200"] = denied_read == 200
        if denied_status != 403 or b"The PEP denied it" not in denied_body:
            failures.append(
                f"GET /attribute-protected answered {denied_status} for {denied.username}: {denied_body[:400].decode('utf-8', 'replace')}"
            )
        if denied_read != 200:
            failures.append(f"GET /orders/42 answered {denied_read} for {denied.username}")
    if failures:
        raise RuntimeError(f"{mode}: " + "; ".join(failures) + f"; pep {json.dumps(pep_state(driver))[:600]}")
    return checks


def flip_check(driver, client, sts_origin, token, application):
    """local: the application's own policy moves to deny read, and the PEP hears pep-policies-changed."""
    before = pep_state(driver)
    events_before = sum(1 for item in driver.status().get("events") or [] if item.get("type") == PEP_EVENT)
    flipped_at = time.time()
    flip_policy(client, sts_origin, token, application)
    limit = float(os.environ.get("PEP_FLIP_TIMEOUT") or 30)
    status = None
    while time.time() - flipped_at < limit:
        status, _body = protected_page(driver, "GET", "/orders/42")
        if status == 403:
            break
        time.sleep(1)
    after = driver.status()
    state = after.get("pep") or {}
    events = sum(1 for item in after.get("events") or [] if item.get("type") == PEP_EVENT)
    result = {
        "readIs403AfterFlip": status == 403,
        "seconds": round(time.time() - flipped_at, 1),
        "eventReceived": events > events_before or (state.get("eventsReceived") or 0) > (before.get("eventsReceived") or 0),
        "syncTokenMoved": bool(state.get("syncToken")) and state.get("syncToken") != before.get("syncToken"),
    }
    result["via"] = "event" if result["eventReceived"] and result["readIs403AfterFlip"] and result["seconds"] < 300 else "poll"
    if status != 403 or result["via"] != "event":
        raise RuntimeError(f"local: after the flip {json.dumps(result)}; pep {json.dumps(state)[:600]}")
    return result


def run_demo(image, demo_name, demo_port, demo_origin, mounts, env=None):
    """A fresh demo container. mounts are read-only files. The image command is left as it is."""
    docker_rm(demo_name)
    args = ["run", "-d", "--name", demo_name, "--network", "host"]
    for source, target in mounts:
        args += ["-v", f"{source}:{target}:ro"]
    args += ["-e", f"PORT={demo_port}", "-e", f"PUBLIC_URL={demo_origin}", "-e", "TLS_CA_REFRESH=0"]
    for name, value in (env or {}).items():
        args += ["-e", f"{name}={value}"]
    docker(*args, image)
    deadline = time.time() + 90
    while time.time() < deadline:
        try:
            conn = http.client.HTTPConnection("127.0.0.1", demo_port, timeout=3)
            conn.request("GET", "/healthz")
            response = conn.getresponse()
            body = response.read()
            conn.close()
            if response.status == 200 and body == b"ok":
                return
        except OSError:
            pass
        time.sleep(1)
    logs = subprocess.run(["docker", "logs", demo_name], check=False, text=True, capture_output=True)
    if logs.stdout:
        print(logs.stdout, flush=True)
    if logs.stderr:
        print(logs.stderr, file=sys.stderr, flush=True)
    raise RuntimeError("the demo /healthz did not answer ok")


def prepare_sts(sts_port, secret):
    given = os.environ.get("IYA_STS_URL", "").rstrip("/")
    if given:
        print(f"using {given}", flush=True)
        return given, None
    if sts_port in FORBIDDEN_PORTS:
        raise SystemExit(f"refusing to bind port {sts_port}")
    image = os.environ.get("IYA_STS_IMAGE", "")
    source = os.environ.get("IYA_STS_SRC", "")
    cloned = None
    if not image:
        if not source:
            cloned = tempfile.mkdtemp(prefix="iya-sts-main-")
            run(["git", "clone", "--depth", "1", "--branch", "main", STS_REPO, cloned])
            run(["git", "-C", cloned, "submodule", "update", "--init", "--recursive"])
            source = cloned
        image = "iya-sts-live:main"
        docker("build", "-t", image, source)
    name = "iya-sts-live-" + PROFILE["repo"]
    docker_rm(name)
    env = os.environ.copy()
    env["STS_ADMIN_API_CLIENT_SECRET"] = secret
    docker(
        "run", "-d", "--name", name,
        "-p", f"127.0.0.1:{sts_port}:{sts_port}",
        "-e", f"STS_PORT={sts_port}",
        "-e", "STS_PERSISTENCE_MODE=memory",
        "-e", "STS_CLUSTER_MODE=off",
        "-e", "STS_WORKERS_REQUEST_COUNT=0",
        "-e", "STS_WORKERS_SURFACE_COUNT=0",
        "-e", "STS_ADMIN_API_CLIENT_SECRET",
        "-e", "STS_LOG_LEVEL=info",
        image,
        env=env,
    )
    return f"https://127.0.0.1:{sts_port}", name


def as_me():
    """Run a container as the invoking user, so the files it writes in the work directory are ours."""
    if hasattr(os, "getuid"):
        return ["--user", f"{os.getuid()}:{os.getgid()}"]
    return []


def generate_key(image, work):
    """A P-256 key and a self-signed certificate at the paths demo/gnap.json names, made with openssl in
    the tools image. GNAP's mtls proof registers this certificate by value. `work` is the demo directory."""
    script = (
        "set -e; mkdir -p /work/generated; "
        "openssl ecparam -name prime256v1 -genkey -noout -out /work/generated/client.ec.pem; "
        "openssl pkcs8 -topk8 -nocrypt -in /work/generated/client.ec.pem -out /work/generated/client.key; "
        "rm /work/generated/client.ec.pem; "
        "openssl req -new -x509 -key /work/generated/client.key -out /work/generated/client.crt "
        "-days 1095 -subj /CN=gnap-caep-risc-csharp-demo "
        "-addext basicConstraints=critical,CA:FALSE -addext keyUsage=critical,digitalSignature"
    )
    docker("run", "--rm", *as_me(), "-v", f"{work}:/work", image, "sh", "-c", script)


def configure_demo(work, sts_origin, demo_origin, demo_port, username, password, secret, pep=None):
    """Register the demo with the host's python3. The script uses only the standard library.

    The client key already exists. pep, when set, is central or local and is passed as --pep.
    """
    env = os.environ.copy()
    env["ADMIN_API_CLIENT_SECRET"] = secret
    env[PROFILE["password_env"]] = password
    env["PUBLIC_URL"] = demo_origin
    env["PORT"] = str(demo_port)
    command = [
        *PROFILE["configure"],
        "--config", str(work / "demo" / "gnap.json"),
        "--idp", sts_origin,
        "--public-url", demo_origin,
        "--test-user", username,
    ]
    if pep:
        command += ["--pep", pep]
    completed = run(
        command,
        cwd=str(ROOT),
        env=env,
        capture_output=True,
    )
    if completed.stdout:
        print(completed.stdout, flush=True)
    if completed.stderr:
        print(completed.stderr, file=sys.stderr, flush=True)


def main():
    pep = "--pep" in sys.argv[1:] or os.environ.get("LIVE_PEP", "") in ("1", "true", "yes")
    sts_port = int(os.environ.get("LIVE_STS_PORT") or 18523)
    demo_port = int(os.environ.get("LIVE_DEMO_PORT") or 18623)
    sts_given = bool(os.environ.get("IYA_STS_URL", "").strip())
    bound = [demo_port] if sts_given else [sts_port, demo_port]
    if any(port in FORBIDDEN_PORTS for port in bound) or len(set(bound)) != len(bound):
        raise SystemExit("LIVE_STS_PORT and LIVE_DEMO_PORT must not bind 3000, 8081, or 18481 to 18495")
    secret = os.environ.get("ADMIN_API_CLIENT_SECRET") or os.environ.get("STS_ADMIN_API_CLIENT_SECRET") or secrets.token_urlsafe(24)
    password = os.environ.get(PROFILE["password_env"]) or secrets.token_urlsafe(18)
    denied_password = secrets.token_urlsafe(18) if pep else ""
    username = PROFILE["test_user"]
    sts_origin, sts_name = prepare_sts(sts_port, secret)
    demo_origin = f"http://127.0.0.1:{demo_port}"
    demo_name = PROFILE["repo"] + "-live-demo"
    image = PROFILE["repo"] + "-live:demo"
    tools = PROFILE["repo"] + "-live:tools"
    work = Path(tempfile.mkdtemp(prefix=PROFILE["repo"] + "-live-"))
    try:
        context = work / "context"
        copy_context(context)
        demo_dir = context / "demo"
        config = demo_dir / "gnap.json"
        rewrite_config(ROOT / PROFILE["config_file"], config, sts_origin, demo_origin)
        raw = json.loads(config.read_text(encoding="utf-8"))
        tls_ca = demo_dir / str(raw.get("tlsCa") or "")
        if not str(raw.get("tlsCa") or "").startswith("generated/"):
            raise RuntimeError(f"{PROFILE['config_file']} tlsCa must name a file under demo/generated")
        wait_port(urllib.parse.urlsplit(sts_origin).port or 443, 120)
        wait_ready(sts_origin, secret, 180)
        # 1. The client key, made in the tools stage, which does not need the chain.
        docker("build", "--target", "tools", "-t", tools, str(context))
        generate_key(tools, demo_dir)
        # 2. The install script registers the demo and writes the chain to the tlsCa file.
        #    The client key from step 1 already exists; --pep is optional and comes after it.
        configure_demo(context, sts_origin, demo_origin, demo_port, username, password, secret,
                       pep="central" if pep else None)
        if not tls_ca.is_file() or "BEGIN CERTIFICATE" not in tls_ca.read_text(encoding="utf-8"):
            raise RuntimeError(f"the install script did not write the trust chain to {raw.get('tlsCa')}")
        pep_key = demo_dir / PEP_KEY
        application = json.loads(config.read_text(encoding="utf-8")).get("application")
        if pep:
            if not pep_key.is_file():
                raise RuntimeError("the install script did not make the PEP's key")
            local_copy(config, demo_dir / PEP_LOCAL_CONFIG)
        # 3. The demo image carries that chain from build time.
        docker("build", "-t", image, str(context))
        baked = subprocess.run(
            ["docker", "run", "--rm", "--entrypoint", "cat", image, "/app/demo/" + raw["tlsCa"]],
            check=False, capture_output=True,
        )
        if baked.returncode != 0 or baked.stdout != tls_ca.read_bytes():
            raise RuntimeError(f"the demo image does not carry the saved trust chain at /app/demo/{raw['tlsCa']}")
        print(f"the demo image carries the trust chain at /app/demo/{raw['tlsCa']}", flush=True)
        listed = subprocess.run(
            ["docker", "run", "--rm", "--entrypoint", "ls", image, "-A", "/app/demo/generated"],
            check=False, capture_output=True, text=True,
        )
        names = (listed.stdout or "").split()
        if listed.returncode != 0 or names != [Path(raw["tlsCa"]).name]:
            raise RuntimeError(f"the demo image's /app/demo/generated holds {names}, not only the trust chain")
        # 4. The demo runs with the client key and certificate mounted, and the PEP key when --pep.
        #    The image command is the demo's own.
        mounts = [
            (demo_dir / "generated" / "client.key", "/app/demo/generated/client.key"),
            (demo_dir / "generated" / "client.crt", "/app/demo/generated/client.crt"),
        ]
        if pep:
            mounts.append((pep_key, "/app/demo/" + PEP_KEY))
        run_demo(image, demo_name, demo_port, demo_origin, mounts)
        client = Client(tls_ca)
        pep_result = {}
        if pep:
            token = mint_admin(client, sts_origin, secret)
            add_denied_user(client, sts_origin, token, denied_password)
            pep_result = {
                "application": application,
                "storedXacmlIsTheUnitFixture": policy_matches_fixture(client, sts_origin, token, application),
            }
        driver = Driver(client, sts_origin, demo_origin, username, password)
        driver.sign_in()
        signed_in = wait_for(
            driver,
            lambda row: row.get("signedIn") is True and "polling" in str(row.get("receiver") or ""),
            "a signed-in demo polling its stream",
        )
        print(f"signed in as {signed_in.get('subject')}; {signed_in.get('receiver')}", flush=True)
        central = None
        if pep:
            denied = Driver(Client(tls_ca), sts_origin, demo_origin, DENIED_USER, denied_password)
            denied.sign_in()
            central = pep_checks(driver, "central", denied)
        token = mint_admin(client, sts_origin, secret)
        session_id = session_id_for(client, sts_origin, token, username)
        emit(client, sts_origin, token, session_id, "credential-change")
        wait_for(
            driver,
            lambda row: row.get("signedIn") is True and any(
                item.get("type") == CREDENTIAL_CHANGE for item in row.get("events") or []
            ),
            "credential-change while still signed in",
        )
        emit(client, sts_origin, token, session_id, "session-revoked")
        # The session-revoked names the sign-on session, which the demo may not
        # have indexed: it is required to be received, not to end anything.
        wait_for(
            driver,
            lambda row: any(item.get("type") == SESSION_REVOKED for item in row.get("events") or []),
            "session-revoked to be received",
        )
        # A matched ending event: account-disabled names the person the demo
        # indexed, so the receiver ends the session.
        emit_risc(client, sts_origin, token, username, "account-disabled")
        finished = wait_for(
            driver,
            lambda row: row.get("signedIn") is False and any(
                item.get("type") == ACCOUNT_DISABLED for item in row.get("events") or []
            ),
            "account-disabled to end the local session",
        )
        result = {
            "ok": True,
            "subject": signed_in.get("subject"),
            "tlsCaInImage": True,
            "events": finished.get("events"),
        }
        if pep:
            pep_result["central"] = central
            # An unacknowledged session-revoked or account-disabled SET must not be redelivered onto the local sign-in.
            time.sleep(5)
            run_demo(image, demo_name, demo_port, demo_origin, mounts,
                     env={"GNAP_CONFIG": "/app/demo/" + PEP_LOCAL_CONFIG})
            local_driver = Driver(Client(tls_ca), sts_origin, demo_origin, username, password)
            local_driver.sign_in()
            wait_for(
                local_driver,
                lambda row: row.get("signedIn") is True and "polling" in str(row.get("receiver") or ""),
                "a signed-in local-mode demo polling its stream",
            )
            local_denied = Driver(Client(tls_ca), sts_origin, demo_origin, DENIED_USER, denied_password)
            local_denied.sign_in()
            local = pep_checks(local_driver, "local", local_denied)
            token = mint_admin(client, sts_origin, secret)
            local["policyChange"] = flip_check(local_driver, client, sts_origin, token, application)
            pep_result["local"] = local
            result["pep"] = pep_result
            result["ok"] = pep_result["storedXacmlIsTheUnitFixture"]
        print(json.dumps(result, indent=2))
        if not result["ok"]:
            raise RuntimeError(f"iya-sts stored other XACML than {POLICY_FIXTURE.relative_to(ROOT)} (printed above)")
    finally:
        docker_rm(demo_name)
        if sts_name:
            docker_rm(sts_name)
        shutil.rmtree(work, ignore_errors=True)


def run_browser(demo_origin, out, users):
    """scripts/live_ui_browser.py in the ui-browser image. Passwords travel as -e NAME."""
    name = PROFILE["repo"] + "-live-ui-browser"
    docker_rm(name)
    env = os.environ.copy()
    args = [
        "docker", "run", "--rm", "--name", name, "--network", "host", "--ipc", "host",
        *as_me(),
        "-e", "HOME=/tmp", "-e", f"DEMO_URL={demo_origin}", "-e", "UI_OUT=/out",
        "-v", f"{out}:/out",
    ]
    for role, (user, password) in users.items():
        env[f"UI_{role.upper()}_SECRET"] = password
        args += ["-e", f"UI_{role.upper()}_USER={user}", "-e", f"UI_{role.upper()}_SECRET"]
    args += [UI_BROWSER_IMAGE]
    print("+ " + " ".join(args), flush=True)
    completed = subprocess.run(args, check=False, text=True, env=env)
    summary = out / "summary.json"
    return completed.returncode, (json.loads(summary.read_text(encoding="utf-8")) if summary.exists() else None)


def ui_main():
    sts_port = int(os.environ.get("LIVE_STS_PORT") or 18523)
    demo_port = int(os.environ.get("LIVE_DEMO_PORT") or 18623)
    if sts_port in FORBIDDEN_PORTS or demo_port in FORBIDDEN_PORTS or sts_port == demo_port:
        raise SystemExit("LIVE_STS_PORT and LIVE_DEMO_PORT must not bind 3000, 8081, or 18481 to 18495")
    if os.environ.get("IYA_STS_URL", "").strip():
        raise SystemExit("--ui starts its own fresh iya-sts; unset IYA_STS_URL")
    secret = os.environ.get("ADMIN_API_CLIENT_SECRET") or os.environ.get("STS_ADMIN_API_CLIENT_SECRET") or secrets.token_urlsafe(24)
    password = os.environ.get(PROFILE["password_env"]) or secrets.token_urlsafe(18)
    denied_password = secrets.token_urlsafe(18)
    username = PROFILE["test_user"]
    out = Path(os.environ.get("LIVE_UI_OUT") or tempfile.mkdtemp(prefix=PROFILE["repo"] + "-ui-out-")).resolve()
    out.mkdir(parents=True, exist_ok=True)
    sts_origin, sts_name = prepare_sts(sts_port, secret)
    demo_origin = f"http://127.0.0.1:{demo_port}"
    demo_name = PROFILE["repo"] + "-live-demo"
    image = PROFILE["repo"] + "-live:demo"
    tools = PROFILE["repo"] + "-live:tools"
    work = Path(tempfile.mkdtemp(prefix=PROFILE["repo"] + "-ui-"))
    try:
        context = work / "context"
        copy_context(context)
        demo_dir = context / "demo"
        config = demo_dir / "gnap.json"
        rewrite_config(ROOT / PROFILE["config_file"], config, sts_origin, demo_origin)
        raw = json.loads(config.read_text(encoding="utf-8"))
        tls_ca = demo_dir / str(raw.get("tlsCa") or "")
        wait_port(urllib.parse.urlsplit(sts_origin).port or 443, 120)
        wait_ready(sts_origin, secret, 180)
        docker("build", "--target", "tools", "-t", tools, str(context))
        generate_key(tools, demo_dir)
        configure_demo(context, sts_origin, demo_origin, demo_port, username, password, secret, pep="local")
        written = json.loads(config.read_text(encoding="utf-8")).get("pep") or {}
        if written.get("mode") != "local":
            raise RuntimeError(f"the install script did not write a local pep section: {json.dumps(written)}")
        application = json.loads(config.read_text(encoding="utf-8"))["application"]
        client = Client(tls_ca)
        token = mint_admin(client, sts_origin, secret)
        add_denied_user(client, sts_origin, token, denied_password)
        docker("build", "-t", image, str(context))
        mounts = [
            (demo_dir / "generated" / "client.key", "/app/demo/generated/client.key"),
            (demo_dir / "generated" / "client.crt", "/app/demo/generated/client.crt"),
            (demo_dir / PEP_KEY, "/app/demo/" + PEP_KEY),
        ]
        run_demo(image, demo_name, demo_port, demo_origin, mounts)
        docker("build", "--target", "ui-browser", "-t", UI_BROWSER_IMAGE, str(context))
        code, summary = run_browser(
            demo_origin, out, {"allowed": (username, password), "denied": (DENIED_USER, denied_password)},
        )
        result = {
            "ok": code == 0 and bool(summary) and summary.get("ok") is True,
            "application": application,
            "pepMode": "local",
            "browser": PLAYWRIGHT_IMAGE,
            "out": str(out),
            "ui": summary or {"error": f"the browser exited {code} without a summary"},
        }
        print(json.dumps(result, indent=2))
        if not result["ok"]:
            raise RuntimeError(f"the UI run failed ({code}); screenshots in {out}")
    finally:
        docker_rm(demo_name)
        if sts_name:
            docker_rm(sts_name)
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    try:
        if "--ui" in sys.argv[1:] or os.environ.get("LIVE_UI", "") in ("1", "true", "yes"):
            ui_main()
        else:
            main()
    except Exception as err:
        print(str(err), file=sys.stderr)
        sys.exit(1)
