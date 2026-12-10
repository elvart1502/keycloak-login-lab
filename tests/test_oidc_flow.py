"""OIDC authorization code + PKCE tests against a local Keycloak (realm 'lab').

Covers the happy path (login, tokens, claims, signature) and the failure cases
seen in access support work (bad redirect URI, wrong password, disabled user,
wrong PKCE verifier, reused code, missing openid scope, tampered token).

Prerequisites: Keycloak running on http://localhost:8080 and setup_realm.py run once.
Run from the project folder:  python3 -m unittest discover -s tests -v
Observed responses are saved to outputs/observed_responses.json for the runbook.
"""
import base64
import hashlib
import json
import os
import secrets
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

BASE = os.environ.get("KC_URL", "http://localhost:8080")
REALM_URL = f"{BASE}/realms/lab"
AUTH_URL = f"{REALM_URL}/protocol/openid-connect/auth"
TOKEN_URL = f"{REALM_URL}/protocol/openid-connect/token"
USERINFO_URL = f"{REALM_URL}/protocol/openid-connect/userinfo"
CERTS_URL = f"{REALM_URL}/protocol/openid-connect/certs"
SAML_DESCRIPTOR_URL = f"{REALM_URL}/protocol/saml/descriptor"
CLIENT_ID = "lab-web"
REDIRECT = "http://localhost:5000/callback"
ALICE = ("alice", "alice-lab-only-pass")
BOB = ("bob", "bob-lab-only-pass")

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "outputs")
os.makedirs(OUT, exist_ok=True)
OBSERVED = {}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Stop at redirects so we can read the code in the Location header."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class LoginFormParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.action = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form" and a.get("id") == "kc-form-login":
            self.action = a.get("action")


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def send(opener, req, cookies=None):
    """Send a request, carrying and storing session cookies explicitly.

    http.cookiejar does not keep cookies for 'localhost', so the lab keeps its own jar.
    """
    if cookies:
        req.add_header("Cookie", "; ".join(f"{k}={v}" for k, v in cookies.items()))
    try:
        with opener.open(req, timeout=20) as r:
            status, resp_headers, body = r.status, r.headers, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        status, resp_headers, body = e.code, e.headers, e.read().decode(errors="replace")
    if cookies is not None:
        for raw in resp_headers.get_all("Set-Cookie") or []:
            name, _, rest = raw.partition("=")
            cookies[name.strip()] = rest.split(";")[0]
    return status, dict(resp_headers), body


def decode_jwt(token):
    header_b, payload_b, sig_b = token.split(".")
    return (json.loads(b64url_decode(header_b)), json.loads(b64url_decode(payload_b)),
            f"{header_b}.{payload_b}".encode(), b64url_decode(sig_b))


def verify_signature(token):
    """Verify an RS256 ID token against the realm's published keys."""
    header, _, signed, sig = decode_jwt(token)
    jwks = json.loads(urllib.request.urlopen(CERTS_URL, timeout=20).read())
    key = next(k for k in jwks["keys"] if k["kid"] == header["kid"])
    n = int.from_bytes(b64url_decode(key["n"]), "big")
    e = int.from_bytes(b64url_decode(key["e"]), "big")
    public = rsa.RSAPublicNumbers(e, n).public_key()
    try:
        public.verify(sig, signed, padding.PKCS1v15(), hashes.SHA256())
        return True
    except InvalidSignature:
        return False


class OidcFlow:
    """Drives the browser-style login: GET auth page, POST credentials, read the redirect."""

    def __init__(self):
        self.cookies = {}
        self.opener = urllib.request.build_opener(NoRedirect)

    def start(self, scope="openid profile", redirect=REDIRECT, verifier=None):
        verifier = verifier or b64url(secrets.token_bytes(32))
        challenge = b64url(hashlib.sha256(verifier.encode()).digest())
        params = {
            "client_id": CLIENT_ID, "redirect_uri": redirect, "response_type": "code",
            "scope": scope, "state": secrets.token_urlsafe(8), "nonce": secrets.token_urlsafe(8),
            "code_challenge": challenge, "code_challenge_method": "S256",
        }
        status, _, body = send(self.opener, urllib.request.Request(
            f"{AUTH_URL}?{urllib.parse.urlencode(params)}"), self.cookies)
        parser = LoginFormParser()
        parser.feed(body)
        return {"params": params, "verifier": verifier, "login_status": status,
                "form_action": parser.action and __import__("html").unescape(parser.action)}

    def submit(self, flow, username, password):
        status, headers, body = send(self.opener, urllib.request.Request(
            flow["form_action"], method="POST",
            data=urllib.parse.urlencode({"username": username, "password": password,
                                         "credentialId": ""}).encode(),
            headers={"Content-Type": "application/x-www-form-urlencoded"}), self.cookies)
        location = headers.get("Location", "")
        return {"status": status, "location": location, "body": body}

    def token(self, code, verifier, redirect=REDIRECT, client=CLIENT_ID):
        data = urllib.parse.urlencode({
            "grant_type": "authorization_code", "code": code, "redirect_uri": redirect,
            "client_id": client, "code_verifier": verifier}).encode()
        status, _, body = send(self.opener, urllib.request.Request(
            TOKEN_URL, data=data, headers={"Content-Type": "application/x-www-form-urlencoded"}))
        return status, json.loads(body)


def code_from_location(location):
    q = urllib.parse.parse_qs(urllib.parse.urlparse(location).query)
    return q.get("code", [None])[0]


def record(name, value):
    OBSERVED[name] = value


def tearDownModule():
    with open(os.path.join(OUT, "observed_responses.json"), "w") as f:
        json.dump(OBSERVED, f, indent=2, sort_keys=True)


class HappyPathTests(unittest.TestCase):
    def test_discovery_advertises_pkce_s256(self):
        disc = json.loads(urllib.request.urlopen(f"{REALM_URL}/.well-known/openid-configuration",
                                                 timeout=20).read())
        self.assertEqual(disc["issuer"], REALM_URL)
        self.assertIn("S256", disc["code_challenge_methods_supported"])

    def test_login_returns_code_and_valid_tokens(self):
        flow = OidcFlow()
        start = flow.start()
        self.assertEqual(start["login_status"], 200)
        result = flow.submit(start, *ALICE)
        self.assertEqual(result["status"], 302)
        code = code_from_location(result["location"])
        self.assertTrue(code, result["location"])

        status, tokens = flow.token(code, start["verifier"])
        self.assertEqual(status, 200, tokens)
        self.assertIn("id_token", tokens)
        self.assertIn("access_token", tokens)

        _, claims, _, _ = decode_jwt(tokens["id_token"])
        self.assertEqual(claims["iss"], REALM_URL)
        self.assertEqual(claims["aud"], CLIENT_ID)
        self.assertEqual(claims["nonce"], start["params"]["nonce"])
        self.assertEqual(claims["preferred_username"], "alice")
        self.assertGreater(claims["exp"], time.time())
        self.assertTrue(verify_signature(tokens["id_token"]))
        record("happy_path_claims_checked", sorted(["iss", "aud", "nonce", "exp", "preferred_username"]))

    def test_tampered_id_token_fails_signature(self):
        flow = OidcFlow()
        start = flow.start()
        code = code_from_location(flow.submit(start, *ALICE)["location"])
        _, tokens = flow.token(code, start["verifier"])
        header_b, payload_b, sig_b = tokens["id_token"].split(".")
        claims = json.loads(b64url_decode(payload_b))
        claims["preferred_username"] = "admin"
        forged = ".".join([header_b, b64url(json.dumps(claims).encode()), sig_b])
        self.assertFalse(verify_signature(forged))

    def test_userinfo_accepts_real_token_and_rejects_garbage(self):
        flow = OidcFlow()
        start = flow.start()
        code = code_from_location(flow.submit(start, *ALICE)["location"])
        _, tokens = flow.token(code, start["verifier"])
        req = urllib.request.Request(USERINFO_URL, headers={"Authorization": f"Bearer {tokens['access_token']}"})
        with flow.opener.open(req, timeout=20) as r:
            self.assertEqual(json.loads(r.read())["preferred_username"], "alice")
        bad = urllib.request.Request(USERINFO_URL, headers={"Authorization": "Bearer not-a-token"})
        status, _, body = send(flow.opener, bad)
        self.assertEqual(status, 401)
        record("userinfo_bad_token", {"status": status, "body": body[:200]})

    def test_saml_metadata_is_published(self):
        status, _, body = send(OidcFlow().opener, urllib.request.Request(SAML_DESCRIPTOR_URL))
        self.assertEqual(status, 200)
        self.assertIn("EntityDescriptor", body)


class FailureModeTests(unittest.TestCase):
    """Each test reproduces a support scenario and records what the user or admin sees."""

    def test_unregistered_redirect_uri_is_rejected(self):
        flow = OidcFlow()
        start = flow.start(redirect="http://localhost:5000/not-registered")
        body = start["login_status"], start.get("form_action")
        status, _, page = send(flow.opener, urllib.request.Request(
            AUTH_URL + "?" + urllib.parse.urlencode(start["params"])))
        self.assertIn(status, (400, 200))
        self.assertIn("redirect_uri", page.lower())
        self.assertNotIn("code=", page)
        record("unregistered_redirect_uri", {"status": status, "mentions_redirect_uri": True, "start": body[0]})

    def test_wrong_password_gives_no_code(self):
        flow = OidcFlow()
        start = flow.start()
        result = flow.submit(start, "alice", "wrong-password")
        self.assertEqual(result["status"], 200)
        self.assertFalse(code_from_location(result["location"]))
        self.assertIn("Invalid username or password", result["body"])
        record("wrong_password", {"status": result["status"], "message": "Invalid username or password"})

    def test_disabled_user_cannot_log_in(self):
        flow = OidcFlow()
        start = flow.start()
        result = flow.submit(start, *BOB)
        self.assertFalse(code_from_location(result["location"]))
        self.assertIn("disabled", result["body"].lower())
        record("disabled_user", {"status": result["status"], "message_contains": "disabled"})

    def test_wrong_pkce_verifier_is_rejected(self):
        flow = OidcFlow()
        start = flow.start()
        code = code_from_location(flow.submit(start, *ALICE)["location"])
        status, body = flow.token(code, "a-different-verifier-value-1234567890abcdefghij")
        self.assertEqual(status, 400)
        self.assertEqual(body["error"], "invalid_grant")
        record("wrong_pkce_verifier", {"status": status, "error": body["error"],
                                       "description": body.get("error_description")})

    def test_authorization_code_cannot_be_reused(self):
        flow = OidcFlow()
        start = flow.start()
        code = code_from_location(flow.submit(start, *ALICE)["location"])
        first_status, _ = flow.token(code, start["verifier"])
        second_status, body = flow.token(code, start["verifier"])
        self.assertEqual(first_status, 200)
        self.assertEqual(second_status, 400)
        self.assertEqual(body["error"], "invalid_grant")
        record("reused_code", {"first": first_status, "second": second_status,
                               "error": body["error"], "description": body.get("error_description")})

    def test_missing_openid_scope_gives_no_id_token(self):
        flow = OidcFlow()
        start = flow.start(scope="profile")
        code = code_from_location(flow.submit(start, *ALICE)["location"])
        self.assertTrue(code)
        status, tokens = flow.token(code, start["verifier"])
        self.assertEqual(status, 200)
        self.assertNotIn("id_token", tokens)
        record("missing_openid_scope", {"status": status, "id_token_present": "id_token" in tokens})


if __name__ == "__main__":
    unittest.main()
