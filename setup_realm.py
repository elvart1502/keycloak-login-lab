"""Create a lab realm in a local Keycloak for OIDC testing.

Creates realm 'lab' with:
  - client 'lab-web': public client, authorization code flow with PKCE (S256)
    redirect URI http://localhost:5000/callback
  - user 'alice' (enabled) and user 'bob' (disabled)

Local test passwords only. Run after starting Keycloak on http://localhost:8080.
Standard library only.
"""
import json
import os
import urllib.error
import urllib.parse
import urllib.request

BASE = os.environ.get("KC_URL", "http://localhost:8080")
ADMIN_USER = os.environ.get("KC_ADMIN_USER", "admin")
ADMIN_PASS = os.environ.get("KC_ADMIN_PASSWORD", "lab-admin-only-local")
REALM = "lab"
ALICE_PASS = "alice-lab-only-pass"
BOB_PASS = "bob-lab-only-pass"


def request(method, url, token=None, body=None, form=None):
    headers = {}
    data = None
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    elif body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            raw = resp.read()
            return resp.status, (json.loads(raw) if raw and raw[:1] in b"[{" else raw)
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def admin_token():
    status, body = request("POST", f"{BASE}/realms/master/protocol/openid-connect/token",
                           form={"grant_type": "password", "client_id": "admin-cli",
                                 "username": ADMIN_USER, "password": ADMIN_PASS})
    if status != 200:
        raise SystemExit(f"could not get admin token: HTTP {status}")
    return body["access_token"]


def main():
    token = admin_token()
    status, _ = request("GET", f"{BASE}/admin/realms/{REALM}", token=token)
    if status == 200:
        request("DELETE", f"{BASE}/admin/realms/{REALM}", token=token)
        print(f"deleted existing realm '{REALM}'")

    status, _ = request("POST", f"{BASE}/admin/realms", token=token,
                        body={"realm": REALM, "enabled": True})
    print(f"create realm: HTTP {status}")

    status, _ = request("POST", f"{BASE}/admin/realms/{REALM}/clients", token=token, body={
        "clientId": "lab-web",
        "publicClient": True,
        "standardFlowEnabled": True,
        "directAccessGrantsEnabled": False,
        "redirectUris": ["http://localhost:5000/callback"],
        "webOrigins": ["http://localhost:5000"],
        "attributes": {"pkce.code.challenge.method": "S256"},
    })
    print(f"create client lab-web: HTTP {status}")

    for username, password, enabled in (("alice", ALICE_PASS, True), ("bob", BOB_PASS, False)):
        status, _ = request("POST", f"{BASE}/admin/realms/{REALM}/users", token=token, body={
            "username": username,
            "enabled": enabled,
            "emailVerified": True,
            "email": f"{username}@lab.example",
            "firstName": username.title(),
            "lastName": "Tester",
            "credentials": [{"type": "password", "value": password, "temporary": False}],
        })
        print(f"create user {username} (enabled={enabled}): HTTP {status}")


if __name__ == "__main__":
    main()
