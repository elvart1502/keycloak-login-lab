# Keycloak OIDC Login Lab

A local identity lab that tests OAuth 2.0 and OpenID Connect login end to end (authorization code flow with PKCE), checks token signatures, and reproduces common login failures. Includes a troubleshooting runbook built from the observed responses.

Everything runs locally on open-source Keycloak. No paid services. Test data only.

## Run it

1. Start Keycloak 26.0.7 in development mode on port 8080. Set `KC_BOOTSTRAP_ADMIN_USERNAME` and `KC_BOOTSTRAP_ADMIN_PASSWORD` for the admin account. Then run:
   ```bash
   bin/kc.sh start-dev --http-port=8080
   ```
2. Create the lab realm, client, and users:
   ```bash
   python3 setup_realm.py
   ```
3. Run the tests (Python 3, plus the `cryptography` package for signature checks):
   ```bash
   pip install cryptography
   python3 -m unittest discover -s tests -v
   ```

## What it checks

| Area | Test |
|---|---|
| Discovery | Issuer is correct, and PKCE S256 is advertised |
| Happy path | Login returns a code; the ID token has the right issuer, audience, nonce, and expiry; the signature verifies |
| Tampering | A changed ID token fails signature verification |
| Userinfo | A real access token works; a garbage token returns 401 |
| SAML | The realm publishes SAML metadata (full SAML login is not tested yet) |
| Failure modes | Bad redirect URI, wrong password, disabled user, wrong PKCE verifier, reused code, missing `openid` scope |

## Files

```
setup_realm.py             creates the lab realm, client (PKCE), and users
tests/test_oidc_flow.py    11 tests: happy path, tampering, and failure modes
outputs/runbook.md         troubleshooting runbook built from the observed responses
outputs/observed_responses.json   what Keycloak actually returned in each case
```

## Limits

- Local development mode only. Not hardened, and not for production.
- Test passwords are in the setup script on purpose. They're local only.
- SAML login and one-time-code MFA are next steps, not done.
