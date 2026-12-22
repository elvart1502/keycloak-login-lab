# Keycloak OIDC Login Lab

[![login-lab-tests](https://github.com/elvart1502/keycloak-login-lab/actions/workflows/test.yml/badge.svg)](https://github.com/elvart1502/keycloak-login-lab/actions/workflows/test.yml)

A login lab that tests OAuth 2.0 and OpenID Connect end to end (authorization code flow with PKCE), checks token signatures, and reproduces common login failures. It includes a [troubleshooting runbook](outputs/runbook.md) built from the observed responses.

Open-source Keycloak 26.0.7, running locally. No paid services. Test data only.

## Results at a glance

Every push runs the full suite on GitHub Actions against a fresh Keycloak server (see the badge above). The most recent run passed all 11 tests. The full output is in [`outputs/test_results.txt`](outputs/test_results.txt).

| Area | What the tests check |
|---|---|
| Discovery | Issuer is correct, and PKCE S256 is advertised |
| Happy path | Login returns a code; the ID token has the right issuer, audience, nonce, and expiry; the RS256 signature verifies |
| Tampering | A changed ID token fails signature verification |
| Userinfo | A real access token works; a garbage token returns 401 |
| SAML | The realm publishes SAML metadata (full SAML login not yet tested) |
| Failure modes | Bad redirect URI, wrong password, disabled user, wrong PKCE verifier, reused code, missing `openid` scope |

The runbook, [`outputs/runbook.md`](outputs/runbook.md), covers nine login problems. Each entry lists the symptom, what it means, how to check it, and the fix. The responses behind it are in [`outputs/observed_responses.json`](outputs/observed_responses.json).

## Run it yourself

With Docker:

```bash
docker compose up -d                       # starts Keycloak on http://localhost:8080
pip install cryptography
python3 setup_realm.py                     # creates the lab realm, client, and users
python3 -m unittest discover -s tests -v   # runs the 11 tests
docker compose down
```

Without Docker, start Keycloak 26.0.7 yourself (`bin/kc.sh start-dev --http-port=8080`) with `KC_BOOTSTRAP_ADMIN_USERNAME` and `KC_BOOTSTRAP_ADMIN_PASSWORD` set, then run the same two Python commands.

## Files

```
setup_realm.py                 creates the lab realm, PKCE client, and users
tests/test_oidc_flow.py        11 tests: happy path, tampering, and failure modes
docker-compose.yml             local Keycloak in one command
.github/workflows/test.yml     runs the suite on every push
outputs/runbook.md             troubleshooting runbook
outputs/observed_responses.json   what Keycloak returned in each failure case
outputs/test_results.txt       latest test run output
```

## Limits

- Local development mode only. Not hardened, and not for production.
- Test passwords are in the setup script on purpose. They only work against this local lab.
- Full SAML login and one-time-code MFA are next steps, not done.
