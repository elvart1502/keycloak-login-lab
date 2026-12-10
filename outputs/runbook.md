# Login troubleshooting runbook (OIDC authorization code + PKCE)

Each entry was reproduced in the lab test suite. The observed responses are in `observed_responses.json`.

| # | Symptom the user or app sees | What it means | How to check | Fix |
|---|---|---|---|---|
| 1 | Keycloak shows an error page mentioning `redirect_uri`, HTTP 400, no login form | The app's redirect URI isn't on the client's allowed list | Compare the URI in the request with the client's Valid Redirect URIs, character for character (scheme, port, path, trailing slash) | Add the exact URI to the client. Don't use a wildcard in production. |
| 2 | Login page says "Invalid username or password" | Wrong credentials, or an account that's locked out | Check the user in the admin console; check brute-force detection events | Reset the password through the approved process. Don't share credentials. |
| 3 | Login page says the account is disabled | The user's enabled flag is off, usually after an offboarding or a policy action | Check the user's Enabled setting and the admin event log | Re-enable only with an approved request. A disabled account is often a leaver. |
| 4 | Token request fails with `invalid_grant`, "PKCE verification failed: Code mismatch" | The app sent a code verifier that doesn't match the challenge from the login request | Check that the app saves the verifier per login and sends the same one at the token step. Check that the challenge method is S256 on both steps. | Store the verifier for the session. Don't regenerate it between steps. |
| 5 | Token request fails with `invalid_grant`, "Code not valid" | The authorization code was already used, or it expired | Look for two callbacks for one login (a refresh, a double submit, or a retry) | Make the callback single-use and idempotent. Codes are short-lived by design. |
| 6 | Login works, but there's no ID token | The `openid` scope is missing from the request | Read the scope parameter in the authorization request | Add `openid` to the scope. Without it, you get an access token only, not an identity. |
| 7 | Calls to the userinfo endpoint return 401 | The access token is expired, invalid, or from another client | Decode the token and check `exp`, `aud`, and `iss` | Refresh the token or log in again. Don't keep using an expired token. |
| 8 | The app rejects an ID token, or a forged one slips through | Signature checks fail (wrong key, or the token was changed) | Verify the RS256 signature against the realm's published keys (`/protocol/openid-connect/certs`), matching the `kid` in the token header | Always verify signature, issuer, audience, expiry, and nonce. A token that fails verification must be rejected. |
| 9 | Login page says "cookie not found. please make sure cookies are enabled" | The session cookie wasn't sent back with the login form | Check whether the app and Keycloak use the same host name (localhost vs 127.0.0.1 are different cookie scopes), and whether the browser or a proxy blocks third-party or cross-site cookies | Use the same host name for the whole flow. Check cookie SameSite and Secure settings behind a proxy. |

## Triage order

1. Get the exact error text and the HTTP status.
2. Find the step: the authorization request (before login), the login POST, or the token request.
3. Check the client configuration (redirect URIs, scopes, PKCE) before the user record.
4. Check the user's status only after the client checks pass.
5. Write down the fix and the test that proves it.

## Notes on this lab

- All users and passwords are local test data on a local Keycloak instance.
- SAML: the lab checks that Keycloak publishes SAML metadata. It doesn't run a full SAML login with a service provider. That's a next step.
- MFA: the lab doesn't test one-time codes. Adding them is a next step.
