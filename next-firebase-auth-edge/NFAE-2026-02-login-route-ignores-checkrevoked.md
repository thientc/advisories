# NFAE-2026-02: Login route issues a new session for a revoked ID token although `checkRevoked` is on

- Product: awinogrodzki/next-firebase-auth-edge (https://github.com/awinogrodzki/next-firebase-auth-edge), npm `next-firebase-auth-edge`
- Reporter: thientc (VinSOC)
- Vendor status: contact requested on 2026-12-02 through public issue [#365](https://github.com/awinogrodzki/next-firebase-auth-edge/issues/365) (contact request only, no technical details). The repository has no `SECURITY.md` and GitHub private vulnerability reporting is not enabled.
- CVE: requested through VulDB on 2026-12-02 (submit #1130880), pending.

### Summary

The login route handled by `authMiddleware` (`loginPath`) accepts a Firebase ID token whose refresh tokens have been revoked, even when the app sets `checkRevoked: true`, and answers with a fresh session cookie. Someone holding an ID token from before a "sign out everywhere" or password reset can trade it for a new session that the middleware then accepts. I reproduced this on 1.12.1.

### Details

`authMiddleware` dispatches the login, logout and refresh-token paths at `src/next/middleware.ts:226-241`, before the `verifyIdToken(..., {checkRevoked})` call at `:262-265`. For `loginPath` it calls `setAuthCookies` (`:147`).

`setAuthCookies` calls `getCustomIdAndRefreshTokens(token, {appCheckToken, referer, dynamicCustomClaimsKeys})` (`src/next/cookies/index.ts:64`). `checkRevoked` is not among the options, and `SetAuthCookiesOptions` has no such field. Inside, `verifyIdToken(idToken, {referer})` runs with `checkRevoked` defaulting to `false` (`src/auth/index.ts:438`, `:504`), so the `validSince` lookup at `:407` never happens. A custom token is then minted for the uid and exchanged for a new ID token and refresh token. Their `auth_time` is later than the revocation, so every later check passes.

Nothing else on that path looks the user up: the verifier checks claims and signature, and the custom token is signed locally.

Two things I did not test. A disabled user should be refused by Firebase at the custom-token exchange, so I expect this to be limited to revocation. And with `checkRevoked` left at its default the same exchange would extend a revoked session past the usual one-hour limit, but I only ran the `checkRevoked: true` setup.

`refreshNextResponseCookiesWithToken` (`src/next/cookies/index.ts:284-290`) makes the same call without `checkRevoked`, and `refresh-credentials.mdx` shows it taking the token from the request's bearer header. It looks like the same problem; I did not run it.

Suggested fix: add `checkRevoked` to `SetAuthCookiesOptions` and pass it through `getCustomIdAndRefreshTokens` to `verifyIdToken`, and answer 401 on `TOKEN_REVOKED`, `USER_DISABLED` or `USER_NOT_FOUND`. With a local patch like that the same request got 401 and no cookie, while normal login, refresh and logout kept working.

### PoC

Setup: Next.js 16.4.6, next-firebase-auth-edge 1.12.1 from npm, Firebase Auth emulator, middleware as in the "Advanced usage" example with `checkRevoked: true`. `/profile` is a private page behind the middleware and `/api/login` is the `loginPath`.

1. Create a test user and sign in to get an ID token `T1`.
2. Send `T1` as a bearer token to `/api/login`. This sets session cookie `C0`, and `GET /profile` with `C0` returns the page.
3. As administrator, revoke the user's refresh tokens (`revokeRefreshTokens(uid)`).
4. Control: `GET /profile` with `C0` now redirects to `/login`.
5. Send `T1` to `/api/login` again, within its one-hour lifetime.

Result (uid shortened):

```
login(T1)                      -> 200, cookie C0
GET /profile with C0           -> 200, private page for uid Pb2H…
revoke, then lookup            -> validSince=1796055051
GET /profile with C0           -> 307, location: /login?redirect=%2Fprofile
login(T1) after the revocation -> 200, new cookie C1
GET /profile with C1           -> 200, private page for uid Pb2H…
```

The token in `C1` has `auth_time` 1796055053, two seconds after `validSince`. It reproduced three times on 1.12.1 with a fresh account each time, and once on 1.13.0-canary.1.

### Impact

Revoking refresh tokens is how an app ends all sessions of an account after a password reset or a suspected compromise. With `checkRevoked: true` the middleware enforces that for existing cookies, but the login route hands the holder of a pre-revocation ID token a new session. That session should last until the next revocation, password change or disable. I infer that from the timestamps and did not watch a refresh happen after expiry.

The attacker needs a valid, unexpired ID token of the victim first, for example from a stolen device or a log, and has at most an hour to use it. They get that one account with its existing role, nothing more.

### Affected versions

- Tested and affected: 1.12.1 (latest stable release) and 1.13.0-canary.1 (one run on the canary).
- Fixed in: no fixed release was known when this report was drafted.
- Other versions were not tested.

Tested on a local Next.js lab with synthetic accounts and data only; no live deployment was tested. Version tested: 1.12.1.

### Severity

CVSS 3.1 base score **4.8** (Medium): `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N`

- **AV:** The login path is an HTTP endpoint of the application
- **AC:** The attacker must already hold a stolen, unexpired ID token and use it inside its one-hour lifetime after the revocation
- **PR:** No account of the attacker is needed; the token belongs to the victim
- **UI:** No user action is needed for the request
- **S:** The effect stays inside the application that uses the library
- **C:** Read access continues for the one account whose token was stolen
- **I:** Write access continues for that same account only
- **A:** No availability effect

### CVE

Requested through VulDB on 2026-12-02, submit #1130880 (GitHub private reporting is not enabled on the repository).

Reported by thientc (VinSOC)
