# NFAE-2026-01: `getTokens` accepts the session cookie of a disabled or revoked user

- Product: awinogrodzki/next-firebase-auth-edge (https://github.com/awinogrodzki/next-firebase-auth-edge), npm `next-firebase-auth-edge`
- Reporter: thientc (VinSOC)
- Vendor status: the behaviour is reported publicly in [issue #362](https://github.com/awinogrodzki/next-firebase-auth-edge/issues/362), opened by another user on 2026-10-02; I confirmed it there on 2026-12-01. The repository has no `SECURITY.md` and GitHub private vulnerability reporting is not enabled.
- CVE: requested through VulDB on 2026-12-01 (submit #1129352), pending.

### Summary

`getTokens`, `getApiRequestTokens` and `getTokensFromObject` only check the HMAC of the session cookie. The ID token inside is decoded, never verified, so its `exp`, revocation and the account's disabled flag are all ignored. On a route that `authMiddleware` doesn't guard (every `/api` route with the matcher from the docs), a user I had disabled in Firebase still got 200 with their uid on 1.12.1, and still did two minutes after the ID token had expired.

### Details

`getTokens` (`src/next/tokens.ts:46`) calls `getRequestCookiesTokens` (`:59`), which verifies the cookie signature, then `decodeJwt(tokens.idToken)` (`:61`) and returns the payload as `decodedToken`. `getApiRequestTokens` (`:95`) and `getTokensFromObject` (`:122`) are the same code.

The signed cookie has no expiry of its own (`src/next/cookies/builder/SingleCookieBuilder.ts:21-31`). `cookieSerializeOptions.maxAge` is only an instruction to the browser, so as far as I can tell from the code a copied cookie value keeps working here until `cookieSignatureKeys` are rotated.

The check that does verify is in `authMiddleware` (`src/next/middleware.ts:262-264`, `verifyIdToken` with `checkRevoked`). It only helps a route when:

- the route is in the `matcher`. The one in the docs, `'/((?!_next|favicon.ico|api|.*\\.).*)'`, excludes `/api`;
- `handleInvalidToken` / `handleError` actually block that path. Both default to `NextResponse.next()` (`middleware.ts:189`, `:217-220`), and `redirectToLogin` with `privatePaths` returns `next()` for paths not in the list (`:131-136`);
- `checkRevoked` is `true`. With the default, the middleware accepts a disabled user too until the token expires and the refresh fails.

I only ran the first case. The other two are from reading the code. Checking an app comes down to listing the call sites of the three functions and holding each route against these conditions.

The docs say `getTokens` is the way to "extract and validate user credentials" and that it "returns `null` if there are no authentication cookies or if the credentials have expired" (`docs/pages/docs/usage/server-components.mdx:3`). `app-router-api-routes.mdx` uses it as the identity check in a route handler. I know commit 910808ea removed the console warning about routes outside the middleware (issue #337), so maybe this is how you intend it to work. If so, the docs say something else, and I couldn't find a place that tells users `getTokens` must sit behind the middleware.

Fix I tried locally: in the three functions return `null` when `exp` has passed, and add a `checkRevoked` option that calls `verifyIdToken(idToken, {checkRevoked: true})` and maps `AuthError` to `null`. With that the disabled user got 401 and login, refresh and logout kept working. Note the `exp` check means an app that doesn't forward the refreshed request headers from the middleware sees `null` for one request after each hourly expiry.

### PoC

Setup: Next.js 16.4.6, next-firebase-auth-edge 1.12.1 from npm, Firebase Auth emulator. The middleware follows the "Advanced usage" example with `checkRevoked: true` and this matcher:

```js
matcher: ['/', '/((?!_next|favicon.ico|api|.*\\.).*)', '/api/login', '/api/logout', '/api/refresh-token']
```

`/profile` is a private page behind the middleware. `/api/whoami` is a route handler in the shape of the docs:

```js
export async function GET(request) {
  const tokens = await getTokens(request.cookies, authConfig);
  if (!tokens) return NextResponse.json({authenticated: false}, {status: 401});
  const d = tokens.decodedToken;
  return NextResponse.json({authenticated: true, uid: d.uid, exp: d.exp, now: Math.floor(Date.now() / 1000)});
}
```

`/api/notes` stores and lists notes under `decodedToken.uid` the same way, and `pages/api/whoami-pages` uses `getApiRequestTokens`.

Steps:

1. Create a test user, sign in, and send the ID token to `/api/login` to get the session cookie.
2. Baseline. Without a cookie, `GET /api/whoami` returns 401. With the cookie it returns 200. With one character of the cookie signature changed it returns 401.
3. As an administrator, disable the user and revoke the refresh tokens (`updateUser(uid, {disabled: true})` and `revokeRefreshTokens(uid)` in the Admin SDK).
4. Control. `GET /profile` with the cookie now redirects to `/login`, so the middleware rejects the session.
5. Send the same cookie to the routes that use `getTokens`.

Result after step 3 (uid shortened):

```
lookup                 -> {'localId': 'yNEv…', 'disabled': True, 'validSince': '1796055018'}
GET /profile           -> 307, location: /login?redirect=%2Fprofile
GET /api/whoami        -> 200 {"authenticated":true,"uid":"yNEv…",…}
GET /api/whoami-pages  -> 200 {"authenticated":true,"uid":"yNEv…",…}
POST /api/notes        -> 200 {"uid":"yNEv…","notes":[{"text":"note-1796055015-Hq7Lm2Xc",…}]}
```

Expired token: I logged a second test user in, disabled the account, waited for the ID token to expire and repeated step 5 once, 128 seconds after `exp`:

```
lookup                 -> {'localId': 'LKZVzbfY…', 'disabled': True}
GET /profile           -> 307, location: /login?redirect=%2Fprofile
GET /api/whoami        -> 200 {"authenticated":true,"uid":"LKZVzbfY…","exp":1796057658,"now":1796057786,…}
GET /api/whoami-pages  -> 200 {"authenticated":true,"uid":"LKZVzbfY…","exp":1796057658,"now":1796057786}
POST /api/notes        -> 200 {"uid":"LKZVzbfY…","notes":[{"text":"aged-note-Rw3Kp8Zd","at":1796057786}]}
```

The first case reproduced three times, twice with a fresh account. I ran the expired case once and didn't try longer ages.

### Impact

A disabled or revoked user goes on reading and writing through any route that relies on these functions, with whatever rights the account had. In my test that meant the user's own notes: after the account was disabled the route still returned the uid and stored a new note.

The practical cases are a removed or banned user who kept the cookie, and a stolen cookie. Disabling the account or revoking sessions doesn't end the session on these routes. The only remedy left is rotating `cookieSignatureKeys`, which signs everybody out. I tested the first. Custom claims are also read from the ID token in the cookie, so a lowered role would not show up there either; I did not test that.

Nobody gets more rights than the account had or access to other users' data, and there is nothing here for someone who never had a valid session. I used the Auth emulator, which skips ID token signature checks; that makes no difference because these functions don't verify the ID token in any mode.

### Affected versions

- Tested and affected: 1.12.1 (latest stable release) and 1.13.0-canary.1. On the canary I ran the in-lifetime case twice; the expired-token case ran on both versions (128 seconds after `exp` on 1.12.1, 131 seconds on the canary, where a write also succeeded).
- Fixed in: no fixed release was known when this report was drafted.
- Other versions were not tested.

Tested on a local Next.js lab with synthetic accounts and data only; no live deployment was tested. Versions tested: 1.12.1 and 1.13.0-canary.1.

### Severity

CVSS 3.1 base score **5.4** (Medium): `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N`

- **AV:** HTTP requests to the application
- **AC:** Replay of a cookie the user already has; the route layout it needs is the documented one and is listed in Details
- **PR:** The holder had a normal user session before the account was disabled
- **UI:** None
- **S:** The effect stays inside the application
- **C:** Reads continue with the rights the account had, nothing beyond them
- **I:** Writes continue with the rights the account had
- **A:** No availability effect

### CVE

Requested through VulDB on 2026-12-01, submit #1129352 (GitHub private reporting is not enabled on the repository).

Reported by thientc (VinSOC)
