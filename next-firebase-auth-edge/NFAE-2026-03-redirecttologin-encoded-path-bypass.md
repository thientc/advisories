# NFAE-2026-03: `redirectToLogin` matches `privatePaths` against the undecoded path

- Product: awinogrodzki/next-firebase-auth-edge (https://github.com/awinogrodzki/next-firebase-auth-edge), npm `next-firebase-auth-edge`
- Reporter: thientc (VinSOC)
- Vendor status: contact requested on 2026-12-02 through public issue [#365](https://github.com/awinogrodzki/next-firebase-auth-edge/issues/365) (contact request only, no technical details). The repository has no `SECURITY.md` and GitHub private vulnerability reporting is not enabled.
- CVE: requested through VulDB on 2026-12-02 (submit #1130879), pending.

### Summary

`redirectToLogin` tests `privatePaths` against `request.nextUrl.pathname` as received, without decoding it. With the RegExp from the docs, `/^\/settings\/(\w+)/`, an anonymous request for `/settings/%61cct…` does not match, so no redirect happens, and Next.js then decodes the segment and renders the page for `acct…`. On 1.12.1 the plain path redirected to login and the encoded one returned the private page.

### Details

`doesRequestPathnameMatchPath` (`src/next/middleware.ts:79-85`) compares each `privatePaths` entry with `getUrlWithoutTrailingSlash(request.nextUrl.pathname)`. Stripping one trailing slash (`:94-100`) is the only normalisation; nothing in `src/` decodes the path. When no entry matches, `redirectToLogin` returns `NextResponse.next()` (`:131-136`).

`%` is not a word character, so any pattern that limits a dynamic segment to a character set (`\w`, `[a-z0-9]`, `\d`) stops matching once one character of the id is percent-encoded. The router still resolves the encoded form to the same page and the same id. A prefix-only pattern like `/^\/settings\//` is not affected, and neither are string entries on the App Router of Next.js 16.4.6: there the encoded form of a static route returned 404.

The example is `docs/pages/docs/usage/redirect-functions.mdx:84`: `privatePaths: ['/dashboard', /^\/settings\/(\w+)/]`.

This only matters for pages that rely on the redirect. A page that calls `getTokens` and handles `null`, as the server-component docs show, is not exposed. The `publicPaths` mode fails closed: an encoded path does not match and is redirected.

Suggested fix: match both the raw path and its `decodeURIComponent` form, and treat the path as private if either matches (for `publicPaths`, require both to match). Treat a decoding error as private. I tried this locally. The encoded request was redirected, and a logged-in user could still open the page in both spellings. It does not cover a double-encoded id, which in my test reached a different id rather than the protected one.

One related thing from reading the code: a `privatePaths` RegExp with the `g` or `y` flag keeps `lastIndex` between requests, so `test()` would miss on alternate requests. I did not run that.

### PoC

Setup: Next.js 16.4.6, next-firebase-auth-edge 1.12.1 from npm. `handleInvalidToken` and `handleError` both return `redirectToLogin(request, {path: '/login', privatePaths: ['/profile', /^\/settings\/(\w+)/]})`. `app/settings/[id]/page.js` renders a marker and the id and has no session check of its own. Requests are sent without cookies, with the path passed through unchanged (`curl --path-as-is`).

```
GET /settings/acct1796055060Zq    -> 307, location: /login?redirect=%2Fsettings%2Facct1796055060Zq
GET /settings/%61cct1796055060Zq  -> 200, body contains: LAB-SETTINGS-PRIVATE-v4Lr9pTn id=acct1796055060Zq
GET /%70rofile                    -> 404   (static string entry, encoded)
```

This reproduced four times on 1.12.1 with a new id each time, and once on 1.13.0-canary.1.

`/settings/-abc` also skips the redirect with no encoding at all, because `-` is not matched by `\w`. That is the pattern's own gap and it reaches a different id. The encoded form reaches the same id the pattern is meant to protect.

### Impact

An anonymous visitor can open a page under a dynamic route whose only protection is a `privatePaths` RegExp, for the same id a signed-in user would see. What leaks is whatever that page renders without a session. In my test it was a placeholder page; I did not test any write.

Where sign-up is open, any registered user could already open such a page, so the step is from registered to anonymous. Data the browser loads from Firestore is still subject to security rules. I tested behind an nginx proxy that forwards the request path unchanged; a proxy that normalises paths could change the result.

### Affected versions

- Tested and affected: 1.12.1 (latest stable release) and 1.13.0-canary.1 (one run on the canary).
- Fixed in: no fixed release was known when this report was drafted.
- Other versions were not tested.

Tested on a local Next.js lab with synthetic accounts and data only; no live deployment was tested. Version tested: 1.12.1.

### Severity

CVSS 3.1 base score **5.3** (Medium): `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`

- **AV:** A plain HTTP GET to the application
- **AC:** One request with one encoded character; the configuration it needs is listed under preconditions
- **PR:** No session is needed
- **UI:** None
- **S:** The effect stays inside the application
- **C:** The anonymous visitor sees what the page renders without a session; the lab page shows a synthetic marker only
- **I:** No write was tested
- **A:** No availability effect

### CVE

Requested through VulDB on 2026-12-02, submit #1130879 (GitHub private reporting is not enabled on the repository).

Reported by thientc (VinSOC)
