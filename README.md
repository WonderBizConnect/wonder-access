# Wonder Access (SDK 1.11.0)

Official thin wrapper and embed snippets for **Wonder Access** same-host protection and **Continue with Wonder** sign-in handoff.

SDK `1.11.0` is backward compatible with earlier wrapper versions, including `1.1.0` and `1.0.0`. WonderBizConnect still accepts those older files, so apps already on them keep working until they copy the new file. Features added after a file's version need the current copy.

## Why use the official thin wrapper?

- **Hosted gate UI:** The wrapper (`wonder-access.js`) delegates gate decisions and rendering to WonderBizConnect (`POST /api/access/embed/v1`), so UI, language, timeout, and logging improvements roll out automatically without re-copying bundles.
- **Strict protocol enforcement:** Every request carries the signed SDK version (`1.11.0`). Missing, unknown, or outdated versions are rejected (`426`), responses from BizConnect are cryptographically verified, and BizConnect probes `/.wonder-access/wrapper` before starting a sign-in.
- **5-minute "Continue with Wonder" handoff:** After a visitor approves in the Wonder app, apps with their own sign-in get a 5-minute window (`continueWithWonder: { path: "/.wonder-access/continue", until }`) to sign in immediately as that exact Wonder account—with no second QR scan and no switching accounts. If they don't sign in within 5 minutes, the pass expires and they return to the blocker.
- **Verified headers, set by the wrapper:** While that window is open, the request passed to your app carries `x-wonder-access-continue-until`, `x-wonder-access-visitor-name`, `x-wonder-access-visitor-id`, and `x-wonder-access-visitor-email`. Any `x-wonder-access-*` or `x-wonder-*` header a visitor sends is removed first. The name, ID, and email are percent-encoded; read them with `decodeURIComponent`.

## Files

- `wonder-access.js` — Zero-dependency ES module wrapper (SDK `1.11.0`). SHA-256 `244b7e85ffc1d37de2836bebfa756447d2ff729ed5b298db5e2dfc74ea10b17c`.
- `wonder-access.d.ts` — TypeScript definitions. SHA-256 `60bba72361f1d91047917ec7ef8d543974739fc604ba46b5b86807e3ad09aa45`.

Download the current files unchanged from https://wonderbizconnect.com/wonder-access.js and https://wonderbizconnect.com/wonder-access.d.ts. Do not edit the wrapper: BizConnect answers only the official file.

## Quick Start (Cloudflare Workers)

1. Copy `wonder-access.js` (and `wonder-access.d.ts` if using TypeScript) into your Worker project.
2. Save your app's secret key from WonderBizConnect HQ (**Credentials**) as a Worker secret (never commit it to code):

```bash
npx wrangler secret put WONDER_BIZCONNECT_SECRET_KEY
```

Existing deployed Workers keep a backward-compatible fallback to the previous secret name during the transition.

3. Wrap your Worker's `fetch` handler:

```js
import { wonderAccess } from "./wonder-access.js";
import app from "./app.js";

export default {
  fetch(request, env, ctx) {
    return wonderAccess({
      hosts: ["app.example.com"],
      code: "YOUR_WONDER_ACCESS_DOMAIN_PROOF_CODE",
      appId: "YOUR_APP_ID",
      secretKey: env.WONDER_BIZCONNECT_SECRET_KEY,
      continueWithWonder: async (visitor) => {
        // visitor is the Wonder account verified by the blocker: { id, email, name, ekyc, signedInAt, method }
        const cookie = await startMySession(visitor, env);
        return new Response(null, {
          status: 303,
          headers: { location: "/", "set-cookie": cookie },
        });
      },
      // checked is the request after Wonder Access. Inside the 5 minutes it already
      // carries the verified x-wonder-access-continue-until and visitor headers.
      app: (checked, visitor, state) => app.fetch(checked, env, ctx),
    })(request);
  },
};
```

4. In `wrangler.jsonc`, ensure the Worker runs before static assets and disable unguarded URLs:

```jsonc
{
  "assets": { "run_worker_first": true },
  "workers_dev": false,
  "preview_urls": false
}
```

## Continue with Wonder button (for apps with their own sign-in)

Drop this one line on your sign-in page:

```html
<div data-wonder-access-continue></div><script src="/.wonder-access/continue-widget.js" defer></script>
```

The widget shows **"Continue as <Name> with Wonder (4:59)"** with a live countdown, signs the person in immediately on click, and draws nothing when there is no active handoff. At `0:00` it shows the brief timeout notice for 3 seconds, then reloads to the generic Wonder Access blocker. Optional `data-href` on the div posts to another path on the same host; the default is `/.wonder-access/continue`.

The widget reads `GET /.wonder-access/continue-state`, which answers `{ active, continuePath, until, visitor: { name, id, email } }` with `cache-control: no-store`, and names the visitor only for a verified Wonder Access visitor inside the 5-minute window.

If a visitor signs in with another method (such as a passkey) instead of clicking **Continue with Wonder**, return `x-wonder-access-signed-in: 1` on your sign-in response (or call `check.signedIn(request)` when using `wonderAccessCheck`) so Wonder Access extends their 5-minute pass to 24 hours.

When the user logs out of your app, end the Wonder Access pass too: set `x-wonder-access-signed-out: 1` on the answer that ends your own session (or call `check.signedOut(request)` when using `wonderAccessCheck`), or call `POST /.wonder-access/sign-out` from the browser.

## Allowed callbacks (SDK 1.8.0)

A pipeline can call one exact address of a protected domain with its provider's signed token and no Wonder Access sign-in. An admin lists it under **Allowed callbacks** on the domain's page in HQ: one method (`POST`, `PUT`, `PATCH`, or `DELETE`), one exact path, a provider from Wonder's list, the repository or project, and the full git ref (`refs/heads/...` or `refs/tags/...`). Supported providers are GitLab at `sources.bindo.co`, GitLab.com, and GitHub Actions.

The pipeline asks its provider for an OIDC ID token whose audience is `https://{domain}{path}` and sends it as `Authorization: Bearer`. Wonder Access opens the address only for a valid **RS256** token from that provider, for that exact address, repository, and ref, that has not ended. Anything else gets `401`. A Wonder Access sign-in or a Service Key never opens a listed callback.

Add no path exception and no bypass to the app. The wrapper holds no list: it asks BizConnect about every request and sends the Bearer token to BizConnect only when BizConnect says that method and path are listed. A copy of the file older than `1.8.0` keeps a listed callback closed, so save the current file before listing one.

## Replay protection and the visitor's address (SDK 1.9.0)

The wrapper tells BizConnect the visitor's address and country (`cf-connecting-ip`, `cf-ipcountry`) only when it runs on Cloudflare, where the request carries Cloudflare's own `request.cf` object. On any other server (Node, Express, Next.js, Vercel, Bun, Deno) a visitor could write those headers, so the wrapper leaves them out, and BizConnect does not believe them from a `1.9.0` wrapper that sends no Cloudflare place: the address is then unknown, and is not shown in the top bar or in the sign-in email.

BizConnect takes each signed question of the wrapper once: the same one sent again within its 5 minutes is answered `401`, and a new question is answered as always. `verifyWonderAccessOrigin` takes each signed request once by default: replay protection is on for each instance, which remembers up to 10,000 nonces until they run out. An origin with more than one instance should pass `seen`, backed by a store they all share, because one instance's memory is not another's. From SDK `1.11.0` the file itself makes that shared store; see **Shared origin replay cache adapters** below.

Do not strip `sec-ch-ua-*`, `cf-connecting-ip`, or `cf-ipcountry` before the wrapper. On Cloudflare the current file passes on what the server knows about the visitor (`request.cf`) and the browser's own `sec-ch-ua-` headers for the sign-in alert email.

## Custom roles and permissions (SDK 1.10.0)

When Custom Roles is enabled for a business in BizConnect, the visitor carries `businessId`, `customRoles` (`slug`, `name`, `legacyKey`), and `permissions` (the deduplicated union of those roles' permissions, in order). Both lists are empty for a person with no role, and for one who passed with an email code or a password. The fields are omitted when Custom Roles is off. A custom role never grants access on its own: it describes a person who already passed the blocker.

With Signed headers enabled, `x-wonder-access-verified` includes the same fields. If the payload would exceed 3,500 characters, the lists are omitted and `permissionsOmitted` is set to `true`. Apps should query `GET /.wonder-access/session` or BizConnect rather than treating that as empty.

`GET /.wonder-access/session` is same-origin, with `Cache-Control: no-store`. It returns `{ visitor, ... }` (`WonderAccessSession`) when the visitor is signed in, or `401` `{ "visitor": null }` otherwise.

## Shared origin replay cache adapters (SDK 1.11.0)

`verifyWonderAccessOrigin()` can take each signed request once across every process, server, or Worker isolate of an origin. The file makes a shared `seen` store with `createRedisSeenStore`, `createUpstashSeenStore`, `createD1SeenStore`, or `createSupabaseSeenStore`. Pass that store and set `requireSharedSeen: true` on every instance. A `seen` must answer exactly `true` the first time; an error, a slow store, or any other answer refuses the request, and the memory of one process is never used in its place. A single-process origin can set `singleInstance: true` to silence the one-time console warning. Cloudflare Workers KV cannot take a nonce once and must not be used.

```js
import {
  createD1SeenStore,
  verifyWonderAccessOrigin,
  wonderAccessOriginKey,
} from "./wonder-access.js";

export default {
  async fetch(request, env) {
    const originKey = await wonderAccessOriginKey({
      host: "app.example.com",
      secretKey: env.WONDER_BIZCONNECT_SECRET_KEY,
    });
    const verified = await verifyWonderAccessOrigin(request, {
      host: "app.example.com",
      originKey,
      seen: createD1SeenStore(env.DB),
      requireSharedSeen: true,
    });
    if (!verified) return new Response("Forbidden", { status: 403 });
    return app.fetch(request);
  },
};
```

## Changes since 1.1.0

| Version | What it added |
| --- | --- |
| 1.11.0 (current) | Shared origin replay cache adapters for `verifyWonderAccessOrigin()`: Redis, Upstash, Cloudflare D1, and Supabase. `requireSharedSeen` and `singleInstance` are available, a `seen` must answer exactly `true`, and Workers KV is not a shared store. |
| 1.10.0 | Custom roles and permissions: when Custom Roles is on for the business, the visitor carries `businessId`, `customRoles`, and `permissions`. Signed headers include the same fields, or `permissionsOmitted: true` when they would make the header too long. `GET /.wonder-access/session` answers the signed-in visitor. |
| 1.9.0 | Hardening: the visitor's address and country are told to BizConnect only on Cloudflare (`request.cf`), each signed question is taken once, and `verifyWonderAccessOrigin` refuses a signed request sent again, by default. |
| 1.8.0 | Allowed callbacks: a pipeline's call to an address an admin listed in HQ is opened by its provider's signed token. The file sends the token to BizConnect only when BizConnect asks for it. |
| 1.7.0 | Inactivity auto-logout: the top bar signs a person out after the domain's time with no activity, with nothing to add. The file also hands a middleware `idleMinutes` and has `wonderAccessIdleWatch` for a page that gets no bar. |
| 1.6.0 | Signed headers: with Signed headers on for the domain, every request the wrapper passes on carries `x-wonder-access-verified` and its HMAC-SHA256 signature, and `verifyWonderAccessOrigin` and `wonderAccessOriginKey` are in the same file. Off by default. |
| 1.5.0 | One sign-out for the app and Wonder Access: `x-wonder-access-signed-out: 1` on the answer that ends the app's own session, and `check.signedOut(request)` for a middleware. |
| 1.4.0 | Richer sign-in alert emails: the postal code and network location are passed on beside the city, region, and country. |
| 1.3.0 | The top bar that stays, placed above the page, with Revoke. |
| 1.2.0 | The city, region, country, time zone, and network of the visitor, for the sign-in alert email. |

Every version is still answered, and an older file keeps working without the later features. HQ shows "Your app runs an older Wonder Access file" on the domain's page when the file is not the latest.

## Next.js, Express, and Plain Frontends

Pre-filled copy-paste snippets for **Cloudflare Workers**, **Next.js**, **Express**, and **plain frontends** are generated directly in WonderBizConnect HQ on your domain's setup page under **Add it to your app**.
