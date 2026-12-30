# Wonder Access (SDK 1.1.0)

Official thin wrapper and embed snippets for **Wonder Access** same-host protection and **Continue with Wonder** sign-in handoff.

SDK `1.1.0` is backward compatible with `1.0.0`. WonderBizConnect still accepts `1.0.0`, so apps already on `1.0.0` keep working until they copy the new file.

## Why use the official thin wrapper?

- **Hosted gate UI:** The wrapper (`wonder-access.js`) delegates gate decisions and rendering to WonderBizConnect (`POST /api/access/embed/v1`), so UI, language, timeout, and logging improvements roll out automatically without re-copying bundles.
- **Strict protocol enforcement:** Every request carries the signed SDK version (`1.1.0`). Missing, unknown, or outdated versions are rejected (`426`), responses from BizConnect are cryptographically verified, and BizConnect probes `/.wonder-access/wrapper` before starting a sign-in.
- **5-minute "Continue with Wonder" handoff:** After a visitor approves in the Wonder app, apps with their own sign-in get a 5-minute window (`continueWithWonder: { path: "/.wonder-access/continue", until }`) to sign in immediately as that exact Wonder account—with no second QR scan and no switching accounts. If they don't sign in within 5 minutes, the pass expires and they return to the blocker.
- **Verified headers, set by the wrapper:** While that window is open, the request passed to your app carries `x-wonder-access-continue-until`, `x-wonder-access-visitor-name`, `x-wonder-access-visitor-id`, and `x-wonder-access-visitor-email`. Any `x-wonder-access-*` or `x-wonder-*` header a visitor sends is removed first. The name, ID, and email are percent-encoded; read them with `decodeURIComponent`.

## Files

- `wonder-access.js` — Zero-dependency ES module wrapper (SDK `1.1.0`).
- `wonder-access.d.ts` — TypeScript definitions.

## Quick Start (Cloudflare Workers)

1. Copy `wonder-access.js` (and `wonder-access.d.ts` if using TypeScript) into your Worker project.
2. Save your app's secret key from WonderBizConnect HQ (**Credentials**) as a Worker secret (never commit it to code):

```bash
npx wrangler secret put WONDER_APP_SECRET_KEY
```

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
      secretKey: env.WONDER_APP_SECRET_KEY,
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

When the user logs out of your app, call `POST /.wonder-access/sign-out` to end the Wonder Access pass immediately.

## Next.js, Express, and Plain Frontends

Pre-filled copy-paste snippets for **Cloudflare Workers**, **Next.js**, **Express**, and **plain frontends** are generated directly in WonderBizConnect HQ on your domain's setup page under **Add it to your app**.
