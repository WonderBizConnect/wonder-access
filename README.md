# Wonder Access (SDK 1.0.0)

Official thin wrapper and embed snippets for **Wonder Access** same-host protection and **Continue with Wonder** sign-in handoff.

## Why use the official thin wrapper?

- **Hosted gate UI:** The wrapper (`wonder-access.js`) delegates gate decisions and rendering to WonderBizConnect (`POST /api/access/embed/v1`), so UI, language, timeout, and logging improvements roll out automatically without re-copying bundles.
- **Strict protocol enforcement:** Every request carries the signed SDK version (`1.0.0`). Missing, unknown, or outdated versions are rejected (`426`), responses from BizConnect are cryptographically verified, and BizConnect probes `/.wonder-access/wrapper` before starting a sign-in.
- **5-minute "Continue with Wonder" handoff:** After a visitor approves in the Wonder app, apps with their own sign-in get a 5-minute window (`continueWithWonder: { path: "/.wonder-access/continue", until }`) to sign in immediately as that exact Wonder account—with no second QR scan and no switching accounts. If they don't sign in within 5 minutes, the pass expires and they return to the blocker.

## Files

- `wonder-access.js` — Zero-dependency ES module wrapper (SDK `1.0.0`).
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
      app: (checked, visitor, state) => {
        const headers = new Headers(checked.headers);
        if (state.continueWithWonder) {
          headers.set("x-wonder-access-continue-until", String(state.continueWithWonder.until));
        }
        return app.fetch(new Request(checked, { headers }), env, ctx);
      },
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

When `x-wonder-access-continue-until` is present on a request, render the button and 5-minute countdown on your sign-in page:

```html
<a id="wonder-continue" href="/.wonder-access/continue" data-until="UNTIL">Continue with Wonder</a>
<span id="wonder-left"></span>
<script>
  const link = document.getElementById("wonder-continue");
  const left = document.getElementById("wonder-left");
  const tick = () => {
    const seconds = Math.max(0, Math.ceil(Number(link.dataset.until) - Date.now() / 1000));
    left.textContent = Math.floor(seconds / 60) + ":" + String(seconds % 60).padStart(2, "0");
    if (seconds <= 0) location.reload();
    else setTimeout(tick, 500);
  };
  tick();
</script>
```

If a visitor signs in with another method (such as a passkey) instead of clicking **Continue with Wonder**, return `x-wonder-access-signed-in: 1` on your sign-in response (or call `check.signedIn(request)` when using `wonderAccessCheck`) so Wonder Access extends their 5-minute pass to 24 hours.

When the user logs out of your app, call `POST /.wonder-access/sign-out` to end the Wonder Access pass immediately.

## Next.js, Express, and Plain Frontends

Pre-filled copy-paste snippets for **Cloudflare Workers**, **Next.js**, **Express**, and **plain frontends** are generated directly in WonderBizConnect HQ on your domain's setup page under **Add it to your app**.
