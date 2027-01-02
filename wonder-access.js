// Wonder Access for an app on same-host protection: the thin wrapper.
//
// One file, nothing to install, nothing to build. Put it in front of
// everything the server serves. It decides nothing and draws nothing: it asks
// BizConnect about each request and does what the answer says. The blocker,
// its words and languages, the sign-in and the navy bar all come from
// BizConnect, so they change there and this file stays as it is.
//
// No answer, a slow answer or an answer it cannot read opens nothing.
//
// While a person may still use "Continue with Wonder", the request for the
// app carries who they are in four headers that no visitor can send:
// x-wonder-access-continue-until, -visitor-name, -visitor-id, -visitor-email.
// The button for the app's own sign-in page is one line:
//   <div data-wonder-access-continue></div><script src="/.wonder-access/continue-widget.js" defer></script>
//
// "Sign out" in the app ends Wonder Access too: set x-wonder-access-signed-out: 1
// on the answer that ends the app's own session. The next page is the blocker.
//
// A server behind this file (an origin) can tell that a request really came
// through Wonder Access. When "Signed headers" is on for the domain, the
// request for the app carries x-wonder-access-verified and
// x-wonder-access-verified-signature: who was let in, for which host, method
// and path, and when, signed with HMAC-SHA256. The origin checks them with
// verifyWonderAccessOrigin() below and refuses everything else. Its key comes
// from wonderAccessOriginKey(): it is made from the app's secret key and the
// host, so the origin never holds the secret key itself. Each signed request
// is taken once by a process. An origin on more than one process, server or
// Worker isolate gives `seen` a store they all share, made by one of
// createRedisSeenStore(), createUpstashSeenStore(), createD1SeenStore() or
// createSupabaseSeenStore() below, and sets requireSharedSeen: true. Workers
// KV is not such a store: it cannot take a nonce once.
//
// The visitor's address and country (cf-connecting-ip, cf-ipcountry) are told
// to BizConnect only on Cloudflare, where the request carries Cloudflare's own
// object. Anywhere else a visitor could write them, so they are left out.
//
// "Inactivity auto-logout" is the domain's own setting in the dashboard. The
// navy bar carries its watcher, so a wrapped app has nothing to add. An app
// whose pages get no bar (the check runs as a middleware, or the bar is not
// allowed by the site's own policy) is told the minutes as `idleMinutes` and
// runs wonderAccessIdleWatch({ minutes }) below in its own page. BizConnect
// ends a session nobody used for that long whatever a browser does.
//
// BizConnect answers only this file, unchanged, at a version it still
// accepts. When it asks for a newer one, save the current file from the
// domain's page in the dashboard.

/** This file's version. It is sent, signed with the app's secret key, with every question. */
export const WONDER_ACCESS_SDK = "1.11.0";

const ASK = "https://api.wonderbizconnect.com/api/access/embed/v1";
const OWN = "/.wonder-access";
const PROOF = `${OWN}/domain`;
/** BizConnect asks here, before a sign-in starts, whether this file is what stands on the domain. */
const WRAPPER = `${OWN}/wrapper`;
/** The hosted "Continue with Wonder" page, and where its button posts. */
const CONTINUE = `${OWN}/continue`;
/** Whether "Continue with Wonder" may be shown now, and for whom. The button's script reads it. */
const CONTINUE_STATE = `${OWN}/continue-state`;
/** Set on the request for the app while "Continue with Wonder" may be shown, and at no other time. The last three are percent-encoded. */
const UNTIL_HEADER = "x-wonder-access-continue-until";
const NAME_HEADER = "x-wonder-access-visitor-name";
const ID_HEADER = "x-wonder-access-visitor-id";
const EMAIL_HEADER = "x-wonder-access-visitor-email";
const SDK_HEADER = "x-wonder-access-sdk";
const SIGNATURE = "x-wonder-access-signature";
/** Set on the request for the app when "Signed headers" is on for the domain: what was let in, and its HMAC-SHA256 signature. */
const VERIFIED = "x-wonder-access-verified";
const VERIFIED_SIGNATURE = "x-wonder-access-verified-signature";
/** A signed request is good for this long, and may be this far ahead of the origin's clock. In seconds. */
const VERIFIED_SECONDS = 60;
const VERIFIED_AHEAD = 30;
/** The signed requests this process already took, by host and nonce, each until it runs out. The oldest goes first when it is full. */
const TAKEN = new Map();
const TAKEN_MOST = 10000;
/** Said once by a loaded copy of this file, the first time it takes a signed request with the memory of its own process. */
const ONE_PROCESS =
  "Wonder Access: verifyWonderAccessOrigin remembers signed requests only in this process. If this origin runs on more than one process, server or Worker isolate, pass a shared seen store. For a single process, set singleInstance: true to silence this warning.";
let warned = false;
/** For the shared stores below: the start of every key, how long a store may take, and the longest a nonce is ever kept. In milliseconds. */
const SEEN_PREFIX = "wonder-access:seen:v1";
const SEEN_TIMEOUT = 3000;
const SEEN_LONGEST = 125000;
const NONCE = /^[0-9a-f]{32}$/;
/** Every Wonder Access cookie starts with this. The app never sees one and cannot set one. */
const COOKIES = "__Host-wonder_access";
const SIGNED_IN = "x-wonder-access-signed-in";
/** Set by the app on the answer that signs a person out. Their Wonder Access session ends with it. */
const SIGNED_OUT = "x-wonder-access-signed-out";
const HOST = /^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$/;
/** What BizConnect is told about a request, with the browser's own "sec-" headers. Never the app's cookies, its address after "?" or its body. */
const TOLD = ["accept", "accept-language", "origin", "upgrade", "user-agent", "x-wonder-access-key"];
/** Told only on Cloudflare, which writes them itself. On any other server a visitor can send them. */
const EDGE = ["cf-connecting-ip", "cf-ipcountry"];
/** Headers that claim who someone is. A visitor can send any of them, so none reaches the app. */
const IDENTITY = [/^x-wonder-/, /^x-forwarded-(user|email|groups|preferred-username)$/, /^x-remote-/, /^remote-user$/, /^x-auth-/, /^x-user(-.*)?$/];
/** What BizConnect is told about the app's answer, when it asks. Never the answer itself. */
const SEEN = ["content-type", "content-length", "content-encoding", "content-security-policy", SIGNED_IN, SIGNED_OUT];

const plain = (status, words) =>
  new Response(words, {
    status,
    headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store", "x-content-type-options": "nosniff", "x-robots-tag": "noindex, nofollow" },
  });
const shut = () => plain(503, "Wonder Access cannot check this right now. Nothing was opened.");

const utf8 = new TextEncoder();
const hex = (bytes) => Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
const hash = async (value) => hex(new Uint8Array(await crypto.subtle.digest("SHA-256", utf8.encode(value))));
/** Compared in the same time whatever the answer. */
const same = (one, two) => {
  if (one.length !== two.length) return false;
  let differs = 0;
  for (let i = 0; i < one.length; i += 1) differs |= one.charCodeAt(i) ^ two.charCodeAt(i);
  return differs === 0;
};

const base64url = (bytes) => btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const hmac = async (secret, words) => {
  const key = await crypto.subtle.importKey("raw", utf8.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, utf8.encode(words)));
};

/**
 * The key an origin checks signed headers with: 64 hex characters, made from
 * the app's secret key and the host. Work it out once, where the secret key
 * is, and keep it in the origin's own settings. It asks BizConnect nothing
 * and opens nothing there. A new secret key makes a new origin key.
 */
export async function wonderAccessOriginKey(settings) {
  const host = String(settings?.host ?? "").trim().toLowerCase();
  if (!HOST.test(host) || typeof settings.secretKey !== "string" || settings.secretKey === "") throw new Error("wonderAccessOriginKey needs the host and the app's secret key.");
  return hex(await hmac(settings.secretKey, `wonder-access-origin-key\n${host}`));
}

/**
 * For an origin: who Wonder Access let in for this very request, or null.
 * Null unless both headers are there, the signature is right for one of the
 * origin keys, the host, method and path are this request's, and it was
 * signed at most 60 seconds ago. Refuse a request that gives null.
 * Each signed request is taken once: this process remembers up to 10,000
 * nonces until they run out, so a copy sent again gives null. That memory is
 * one process's own, and the first use of it says so once with console.warn
 * unless `singleInstance: true`.
 * An origin with more than one instance gives `seen(nonce, until, context)`,
 * backed by a store they share: it is asked once for each good request, in
 * place of the memory here, and must record the nonce and answer in one step,
 * exactly true the first time and false for a nonce it was shown before.
 * Anything else it answers, an error or a store that is too slow gives null;
 * the memory here is never used in its place. The stores below do this for
 * Redis, Upstash, Cloudflare D1 and Supabase. `requireSharedSeen: true`
 * gives null whenever no `seen` was given. Workers KV cannot take a nonce
 * once and must not be used.
 */
export async function verifyWonderAccessOrigin(request, settings) {
  try {
    const payload = request.headers.get(VERIFIED) ?? "";
    const mark = request.headers.get(VERIFIED_SIGNATURE) ?? "";
    const host = String(settings?.host ?? "").trim().toLowerCase();
    const keys = (Array.isArray(settings?.originKey) ? settings.originKey : [settings?.originKey]).filter((key) => typeof key === "string" && /^[0-9a-f]{64}$/.test(key));
    if (!/^[A-Za-z0-9_-]{1,4000}$/.test(payload) || !/^[A-Za-z0-9_-]{43}$/.test(mark) || !HOST.test(host) || keys.length === 0) return null;
    let signed = false;
    for (const key of keys) if (same(base64url(await hmac(key, `wonder-access-verified\n${payload}`)), mark)) signed = true;
    if (!signed) return null;
    const raw = atob(payload.replace(/-/g, "+").replace(/_/g, "/"));
    const said = JSON.parse(new TextDecoder().decode(Uint8Array.from(raw, (letter) => letter.charCodeAt(0))));
    if (typeof said !== "object" || said === null || said.v !== 1 || said.host !== host) return null;
    if (said.method !== request.method || said.path !== new URL(request.url).pathname) return null;
    const clock = () => settings.now?.() ?? Date.now();
    const started = clock();
    const now = Math.floor(started / 1000);
    if (!Number.isInteger(said.time) || said.time > now + VERIFIED_AHEAD || now - said.time > VERIFIED_SECONDS) return null;
    if (typeof said.nonce !== "string" || !/^[0-9a-f]{32}$/.test(said.nonce)) return null;
    const visitor = said.visitor ?? null;
    if (visitor !== null && (typeof visitor !== "object" || typeof visitor.id !== "string" || visitor.id === "")) return null;
    const until = said.time + VERIFIED_SECONDS + VERIFIED_AHEAD;
    const shared = settings.seen;
    if (shared !== undefined && typeof shared !== "function") return null;
    for (const flag of [settings.requireSharedSeen, settings.singleInstance]) if (flag !== undefined && typeof flag !== "boolean") return null;
    if (settings.requireSharedSeen === true && (shared === undefined || settings.singleInstance === true)) return null;
    const ttlMs = Math.ceil((until + 1) * 1000 - started);
    if (!Number.isFinite(ttlMs) || ttlMs <= 0) return null;
    if (shared !== undefined) {
      if ((await shared(said.nonce, until, { host, now: started, ttlMs })) !== true) return null;
      if (!(Math.floor(clock() / 1000) - said.time <= VERIFIED_SECONDS)) return null;
    } else {
      if (!warned && settings.singleInstance !== true) {
        warned = true;
        try {
          console.warn(ONE_PROCESS);
        } catch {}
      }
      const mine = `${host}\n${said.nonce}`;
      if (TAKEN.has(mine)) return null;
      for (const [one, ends] of TAKEN) {
        if (ends >= now && TAKEN.size < TAKEN_MOST) break;
        TAKEN.delete(one);
      }
      TAKEN.set(mine, until);
    }
    return { visitor, host, method: said.method, path: said.path, signedAt: said.time, nonce: said.nonce };
  } catch {
    return null;
  }
}

/** What every shared store below checks before it asks anything, and the time it gives the store to answer. */
function seenStore(name, options, claim) {
  const given = options ?? {};
  const prefix = given.prefix ?? SEEN_PREFIX;
  const timeoutMs = given.timeoutMs ?? SEEN_TIMEOUT;
  const own = given.host === undefined ? undefined : String(given.host).trim().toLowerCase();
  if (typeof given !== "object") throw new Error(`Wonder Access: ${name} needs its options as an object.`);
  if (typeof prefix !== "string" || !/^[A-Za-z0-9:_-]{1,100}$/.test(prefix)) throw new Error(`Wonder Access: ${name} needs a prefix of 1 to 100 letters, digits, ":", "_" or "-".`);
  if (typeof timeoutMs !== "number" || !Number.isFinite(timeoutMs) || timeoutMs <= 0) throw new Error(`Wonder Access: ${name} needs timeoutMs as a number of milliseconds above 0.`);
  if (given.now !== undefined && typeof given.now !== "function") throw new Error(`Wonder Access: ${name} needs now as a function.`);
  if (own !== undefined && !HOST.test(own)) throw new Error(`Wonder Access: ${name} needs host as the public host people type.`);
  return async (nonce, until, context) => {
    if (typeof nonce !== "string" || !NONCE.test(nonce)) throw new Error(`Wonder Access: ${name} was given something that is not a nonce.`);
    let host = own;
    let ttlMs;
    if (context === undefined) {
      if (own === undefined) throw new Error(`Wonder Access: ${name} needs host when it is called without verifyWonderAccessOrigin.`);
      ttlMs = Math.ceil((until + 1) * 1000 - (given.now?.() ?? Date.now()));
    } else {
      host = String(context?.host ?? "").trim().toLowerCase();
      if (own !== undefined && own !== host) throw new Error(`Wonder Access: ${name} was made for another host.`);
      ttlMs = context?.ttlMs;
    }
    if (!HOST.test(host)) throw new Error(`Wonder Access: ${name} was given something that is not a host.`);
    if (!Number.isInteger(ttlMs) || ttlMs <= 0 || ttlMs > SEEN_LONGEST) throw new Error(`Wonder Access: ${name} was asked to keep a nonce for a time it does not allow.`);
    const key = `${prefix}:${host}:${nonce}`;
    const stop = new AbortController();
    let timer;
    try {
      const late = new Promise((_, refuse) => {
        timer = setTimeout(() => {
          stop.abort();
          refuse(new Error(`Wonder Access: ${name} did not answer in time.`));
        }, timeoutMs);
      });
      const first = await Promise.race([Promise.resolve().then(() => claim(key, ttlMs, stop.signal)), late]);
      if (first !== true && first !== false) throw new Error(`Wonder Access: ${name} gave an answer that cannot be read.`);
      return first;
    } finally {
      clearTimeout(timer);
    }
  };
}

/** An https address with no name, password, "?" or "#" in it, without its last "/". Never put in an error: it may hold what must stay private. */
function seenAddress(name, url) {
  let at = null;
  try {
    at = typeof url === "string" ? new URL(url) : null;
  } catch {}
  if (at === null || at.protocol !== "https:" || at.username !== "" || at.password !== "" || url.includes("?") || url.includes("#")) {
    throw new Error(`Wonder Access: ${name} needs url as an https address with no name, password, "?" or "#".`);
  }
  return `${at.origin}${at.pathname}`.replace(/\/+$/, "");
}

/** One POST, never sent again and never following a redirect, so the key goes nowhere else. Anything but a 2xx answer with JSON is an error. */
function seenPost(name, options) {
  const send = options.send ?? ((...sent) => fetch(...sent));
  if (typeof send !== "function") throw new Error(`Wonder Access: ${name} needs send as a function like fetch.`);
  return async (address, headers, body, signal) => {
    const response = await send(address, { method: "POST", headers: { ...headers, "content-type": "application/json" }, body: JSON.stringify(body), redirect: "manual", signal });
    if (response.ok !== true) throw new Error(`Wonder Access: ${name} was answered with status ${response.status}.`);
    return JSON.parse(await response.text());
  };
}

const seenSecret = (name, what, value) => {
  if (typeof value !== "string" || !/^[\x21-\x7e]+$/.test(value)) throw new Error(`Wonder Access: ${name} needs ${what}.`);
  return value;
};

/**
 * A shared `seen` for verifyWonderAccessOrigin, kept in Redis: one
 * `SET key 1 NX PX ttl` for each signed request. `redis` names the client:
 * `{ kind: "node-redis", client }` or `{ kind: "ioredis", client }`.
 * Use a database of its own with `maxmemory-policy noeviction`: a nonce that
 * Redis drops early can be taken again.
 */
export function createRedisSeenStore(redis, options) {
  const name = "createRedisSeenStore";
  const kind = redis?.kind;
  const client = redis?.client;
  if ((kind !== "node-redis" && kind !== "ioredis") || typeof client?.set !== "function") {
    throw new Error(`Wonder Access: ${name} needs { kind: "node-redis" or "ioredis", client }.`);
  }
  return seenStore(name, options, async (key, ttlMs) => {
    const said = kind === "node-redis" ? await client.set(key, "1", { NX: true, PX: ttlMs }) : await client.set(key, "1", "PX", ttlMs, "NX");
    if (said === "OK") return true;
    if (said === null) return false;
    throw new Error(`Wonder Access: ${name} gave an answer that cannot be read.`);
  });
}

/**
 * A shared `seen` for verifyWonderAccessOrigin, kept in Upstash Redis over
 * its REST address: one `["SET", key, "1", "NX", "PX", ttl]` for each signed
 * request. `url` and `token` are the database's REST URL and token.
 */
export function createUpstashSeenStore(options) {
  const name = "createUpstashSeenStore";
  const address = seenAddress(name, options?.url);
  const token = seenSecret(name, "token", options.token);
  const post = seenPost(name, options);
  return seenStore(name, options, async (key, ttlMs, signal) => {
    const said = await post(address, { authorization: `Bearer ${token}` }, ["SET", key, "1", "NX", "PX", ttlMs], signal);
    if (typeof said !== "object" || said === null || Array.isArray(said) || Object.hasOwn(said, "error") || !Object.hasOwn(said, "result")) {
      throw new Error(`Wonder Access: ${name} gave an answer that cannot be read.`);
    }
    if (said.result === "OK") return true;
    if (said.result === null) return false;
    throw new Error(`Wonder Access: ${name} gave an answer that cannot be read.`);
  });
}

const D1_CLAIM =
  "INSERT INTO wonder_access_seen (key, expires_at) VALUES (?1, CAST(unixepoch('subsec') * 1000 AS INTEGER) + ?2) ON CONFLICT(key) DO UPDATE SET expires_at = excluded.expires_at WHERE wonder_access_seen.expires_at <= CAST(unixepoch('subsec') * 1000 AS INTEGER) RETURNING key";

/**
 * A shared `seen` for verifyWonderAccessOrigin, kept in the origin's own
 * Cloudflare D1 database: one INSERT ... RETURNING for each signed request.
 * `db` is the D1 binding, or a session opened with "first-primary". Make the
 * table once:
 *   CREATE TABLE wonder_access_seen (key TEXT PRIMARY KEY, expires_at INTEGER NOT NULL);
 *   CREATE INDEX wonder_access_seen_expires_at ON wonder_access_seen (expires_at);
 * and empty it from time to time:
 *   DELETE FROM wonder_access_seen WHERE expires_at <= CAST(unixepoch('subsec') * 1000 AS INTEGER)
 */
export function createD1SeenStore(db, options) {
  const name = "createD1SeenStore";
  if (typeof db?.prepare !== "function") throw new Error(`Wonder Access: ${name} needs the D1 database binding.`);
  return seenStore(name, options, async (key, ttlMs) => {
    const said = await db.prepare(D1_CLAIM).bind(key, ttlMs).all();
    const rows = said?.results;
    if (typeof said !== "object" || said === null || said.success === false || !Array.isArray(rows)) throw new Error(`Wonder Access: ${name} gave an answer that cannot be read.`);
    if (rows.length === 0) return false;
    if (rows.length === 1 && rows[0]?.key === key) return true;
    throw new Error(`Wonder Access: ${name} gave an answer that cannot be read.`);
  });
}

/**
 * A shared `seen` for verifyWonderAccessOrigin, kept in the origin owner's
 * own Supabase project: one call of the function
 * `public.wonder_access_claim_seen(p_key, p_ttl_ms)` for each signed request.
 * Its SQL is in the Wonder Access guide. `url` is the project's address and
 * `secretKey` its secret key or its older service-role key, on the server
 * only. A publishable key is refused. The key is always sent as `apikey`,
 * and as a bearer too only when it is an older key, which is a signed token.
 */
export function createSupabaseSeenStore(options) {
  const name = "createSupabaseSeenStore";
  const address = `${seenAddress(name, options?.url)}/rest/v1/rpc/wonder_access_claim_seen`;
  const secretKey = seenSecret(name, "secretKey", options.secretKey);
  if (secretKey.startsWith("sb_publishable_")) throw new Error(`Wonder Access: ${name} needs the secret key, not a publishable key.`);
  const older = /^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(secretKey);
  const headers = older ? { apikey: secretKey, authorization: `Bearer ${secretKey}` } : { apikey: secretKey };
  const post = seenPost(name, options);
  return seenStore(name, options, (key, ttlMs, signal) => post(address, headers, { p_key: key, p_ttl_ms: ttlMs }, signal));
}

/**
 * For a browser, not for the server: signs the person out of Wonder Access
 * after `minutes` (5 to 720) with no pointer, key, scroll or touch in any tab
 * of this site. Tabs tell each other through localStorage. At that time it
 * posts to /.wonder-access/sign-out, sends the window the event
 * "wonder-access:signed-out" and loads the page again, which is then the
 * blocker. It does nothing for a number outside 5 to 720, and nothing twice.
 * It names nothing outside itself, so a page may also send it as text.
 */
export function wonderAccessIdleWatch(settings) {
  var w = window;
  var minutes = Number(settings && settings.minutes);
  if (!(minutes >= 5 && minutes <= 720) || w.wonderAccessIdle) return;
  w.wonderAccessIdle = true;
  var limit = minutes * 60000;
  var key = "wonder-access:active";
  var gone = "wonder-access:signed-out";
  var last = Date.now();
  var wrote = 0;
  var leaving = false;
  var left = false;
  function kept() {
    try {
      var at = Number(w.localStorage.getItem(key));
      return at > 0 && at <= Date.now() + 5000 ? at : 0;
    } catch (error) {
      return 0;
    }
  }
  function keep(name, at) {
    try {
      w.localStorage.setItem(name, String(at));
    } catch (error) {
      return;
    }
  }
  function leave() {
    if (left) return;
    left = true;
    try {
      w.dispatchEvent(new w.CustomEvent(gone, { detail: { reason: "inactive" } }));
    } catch (error) {
      left = true;
    }
    w.location.reload();
  }
  function out() {
    if (leaving) return;
    leaving = true;
    keep(gone, Date.now());
    try {
      w.fetch("/.wonder-access/sign-out", { method: "POST", credentials: "same-origin", cache: "no-store", headers: { "content-type": "application/json" }, body: "{}" }).then(leave, leave);
    } catch (error) {
      leave();
    }
  }
  function check() {
    if (Date.now() - Math.max(last, kept()) >= limit) out();
  }
  function active() {
    var now = Date.now();
    if (now - Math.max(last, kept()) >= limit) return out();
    last = now;
    if (now - wrote >= 5000) {
      wrote = now;
      keep(key, now);
    }
  }
  ["pointerdown", "pointermove", "keydown", "wheel", "scroll", "touchstart"].forEach(function (name) {
    w.addEventListener(name, active, { capture: true, passive: true });
  });
  w.document.addEventListener("visibilitychange", function () {
    if (w.document.visibilityState === "visible") active();
  });
  w.addEventListener("focus", active);
  w.addEventListener("storage", function (event) {
    if (event.key === gone && event.newValue) leave();
  });
  active();
  w.setInterval(check, 15000);
}

const cookies = (request, ours) =>
  (request.headers.get("cookie") ?? "")
    .split(";")
    .map((part) => part.trim())
    .filter((part) => part !== "" && part.startsWith(COOKIES) === ours)
    .join("; ");

/**
 * The check alone, for a server that cannot be wrapped whole (Next.js
 * middleware, Express). Gives `{ response }` to send as it is, or
 * `{ visitor, signingIn, request, finish }` for a request that was let in.
 */
export function wonderAccessCheck(options) {
  const hosts = Array.isArray(options.hosts) ? options.hosts.map((host) => String(host).trim().toLowerCase()) : [];
  const code = String(options.code ?? "").trim().toLowerCase();
  const ready =
    hosts.length > 0 && hosts.every((host) => HOST.test(host)) && typeof options.appId === "string" && options.appId !== "" && typeof options.secretKey === "string" && options.secretKey !== "";
  const send = options.send ?? ((request) => fetch(request));
  const wait = options.timeoutMs >= 100 && options.timeoutMs <= 10000 ? options.timeoutMs : 3000;
  let key;
  const originKeys = {};

  /** Signed with the app's secret key, which never leaves this server except to BizConnect. */
  async function sign(...lines) {
    key ??= crypto.subtle.importKey("raw", utf8.encode(options.secretKey), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const mark = new Uint8Array(await crypto.subtle.sign("HMAC", await key, utf8.encode(lines.join("\n"))));
    return btoa(String.fromCharCode(...mark)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  /** `slow`: a sign-in is starting, and BizConnect looks at this domain before it answers. */
  async function ask(body, slow = false) {
    let timer;
    try {
      const stop = new AbortController();
      const late = new Promise((resolve) => {
        timer = setTimeout(() => {
          stop.abort();
          resolve(null);
        }, slow ? 10000 : wait);
      });
      const authorization = `Basic ${btoa(`${encodeURIComponent(options.appId)}:${encodeURIComponent(options.secretKey)}`)}`;
      const sent = JSON.stringify(body);
      const time = String(Math.floor((options.now?.() ?? Date.now()) / 1000));
      const nonce = hex(crypto.getRandomValues(new Uint8Array(16)));
      const headers = {
        "content-type": "application/json",
        authorization,
        [SDK_HEADER]: WONDER_ACCESS_SDK,
        "x-wonder-access-time": time,
        "x-wonder-access-nonce": nonce,
        [SIGNATURE]: await sign("wonder-access-request", WONDER_ACCESS_SDK, time, nonce, await hash(sent)),
      };
      const request = new Request(ASK, { method: "POST", headers, body: sent, signal: stop.signal });
      const response = await Promise.race([send(request), late]);
      if (!response || response.status !== 200) return null;
      const got = await Promise.race([response.text(), late]);
      // Only BizConnect's own answer to this very question is acted on.
      if (typeof got !== "string" || !same(await sign("wonder-access-answer", nonce, await hash(got)), response.headers.get(SIGNATURE) ?? "")) return null;
      const answer = JSON.parse(got);
      return typeof answer === "object" && answer !== null ? answer : null;
    } catch {
      return null;
    } finally {
      clearTimeout(timer);
    }
  }

  /** Where Cloudflare says the visitor is, from its own object on the request this server received. Never from a header. Null on a server that is not Cloudflare's. The sign-in email says it. */
  function place(request) {
    const cf = request.cf;
    if (typeof cf !== "object" || cf === null) return null;
    const out = {};
    for (const [name, from] of [
      ["city", "city"],
      ["region", "region"],
      ["country", "country"],
      ["timeZone", "timezone"],
      ["network", "asOrganization"],
      ["postalCode", "postalCode"],
      ["colo", "colo"],
    ])
      if (typeof cf[from] === "string" && cf[from] !== "") out[name] = cf[from].slice(0, 80);
    if (Number.isInteger(cf.asn) && cf.asn > 0) out.asn = `AS${cf.asn}`;
    return out;
  }

  function told(request, url) {
    const headers = {};
    let count = 0;
    const where = place(request);
    request.headers.forEach((value, name) => {
      if ((TOLD.includes(name) || (where !== null && EDGE.includes(name)) || name.startsWith("sec-")) && count < 40) {
        headers[name] = value.slice(0, 2000);
        count += 1;
      }
    });
    const ours = cookies(request, true);
    if (ours) headers["cookie"] = ours.slice(0, 8000);
    const asked = { v: 1, host: url.hostname.toLowerCase(), method: request.method, path: url.pathname.slice(0, 2000), headers };
    // With every question on Cloudflare: it is how BizConnect knows the address and country above are Cloudflare's.
    if (where !== null) asked.place = where;
    return asked;
  }

  async function check(request) {
    const url = new URL(request.url);
    const host = url.hostname.toLowerCase();
    if (!ready) return { response: shut() };
    if (url.protocol !== "https:" || !hosts.includes(host)) return { response: plain(421, "Not found") };
    // The proof that the domain is the business's: its Wonder Access code, as one line. The code is not a secret.
    if (url.pathname === PROOF && HOST.test(code)) {
      if (request.method !== "GET" && request.method !== "HEAD") return { response: plain(405, "") };
      return { response: plain(200, request.method === "HEAD" ? null : code) };
    }

    // BizConnect's value, signed, with the headers this file always sends. It shows the domain runs this file with this app's key.
    if (url.pathname === WRAPPER) {
      const challenge = request.headers.get("x-wonder-access-challenge") ?? "";
      if (request.method !== "GET" || !/^[0-9a-f]{64}$/.test(challenge)) return { response: plain(404, "") };
      const response = plain(200, "");
      response.headers.set(SDK_HEADER, WONDER_ACCESS_SDK);
      response.headers.set(SIGNATURE, await sign("wonder-access-probe", WONDER_ACCESS_SDK, host, challenge));
      return { response };
    }
    const continuing = url.pathname === CONTINUE;
    if (continuing && typeof options.continueWithWonder !== "function") return { response: plain(404, "") };
    // An app that did not add it offers nothing, so there is nothing to ask.
    if (url.pathname === CONTINUE_STATE && typeof options.continueWithWonder !== "function") {
      if (request.method !== "GET" && request.method !== "HEAD") return { response: plain(405, "") };
      const response = plain(200, request.method === "HEAD" ? null : '{"active":false,"continuePath":null,"until":null,"visitor":null}');
      response.headers.set("content-type", "application/json; charset=utf-8");
      return { response };
    }

    const asked = told(request, url);
    const own = url.pathname === OWN || url.pathname.startsWith(`${OWN}/`);
    // Only the blocker's own short calls carry a body to BizConnect. The app's never do.
    if (own && request.method === "POST") asked.body = (await request.text()).slice(0, 2000);
    let answer = await ask(asked, own && request.method === "POST");

    // An allowed callback of this domain: BizConnect asked for the caller's token, and it alone may open the address.
    if (answer?.do === "token") {
      const sent = /^Bearer ([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)$/i.exec(request.headers.get("authorization") ?? "");
      if (own || !sent || sent[1].length > 8192) return { response: plain(401, "") };
      answer = await ask({ ...asked, step: "callback", token: sent[1] });
      if (answer?.do === "pass" && answer.visitor !== null) return { response: shut() };
    }

    if (answer?.do === "respond") {
      const status = answer.status;
      if (!Number.isInteger(status) || status < 200 || status > 599 || !Array.isArray(answer.headers)) return { response: shut() };
      const headers = new Headers();
      for (const pair of answer.headers) {
        if (!Array.isArray(pair) || typeof pair[0] !== "string" || typeof pair[1] !== "string") return { response: shut() };
        // BizConnect sets Wonder Access cookies and no other.
        if (pair[0].toLowerCase() === "set-cookie" && !pair[1].startsWith(COOKIES)) continue;
        headers.append(pair[0], pair[1]);
      }
      const bare = request.method === "HEAD" || status === 204 || status === 205 || status === 304 || typeof answer.body !== "string";
      return { response: new Response(bare ? null : answer.body, { status, headers }) };
    }

    const visitor = answer?.visitor ?? null;
    const known = visitor === null || (typeof visitor === "object" && typeof visitor.id === "string" && visitor.id !== "");
    // Of its own addresses, only a press of "Continue with Wonder" that BizConnect checked goes on, and only for a named person.
    const pressed = continuing && answer?.continuing === true && visitor !== null && visitor.method === "wonder";
    if (answer?.do !== "pass" || !known || (own && !pressed)) return { response: shut() };

    const headers = new Headers();
    request.headers.forEach((value, name) => {
      if (!IDENTITY.some((pattern) => pattern.test(name))) headers.set(name, value);
    });
    const theirs = cookies(request, false);
    if (theirs) headers.set("cookie", theirs);
    else headers.delete("cookie");
    // The 5 minutes after a yes in the Wonder app. Whatever a visitor sent under these names is already gone.
    const until = answer.continueUntil;
    const offered = visitor !== null && visitor.method === "wonder" && Number.isFinite(until) && until > (options.now?.() ?? Date.now()) / 1000;
    if (offered) {
      headers.set(UNTIL_HEADER, String(until));
      headers.set(NAME_HEADER, encodeURIComponent(String(visitor.name ?? "")));
      headers.set(ID_HEADER, encodeURIComponent(visitor.id));
      headers.set(EMAIL_HEADER, encodeURIComponent(String(visitor.email ?? "")));
    }

    // "Signed headers" is on for this domain: the origin can check that this request came through Wonder Access, for whom, and when.
    if (answer.sign === true) {
      const who = visitor === null ? null : { id: visitor.id, email: String(visitor.email ?? ""), name: String(visitor.name ?? ""), ekyc: visitor.ekyc === true, method: visitor.method ?? null, signedInAt: visitor.signedInAt ?? null };
      const seal = (visitor) => base64url(utf8.encode(JSON.stringify({ v: 1, host, method: request.method, path: url.pathname, time: Math.floor((options.now?.() ?? Date.now()) / 1000), nonce: hex(crypto.getRandomValues(new Uint8Array(16))), visitor })));
      const businessId = visitor?.businessId;
      let payload = seal(businessId ? { ...who, businessId, customRoles: visitor.customRoles, permissions: visitor.permissions } : who);
      if (businessId && payload.length > 3500) payload = seal({ ...who, businessId, permissionsOmitted: true });
      originKeys[host] ??= wonderAccessOriginKey({ host, secretKey: options.secretKey });
      headers.set(VERIFIED, payload);
      headers.set(VERIFIED_SIGNATURE, base64url(await hmac(await originKeys[host], `wonder-access-verified\n${payload}`)));
    }

    /** The app's headers, without what only Wonder Access may set. */
    const cleaned = (response) => {
      const out = new Headers(response.headers);
      out.delete("set-cookie");
      for (const cookie of response.headers.getSetCookie()) if (!cookie.trimStart().startsWith(COOKIES)) out.append("set-cookie", cookie);
      out.delete(SIGNED_IN);
      out.delete(SIGNED_OUT);
      // What a signed-in person sees is never kept by anyone in between.
      if (visitor) out.set("cache-control", "no-store");
      return out;
    };

    // "Continue with Wonder": the app makes its own session for exactly this visitor, and the 24 hours start.
    if (pressed) {
      let made;
      try {
        made = await options.continueWithWonder(visitor, new Request(request.url, { method: "POST", headers }));
      } catch {
        return { response: plain(502, "") };
      }
      if (typeof made?.status !== "number" || typeof made.headers?.getSetCookie !== "function") return { response: shut() };
      if (made.status < 400) {
        const more = await ask({ ...asked, step: "response", response: { status: 204, headers: { [SIGNED_IN]: "1" } } });
        if (more?.do !== "after") return { response: shut() };
      }
      return { response: new Response(made.body, { status: made.status, headers: cleaned(made) }) };
    }

    /** The app's answer, made ready for the browser. */
    async function finish(response) {
      if (response.status === 101) return response;
      const out = cleaned(response);
      let body = response.body;
      // Signed out of the app: BizConnect ends the Wonder Access session and clears its cookies.
      if (answer.after === true || response.headers.get(SIGNED_OUT) === "1") {
        const seen = {};
        for (const name of SEEN) {
          const value = response.headers.get(name);
          if (value !== null) seen[name] = value.slice(0, 8000);
        }
        const more = await ask({ ...asked, step: "response", response: { status: response.status, headers: seen } });
        for (const cookie of Array.isArray(more?.setCookies) ? more.setCookies : []) if (typeof cookie === "string" && cookie.startsWith(COOKIES)) out.append("set-cookie", cookie);
        // The navy bar, on a whole page. Its words, its style and where it goes are BizConnect's.
        if (typeof more?.bar === "string" && response.body !== null) {
          const page = await response.text();
          const end = page.toLowerCase().lastIndexOf("</body>");
          const whole = /^\s*(<!--[\s\S]*?-->\s*)*<(!doctype html|html[\s>])/i.test(page) && end > 0;
          body = page;
          let at = end;
          // First in the body: it pushes the app's own header down and never lies over it.
          if (more.barAt === "start") {
            const head = page.toLowerCase().indexOf("</head>");
            const from = head < 0 ? 0 : head;
            const open = /<body(?:\s(?:[^>"']|"[^"]*"|'[^']*')*)?>/i.exec(page.slice(from));
            const start = open ? from + open.index + open[0].length : -1;
            at = start <= end ? start : -1;
          }
          if (whole && at >= 0 && !page.includes('id="wonder-access-bar"')) {
            body = page.slice(0, at) + more.bar + page.slice(at);
            out.delete("content-length");
            out.delete("etag");
          }
        }
      }
      return new Response(body, { status: response.status, statusText: response.statusText, headers: out });
    }

    return {
      visitor,
      // The domain's "Inactivity auto-logout" in minutes, or null when it is off. For a page that runs wonderAccessIdleWatch itself.
      idleMinutes: visitor !== null && Number.isInteger(answer.idleMinutes) && answer.idleMinutes >= 5 && answer.idleMinutes <= 720 ? answer.idleMinutes : null,
      signingIn: answer.signingIn === true,
      // Set while the person may still use "Continue with Wonder": where its page is, and when it ends, in seconds since 1970.
      continueWithWonder: offered ? { path: CONTINUE, until } : null,
      request: new Request(request, { headers }),
      finish,
    };
  }

  /** The app's own sign-in is done for the person behind this request: the 24 hours start. */
  check.signedIn = async (request) => {
    const url = new URL(request.url);
    if (!ready || !hosts.includes(url.hostname.toLowerCase())) return false;
    const more = await ask({ ...told(request, url), step: "response", response: { status: 204, headers: { [SIGNED_IN]: "1" } } });
    return more?.do === "after";
  };

  /** The app signed this person out: their Wonder Access session ends too. Gives the Set-Cookie lines for the app's answer, or null. */
  check.signedOut = async (request) => {
    const url = new URL(request.url);
    if (!ready || !hosts.includes(url.hostname.toLowerCase())) return null;
    const more = await ask({ ...told(request, url), step: "response", response: { status: 204, headers: { [SIGNED_OUT]: "1" } } });
    if (more?.do !== "after" || !Array.isArray(more.setCookies)) return null;
    return more.setCookies.filter((cookie) => typeof cookie === "string" && cookie.startsWith(COOKIES));
  };

  return check;
}

/**
 * Checks Wonder Access for every request before the app answers: pages,
 * files, APIs and WebSockets, on every path and method.
 */
export function wonderAccess(options) {
  const check = wonderAccessCheck(options);
  return async (request) => {
    try {
      const result = await check(request);
      if (result.response) return result.response;
      let response;
      try {
        response = await options.app(result.request, result.visitor, { signingIn: result.signingIn, continueWithWonder: result.continueWithWonder, idleMinutes: result.idleMinutes });
      } catch {
        return plain(502, "");
      }
      return await result.finish(response);
    } catch {
      return shut();
    }
  };
}
