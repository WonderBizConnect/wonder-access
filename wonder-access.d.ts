// The types of wonder-access.js, the thin wrapper for an app on same-host protection.

/** Who Wonder Access let in. Take the name and the ID only from here. */
export interface WonderAccessVisitor {
  /** The person's Wonder user ID. After an email code: "email:" and the address. */
  id: string;
  email: string;
  name: string;
  /** True when Wonder says they passed eKYC. */
  ekyc: boolean;
  /** When they passed the blocker, in seconds since 1970. */
  signedInAt: number;
  /** "wonder": a yes in the Wonder app. "email": a 6-digit code, which proves the address and nothing more. */
  method: "wonder" | "email" | "email_password" | "phone_password";
  /**
   * From 1.10.0, and only when the business has Custom Roles on in BizConnect:
   * the business the domain belongs to, the custom roles this person holds in
   * it and every permission of those roles, once, in order. Both lists are
   * empty for a person with no role, and for one who passed with an email
   * code or a password. Left out while Custom Roles is off. A custom role
   * never lets anyone in: it describes a person who already was.
   */
  businessId?: string;
  customRoles?: WonderAccessCustomRole[];
  permissions?: string[];
  /**
   * Only in signed headers: true when the lists would have made the header
   * longer than 3,500 characters, so they were left out whole. Never read it
   * as "no permissions": ask `GET /.wonder-access/session` or BizConnect.
   */
  permissionsOmitted?: true;
}

/** One custom role of the business, as its admins named it. */
export interface WonderAccessCustomRole {
  slug: string;
  name: string;
  /** The role's key in an older system, when the business gave one. */
  legacyKey: string | null;
}

/**
 * What `GET /.wonder-access/session` answers for a signed-in visitor, from
 * 1.10.0, never cached: who they are, and their custom roles and permissions
 * when the business has Custom Roles on. 401 with `{ "visitor": null }` for
 * anyone else. Same origin only.
 */
export interface WonderAccessSession {
  visitor: { id: string; name: string; email: string; businessId?: string; customRoles?: WonderAccessCustomRole[]; permissions?: string[] } | null;
}

/** Set while the person may still use "Continue with Wonder". */
export interface WonderAccessContinue {
  /** The hosted page with the button and its countdown. Link to it from the app's own sign-in page. */
  path: string;
  /** When it ends, in seconds since 1970. After that the person is back at the blocker. */
  until: number;
}

/**
 * What `GET /.wonder-access/continue-state` answers, never cached. Active only
 * for a person who passed the blocker with the Wonder app and still has their
 * 5 minutes. For everyone else every value but `active` is null.
 *
 * The button for the app's own sign-in page reads it. One line draws it, with
 * the person's name and a countdown, and draws nothing when it is not active:
 *
 *   <div data-wonder-access-continue></div><script src="/.wonder-access/continue-widget.js" defer></script>
 *
 * `data-href` on the div names another path on the same host to post to.
 * Left out: `/.wonder-access/continue`.
 */
export interface WonderAccessContinueState {
  active: boolean;
  continuePath: string | null;
  /** When it ends, in seconds since 1970. */
  until: number | null;
  visitor: { name: string; id: string; email: string } | null;
}

/**
 * On the request for the app while "Continue with Wonder" may be shown, and
 * at no other time. The wrapper removes every `x-wonder-` header a visitor
 * sends, so these are safe to read. The name, the ID and the email are
 * percent-encoded: read them with `decodeURIComponent`.
 */
export type WonderAccessHandoffHeader =
  | "x-wonder-access-continue-until"
  | "x-wonder-access-visitor-name"
  | "x-wonder-access-visitor-id"
  | "x-wonder-access-visitor-email";

/**
 * "Sign out" in the app signs the person out of Wonder Access too. Set
 * `x-wonder-access-signed-out: 1` on the answer that ends the app's own
 * session, and keep that answer behind the app's own CSRF check. The wrapper
 * takes the header off, the Wonder Access session ends and its cookies are
 * cleared, so the next page is the blocker. From a browser the same is one
 * same-origin call: `POST /.wonder-access/sign-out` with the body `{}`.
 */
export type WonderAccessSignedOutHeader = "x-wonder-access-signed-out";

/**
 * On the request for the app when "Signed headers" is on for the domain in
 * BizConnect, for every request Wonder Access let in. `x-wonder-access-verified`
 * is base64url JSON: `{ v: 1, host, method, path, time, nonce, visitor }`.
 * `x-wonder-access-verified-signature` is the base64url HMAC-SHA256 of
 * `"wonder-access-verified\n" + that header`, keyed with the origin key as
 * text. An origin checks both with `verifyWonderAccessOrigin`.
 */
export type WonderAccessVerifiedHeader = "x-wonder-access-verified" | "x-wonder-access-verified-signature";

/** What an origin learns from a request with good signed headers. */
export interface WonderAccessVerified {
  /** Who was let in. Null only while Wonder Access is off for the host. */
  visitor: WonderAccessVisitor | null;
  host: string;
  method: string;
  path: string;
  /** When the wrapper signed it, in seconds since 1970. */
  signedAt: number;
  /** 32 hex characters, new for every request. */
  nonce: string;
}

export interface WonderAccessOriginSettings {
  /** The public host people type, as in BizConnect. Not the origin's own address. */
  host: string;
  /** The origin key from `wonderAccessOriginKey`. Give two while the app's secret key is being replaced. */
  originKey: string | readonly string[];
  /** The time, in milliseconds since 1970. Left out: the server's own clock, which must be right to within 30 seconds. */
  now?: () => number;
  /**
   * For an origin with more than one process, server or Worker isolate: a store they all share.
   * It records the nonce and answers in one step, exactly `true` the first time and `false` when
   * it was shown before. It is asked once for each good request, in place of the memory inside
   * this process, and that memory is never used instead: any other answer, an error or a store
   * that is too slow gives null. Make one with `createRedisSeenStore`, `createUpstashSeenStore`,
   * `createD1SeenStore` or `createSupabaseSeenStore`, or write one over a Durable Object.
   * Cloudflare Workers KV must not be used: it cannot take a nonce once.
   * Left out: each signed request is still taken once, by a memory inside this process of up to
   * 10,000 nonces. That memory is not shared: a request copied in transit can be sent once to
   * each other instance for up to 60 seconds, to the same method and path.
   */
  seen?: WonderAccessSeen;
  /** Refuse every request unless a shared `seen` is given. Set it on every origin with more than one instance. */
  requireSharedSeen?: boolean;
  /** Says this origin is one process on purpose: the memory inside it is enough, and the warning about it is not written. */
  singleInstance?: boolean;
}

/** What `verifyWonderAccessOrigin` tells a `seen` beside the nonce. */
export interface WonderAccessSeenContext {
  /** The public host, in lower case. */
  host: string;
  /** The verifier's clock, in milliseconds since 1970. */
  now: number;
  /** How long to keep the nonce, in milliseconds. */
  ttlMs: number;
}

/**
 * Records the nonce if it is not there yet, in one step. `true`: first use. `false`: already used.
 * `until` is in seconds since 1970. A `seen` written for two arguments keeps working.
 */
export type WonderAccessSeen = (nonce: string, until: number, context?: WonderAccessSeenContext) => boolean | Promise<boolean>;

export interface WonderAccessSeenStoreOptions {
  /** The start of every key. Left out: "wonder-access:seen:v1". Every instance of an origin must use the same one. */
  prefix?: string;
  /** How long the store may take, in milliseconds. Left out: 3000. A store that is later is an error, never a yes. */
  timeoutMs?: number;
  /** The clock for a call made without the verifier. The verifier gives its own. */
  now?: () => number;
  /** The host for a call made without the verifier. Given as well as the verifier's, the two must be the same. */
  host?: string;
}

export interface WonderAccessHttpSeenStoreOptions extends WonderAccessSeenStoreOptions {
  /** Left out: the server's own `fetch`. */
  send?: typeof fetch;
}

export type WonderAccessRedis =
  | { kind: "node-redis"; client: { set(key: string, value: string, options: { NX: true; PX: number }): unknown } }
  | { kind: "ioredis"; client: { set(key: string, value: string, px: "PX", ttlMs: number, nx: "NX"): unknown } };

/**
 * A shared `seen` kept in Redis: one `SET key 1 NX PX ttl` for each signed request.
 * Use a database of its own with `maxmemory-policy noeviction`.
 */
export function createRedisSeenStore(redis: WonderAccessRedis, options?: WonderAccessSeenStoreOptions): WonderAccessSeen;

/** A shared `seen` kept in Upstash Redis over its REST address, which must be https. */
export function createUpstashSeenStore(options: WonderAccessHttpSeenStoreOptions & { url: string; token: string }): WonderAccessSeen;

/**
 * A shared `seen` kept in the origin's own Cloudflare D1 database, in the table `wonder_access_seen`.
 * Give the D1 binding, or a session opened with "first-primary".
 */
export function createD1SeenStore(
  db: { prepare(sql: string): { bind(...values: (string | number)[]): { all(): Promise<{ success?: boolean; results?: unknown[] }> } } },
  options?: WonderAccessSeenStoreOptions,
): WonderAccessSeen;

/**
 * A shared `seen` kept in the origin owner's own Supabase project, through the function
 * `public.wonder_access_claim_seen`. `secretKey` is the project's secret or service-role key,
 * on the server only; a publishable key is refused.
 */
export function createSupabaseSeenStore(options: WonderAccessHttpSeenStoreOptions & { url: string; secretKey: string }): WonderAccessSeen;

/**
 * The key an origin checks signed headers with: 64 hex characters, made from
 * the app's secret key and the host with HMAC-SHA256. Work it out once where
 * the secret key is and keep it in the origin's own settings, never in a page.
 */
export function wonderAccessOriginKey(settings: { host: string; secretKey: string }): Promise<string>;

/**
 * For an origin behind the wrapper: who Wonder Access let in for this very
 * request, or null. Refuse a request that gives null, so nobody can reach the
 * origin around Wonder Access. The same signed request gives null the second
 * time: replay protection is on by default for each instance, and a shared
 * `seen` makes it hold across instances. From 1.11.0 a `seen` must answer
 * exactly `true`, and one that is not a function gives null.
 */
export function verifyWonderAccessOrigin(
  request: { url: string; method: string; headers: { get(name: string): string | null } },
  settings: WonderAccessOriginSettings,
): Promise<WonderAccessVerified | null>;

/** What the app is told beside the visitor. */
export interface WonderAccessState {
  /** True while the person still has to finish the app's own sign-in. */
  signingIn: boolean;
  continueWithWonder: WonderAccessContinue | null;
  /** The domain's "Inactivity auto-logout" in minutes, or null when it is off or nobody is signed in. */
  idleMinutes: number | null;
}

export interface WonderAccessSettings {
  /** The app's own hosts, as people type them. Each is a domain on same-host protection in BizConnect. Any other host is refused. */
  hosts: readonly string[];
  /** The business's Wonder Access code, from the domain's page. */
  code: string;
  /** The app's App ID and secret key, from the app's page. Keep the secret key in the server's own settings. */
  appId: string;
  secretKey: string;
  /** How long to wait for BizConnect, from 100 to 10000. Left out: 3000. No answer in time opens nothing. */
  timeoutMs?: number;
  /** How BizConnect is called. Left out: the server's own fetch. */
  send?: (request: Request) => Promise<Response>;
  /** The time, in milliseconds since 1970. Left out: the server's own clock, which must be right to within 5 minutes. */
  now?: () => number;
  /**
   * "Continue with Wonder". Runs only when the person pressed the button on
   * the hosted page within 5 minutes of passing the blocker with the Wonder
   * app. Make the app's own new session for exactly this visitor and give the
   * answer to send, such as a redirect with the session's cookie. An answer
   * below 400 ends the 5 minutes: the person is signed in for 24 hours.
   * Left out: the page is not offered.
   */
  continueWithWonder?: (visitor: WonderAccessVisitor, request: Request) => Response | Promise<Response>;
}

export interface WonderAccessOptions extends WonderAccessSettings {
  /**
   * The app itself. It runs only for a request Wonder Access let in.
   * `visitor` is null only while Wonder Access is off for the host.
   */
  app: (request: Request, visitor: WonderAccessVisitor | null, state: WonderAccessState) => Response | Promise<Response>;
}

export type WonderAccessResult =
  | { response: Response; visitor?: undefined; idleMinutes?: undefined; signingIn?: undefined; continueWithWonder?: undefined; request?: undefined; finish?: undefined }
  | {
      response?: undefined;
      visitor: WonderAccessVisitor | null;
      /** The domain's "Inactivity auto-logout" in minutes, or null when it is off or nobody is signed in. */
      idleMinutes: number | null;
      /** True while the person still has to finish the app's own sign-in. */
      signingIn: boolean;
      continueWithWonder: WonderAccessContinue | null;
      /** The request for the app: no Wonder Access cookie, no identity header from outside, the four `WonderAccessHandoffHeader`s while they apply, and the two `WonderAccessVerifiedHeader`s when "Signed headers" is on for the domain. */
      request: Request;
      /** Give it the app's answer, and send what it returns. */
      finish: (response: Response) => Promise<Response>;
    };

export interface WonderAccessChecker {
  (request: Request): Promise<WonderAccessResult>;
  /** The app's own sign-in is done for the person behind this request. For a server that cannot set `x-wonder-access-signed-in` on its answer. */
  signedIn: (request: Request) => Promise<boolean>;
  /**
   * The app signed the person behind this request out: their Wonder Access session ends too. Add every line it gives
   * as a `set-cookie` header on the app's answer. Null: BizConnect did not answer, and the session still stands.
   * For a server that cannot set `x-wonder-access-signed-out` on its answer.
   */
  signedOut: (request: Request) => Promise<string[] | null>;
}

/** This file's version. BizConnect answers only a version it gave out that is still current. */
export const WONDER_ACCESS_SDK: string;

/**
 * For a browser, not for the server. Signs the person out of Wonder Access
 * after `minutes` (5 to 720) with no pointer, key, scroll or touch in any tab
 * of this site: it posts to `/.wonder-access/sign-out`, sends the window the
 * event `wonder-access:signed-out` and loads the page again. The navy bar
 * already runs it, so only a page that gets no bar needs to call it, with the
 * `idleMinutes` the server was given. BizConnect ends a session nobody used
 * for that long whatever a browser does.
 */
export function wonderAccessIdleWatch(settings: { minutes: number }): void;

/** The whole wrapper: put it in front of everything the server serves. */
export function wonderAccess(options: WonderAccessOptions): (request: Request) => Promise<Response>;

/** The check alone, for Next.js middleware, Express and other servers that cannot be wrapped whole. */
export function wonderAccessCheck(settings: WonderAccessSettings): WonderAccessChecker;
