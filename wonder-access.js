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
// BizConnect answers only this file, unchanged, at a version it still
// accepts. When it asks for a newer one, save the current file from the
// domain's page in the dashboard.

/** This file's version. It is sent, signed with the app's secret key, with every question. */
export const WONDER_ACCESS_SDK = "1.1.0";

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
/** Every Wonder Access cookie starts with this. The app never sees one and cannot set one. */
const COOKIES = "__Host-wonder_access";
const SIGNED_IN = "x-wonder-access-signed-in";
const HOST = /^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$/;
/** What BizConnect is told about a request, with the browser's own "sec-" headers. Never the app's cookies, its address after "?" or its body. */
const TOLD = ["accept", "accept-language", "origin", "upgrade", "user-agent", "cf-connecting-ip", "cf-ipcountry", "x-wonder-access-key"];
/** Headers that claim who someone is. A visitor can send any of them, so none reaches the app. */
const IDENTITY = [/^x-wonder-/, /^x-forwarded-(user|email|groups|preferred-username)$/, /^x-remote-/, /^remote-user$/, /^x-auth-/, /^x-user(-.*)?$/];
/** What BizConnect is told about the app's answer, when it asks. Never the answer itself. */
const SEEN = ["content-type", "content-length", "content-encoding", "content-security-policy", SIGNED_IN];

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

  function told(request, url) {
    const headers = {};
    let count = 0;
    request.headers.forEach((value, name) => {
      if ((TOLD.includes(name) || name.startsWith("sec-")) && count < 40) {
        headers[name] = value.slice(0, 2000);
        count += 1;
      }
    });
    const ours = cookies(request, true);
    if (ours) headers["cookie"] = ours.slice(0, 8000);
    return { v: 1, host: url.hostname.toLowerCase(), method: request.method, path: url.pathname.slice(0, 2000), headers };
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
    const answer = await ask(asked, own && request.method === "POST");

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

    /** The app's headers, without what only Wonder Access may set. */
    const cleaned = (response) => {
      const out = new Headers(response.headers);
      out.delete("set-cookie");
      for (const cookie of response.headers.getSetCookie()) if (!cookie.trimStart().startsWith(COOKIES)) out.append("set-cookie", cookie);
      out.delete(SIGNED_IN);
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
      if (answer.after === true) {
        const seen = {};
        for (const name of SEEN) {
          const value = response.headers.get(name);
          if (value !== null) seen[name] = value.slice(0, 8000);
        }
        const more = await ask({ ...asked, step: "response", response: { status: response.status, headers: seen } });
        for (const cookie of Array.isArray(more?.setCookies) ? more.setCookies : []) if (typeof cookie === "string" && cookie.startsWith(COOKIES)) out.append("set-cookie", cookie);
        // The navy bar, once, on the first whole page after sign-in. Its words and style are BizConnect's.
        if (typeof more?.bar === "string" && response.body !== null) {
          const page = await response.text();
          const end = page.toLowerCase().lastIndexOf("</body>");
          const whole = /^\s*(<!--[\s\S]*?-->\s*)*<(!doctype html|html[\s>])/i.test(page) && end > 0;
          body = page;
          if (whole && !page.includes('id="wonder-access-bar"')) {
            body = page.slice(0, end) + more.bar + page.slice(end);
            out.delete("content-length");
            out.delete("etag");
          }
        }
      }
      return new Response(body, { status: response.status, statusText: response.statusText, headers: out });
    }

    return {
      visitor,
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
        response = await options.app(result.request, result.visitor, { signingIn: result.signingIn, continueWithWonder: result.continueWithWonder });
      } catch {
        return plain(502, "");
      }
      return await result.finish(response);
    } catch {
      return shut();
    }
  };
}
