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
  method: "wonder" | "email";
}

/** Set while the person may still use "Continue with Wonder". */
export interface WonderAccessContinue {
  /** The hosted page with the button and its countdown. Link to it from the app's own sign-in page. */
  path: string;
  /** When it ends, in seconds since 1970. After that the person is back at the blocker. */
  until: number;
}

/** What the app is told beside the visitor. */
export interface WonderAccessState {
  /** True while the person still has to finish the app's own sign-in. */
  signingIn: boolean;
  continueWithWonder: WonderAccessContinue | null;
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
  | { response: Response; visitor?: undefined; signingIn?: undefined; continueWithWonder?: undefined; request?: undefined; finish?: undefined }
  | {
      response?: undefined;
      visitor: WonderAccessVisitor | null;
      /** True while the person still has to finish the app's own sign-in. */
      signingIn: boolean;
      continueWithWonder: WonderAccessContinue | null;
      /** The request for the app: no Wonder Access cookie, no identity header from outside. */
      request: Request;
      /** Give it the app's answer, and send what it returns. */
      finish: (response: Response) => Promise<Response>;
    };

export interface WonderAccessChecker {
  (request: Request): Promise<WonderAccessResult>;
  /** The app's own sign-in is done for the person behind this request. For a server that cannot set `x-wonder-access-signed-in` on its answer. */
  signedIn: (request: Request) => Promise<boolean>;
}

/** This file's version. BizConnect answers only a version it gave out that is still current. */
export const WONDER_ACCESS_SDK: string;

/** The whole wrapper: put it in front of everything the server serves. */
export function wonderAccess(options: WonderAccessOptions): (request: Request) => Promise<Response>;

/** The check alone, for Next.js middleware, Express and other servers that cannot be wrapped whole. */
export function wonderAccessCheck(settings: WonderAccessSettings): WonderAccessChecker;
