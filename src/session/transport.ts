import { GmessagesError } from "../errors.js";
import { create } from "@bufbuild/protobuf";
import { sha1 } from "@noble/hashes/legacy.js";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils.js";
import { CLIENT_VERSION } from "./codecs.js";
import type { ConfigVersion } from "../measured/gen/measured_pb.js";
import { AuthHeaderSchema, ConfigVersionSchema, type AuthHeader } from "../measured/gen/measured_pb.js";
import { parseLossless, type JsonValue } from "../codec/json.js";
import {
  absorbSetCookies,
  narrowJar,
  setCookieHeaders,
  toCookieHeader,
  type CookieJar,
} from "./cookies.js";
import { ROTATION_USER_AGENT } from "./rotation.js";

export type EndpointKind = "relay" | "rotation";

/**
 * The Messages relay requires an Android User-Agent; `accounts.google.com` rotation refuses it with
 * a 403 and `hfcr=2147483647` ("never rotate again"). Two User-Agents by endpoint, on purpose.
 * Making them agree breaks one call or the other.
 */
export const RELAY_USER_AGENT =
  "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) " +
  "Chrome/146.0.0.0 Safari/537.36";

export { ROTATION_USER_AGENT };

export function userAgentFor(kind: EndpointKind): string {
  return kind === "relay" ? RELAY_USER_AGENT : ROTATION_USER_AGENT;
}

export const PBLITE_CONTENT_TYPE = "application/json+protobuf";
/** Some responses carry the pblite body under `text/plain`. Same body, same parse. */
export const PBLITE_CONTENT_TYPE_ALIAS = "text/plain";

/** Accepts the parameterised forms too, e.g. `text/plain; charset=UTF-8`. */
export function isPbliteContentType(value: string | null | undefined): boolean {
  if (value === null || value === undefined || value === "") return true;
  const essence = value.split(";")[0]?.trim().toLowerCase() ?? "";
  return essence === PBLITE_CONTENT_TYPE || essence === PBLITE_CONTENT_TYPE_ALIAS;
}

export type TransportErrorKind =
  | "unauthorized"
  | "http"
  | "network"
  | "content-type"
  | "malformed"
  | "credentials";

export interface TransportErrorInit {
  readonly kind: TransportErrorKind;
  readonly url?: string | null;
  readonly status?: number | null;
  readonly cause?: unknown;
}

export class TransportError extends GmessagesError {
  readonly kind: TransportErrorKind;
  readonly url: string | null;
  readonly status: number | null;

  constructor(message: string, init: TransportErrorInit) {
    super(message, { cause: init.cause });
    this.name = "TransportError";
    this.kind = init.kind;
    this.url = init.url ?? null;
    this.status = init.status ?? null;
  }
}

export interface JarUpdate {
  readonly jar: CookieJar;
  readonly advanced: readonly string[];
  readonly removed: readonly string[];
}

export interface TransportDeps {
  /** Required, no global default: a bare `fetch` would go out unauthenticated. */
  readonly fetchImpl: typeof fetch;
  readonly now: () => number;
  /** Read on every request and again at absorption. The jar lives with the caller. */
  readonly getJar: () => CookieJar;
  /** Where absorbed rotations go. the module owns persistence; this module never writes a file. */
  readonly onJarUpdate?: (update: JarUpdate) => void;
  /** `X-Goog-Api-Key`, page-injected in Google's client and therefore supplied by the caller. */
  readonly apiKey?: string;
  readonly origin?: string;
  /** Off by default: sending `SAPISIDHASH` asserts a requirement the evidence refutes. */
  readonly sapisidHash?: boolean;
}

export interface TransportRequest {
  readonly url: string;
  readonly kind?: EndpointKind;
  readonly method?: string;
  readonly body?: NonNullable<RequestInit["body"]>;
  readonly headers?: Readonly<Record<string, string>>;
  readonly signal?: AbortSignal;
}

export interface UnaryResponse {
  readonly status: number;
  readonly contentType: string | null;
  readonly text: string;
  readonly body: readonly JsonValue[];
}

export const MESSAGES_ORIGIN = "https://messages.google.com";

/**
 * The relay's API host, under either of the two names it answers to.
 *
 * One host serves both `Messaging` and `Registration`, so this is a host test and never a
 * request-kind test — the two RPCs travel under different labels to the same door.
 */
export function isRelayApiHost(url: string): boolean {
  const { hostname } = new URL(url);
  return (
    hostname.endsWith("instantmessaging-pa.clients6.google.com") ||
    hostname.endsWith("instantmessaging-pa.googleapis.com")
  );
}

/**
 * Every HTTP request leaves through here, so every `Set-Cookie` is absorbed here and nowhere else.
 * Design decisions and their rejected alternatives are in
 */
export class Transport {
  constructor(private readonly deps: TransportDeps) {}

  /**
   * The chokepoint. Returns the response with its body untouched, and does not throw on an HTTP
   * status: a `Response` is a value, and the stream path needs both the status and the unread body.
   */
  async send(request: TransportRequest): Promise<Response> {
    const res = await this.deps.fetchImpl(request.url, {
      method: request.method ?? (request.body === undefined ? "GET" : "POST"),
      headers: this.buildHeaders(request),
      // Conditional, not `body: undefined`: a GET carrying an explicit undefined body is not the same
      // request as one with no body key, and some runtimes treat the two differently.
      ...(request.body !== undefined ? { body: request.body } : {}),
      ...(request.signal ? { signal: request.signal } : {}),
      redirect: "follow",
    });
    this.absorb(res);
    return res;
  }

  /**
   * A `typeof fetch` adapter for callers that own their own response handling's
   * receive loop, which classifies statuses itself and reads the body as a stream.
   */
  asFetch(kind: EndpointKind = "relay"): typeof fetch {
    const impl = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
      // Hoisted: calling the converter inside the spread condition and again in the value leaves the
      // compiler unable to narrow away the `undefined`, and would convert twice besides.
      const headers = headersToRecord(init?.headers);
      return this.send({
        url: typeof input === "string" ? input : input instanceof URL ? input.href : input.url,
        kind,
        ...(init?.method !== undefined ? { method: init.method } : {}),
        ...(init?.body != null ? { body: init.body } : {}),
        ...(headers !== undefined ? { headers } : {}),
        ...(init?.signal ? { signal: init.signal } : {}),
      });
    };
    return impl as unknown as typeof fetch;
  }

  /** A call whose body this client read here. Non-2xx rejects with a typed error carrying the status. */
  async callUnary(request: TransportRequest): Promise<UnaryResponse> {
    let res: Response;
    try {
      res = await this.send(request);
    } catch (cause) {
      throw new TransportError("transport: request failed", {
        kind: "network",
        url: request.url,
        cause,
      });
    }

    const contentType = res.headers.get("content-type");
    if (!res.ok) {
      void res.body?.cancel().catch(() => {});
      throw new TransportError(`transport: HTTP ${res.status}`, {
        kind: res.status === 401 ? "unauthorized" : "http",
        url: request.url,
        status: res.status,
      });
    }

    const text = await res.text();
    if (!isPbliteContentType(contentType)) {
      throw new TransportError(`transport: unexpected content type ${contentType}`, {
        kind: "content-type",
        url: request.url,
        status: res.status,
      });
    }

    let value: JsonValue;
    try {
      value = parseLossless(text);
    } catch {
      // The parse error is deliberately not chained: a response body can carry session material
      // and parse errors quote their input.
      throw new TransportError("transport: response body is not JSON", {
        kind: "malformed",
        url: request.url,
        status: res.status,
      });
    }
    if (!Array.isArray(value)) {
      throw new TransportError("transport: response body is not a pblite array", {
        kind: "malformed",
        url: request.url,
        status: res.status,
      });
    }

    return { status: res.status, contentType, text, body: value };
  }

  private buildHeaders(request: TransportRequest): Headers {
    const kind = request.kind ?? "relay";
    const presented = narrowJar(this.deps.getJar());
    const origin = this.deps.origin ?? MESSAGES_ORIGIN;
    const headers = new Headers();

    headers.set("cookie", toCookieHeader(presented));
    headers.set("user-agent", userAgentFor(kind));
    if (request.body !== undefined) {
      headers.set("content-type", kind === "relay" ? PBLITE_CONTENT_TYPE : "application/json");
    }
    if (isRelayApiHost(request.url)) {
      // ORIGIN, and it is a credential's other half rather than decoration.
      //
      // The API host authenticates us by the Messages login cookie, and a cookie alone is
      // forgeable by any site, so its frontend will not treat one as a credential unless the
      // request also says which origin is presenting it. Without this line the cookie is not
      // rejected — it is never considered.
      //
      // Measured 2026-08-04 against RegisterRefresh, one request apart, same jar, same body: with
      // no Origin the 401 body is `[16, "Request had invalid authentication credentials …"]` and
      // stops there; adding Origin alone turns the same 401 into that message plus
      // `ErrorInfo["SESSION_COOKIE_INVALID"]` naming the cookie and the method. The second is the
      // frontend acknowledging the cookie, which is the state a client is in when it
      // succeeds; the first is the state this library was in when it could not.
      //
      // Google's own client never writes this header, and that is why no bundle mentions it:
      // `V5a` (the bundle) sets Content-Type and X-User-Agent and leans on
      // `withCredentials`, so the browser stamps Origin on the cross-site XHR for it. this library is not
      // a browser, so this library has to say it out loud.
      //
      // It also has to be the SAME origin the SAPISIDHASH below is computed over: that digest is
      // a claim about an origin, and a claim the request does not declare cannot be checked.
      headers.set("origin", origin);
      // The API key belongs to this host too. Sending it to messages.google.com — a Google
      // frontend rather than an API endpoint — gets a 403 on the config probe, the request whose
      // whole job is telling us whether the jar is alive. Measured 2026-08-04: with the key, 403;
        // scoped to this host, the probe succeeds without it.
      //
      // Scoped by HOST rather than by request kind, because this one host serves BOTH Messaging
      // and Registration while the adapter labels the latter "credentials": scoping by kind
      // starved RegisterRefresh of the key. Measured the same day.
      if (this.deps.apiKey !== undefined && this.deps.apiKey !== "") {
        headers.set("x-goog-api-key", this.deps.apiKey);
      }
    }
    if (this.deps.sapisidHash === true) {
      const authorization = sapisidHashHeader(presented, { origin, nowMs: this.deps.now() });
      if (authorization !== null) headers.set("authorization", authorization);
    }
    for (const [name, value] of Object.entries(request.headers ?? {})) headers.set(name, value);
    return headers;
  }

  private absorb(res: Response): void {
    const directives = setCookieHeaders(res);
    if (directives.length === 0) return;

    // Re-read the jar instead of folding into the snapshot this request was built from. With two
    // requests in flight, the older snapshot would publish a jar that rolls back a rotation the
    // other one already absorbed.
    const current = narrowJar(this.deps.getJar());
    const result = absorbSetCookies(current, directives, this.deps.now());
    if (result.advanced.length === 0 && result.removed.length === 0) return;
    this.deps.onJarUpdate?.({
      jar: result.jar,
      advanced: result.advanced,
      removed: result.removed,
    });
  }
}

/** `GDitto` and `Bugle` are both accepted and the choice was shown not to matter. */
export const RELAY_NETWORK = "GDitto";

export interface AuthHeaderInit {
  readonly requestId: string;
  readonly tachyonAuthToken: Uint8Array;
  readonly network?: string;
  readonly configVersion?: ConfigVersion;
}

/** The relay auth header (`gmeasured.AuthHeader`). Callers place it in their request envelope. */
export function createAuthHeader(init: AuthHeaderInit): AuthHeader {
  if (init.tachyonAuthToken.length === 0) {
    throw new TransportError("transport: relay auth header has no token", { kind: "credentials" });
  }
  return create(AuthHeaderSchema, {
    requestId: init.requestId,
    network: init.network ?? RELAY_NETWORK,
    tachyonAuthToken: init.tachyonAuthToken,
    // A populated version, never an empty one: Registration DISPATCHES on the declared client
    // version and answers 501 UNIMPLEMENTED to an empty one.
    configVersion: init.configVersion ?? create(ConfigVersionSchema, { f3: CLIENT_VERSION.year, f4: CLIENT_VERSION.month, f5: CLIENT_VERSION.day, f7: CLIENT_VERSION.v1, f9: CLIENT_VERSION.v2 }),
  });
}

export interface SapisidHashOptions {
  readonly origin?: string;
  /** Epoch milliseconds. Required for the timestamped branch, which is the default. */
  readonly nowMs?: number;
  readonly timestamped?: boolean;
}

// Each label hashes a DIFFERENT cookie. Computing one digest and relabelling it three times
// coincides on accounts where 1P/3P carry the same value, and breaks the moment they diverge.
const SECURE_TOKENS = [
  { label: "SAPISIDHASH", cookie: "SAPISID" },
  { label: "SAPISID1PHASH", cookie: "__Secure-1PAPISID" },
  { label: "SAPISID3PHASH", cookie: "__Secure-3PAPISID" },
] as const;

const INSECURE_TOKENS = [{ label: "APISIDHASH", cookie: "APISID" }] as const;

/** Null when the jar carries none of the cookies the origin's tokens are built from. */
export function sapisidHashHeader(jar: CookieJar, options: SapisidHashOptions = {}): string | null {
  const origin = options.origin ?? MESSAGES_ORIGIN;
  const timestamped = options.timestamped ?? true;
  const tokens = origin.startsWith("https://") ? SECURE_TOKENS : INSECURE_TOKENS;

  const parts: string[] = [];
  for (const token of tokens) {
    const cookie = jar[token.cookie];
    if (cookie === undefined || cookie === "") continue;
    parts.push(`${token.label} ${sapisidDigest(cookie, origin, timestamped, options.nowMs ?? 0)}`);
  }
  return parts.length === 0 ? null : parts.join(" ");
}

function sapisidDigest(
  cookie: string,
  origin: string,
  timestamped: boolean,
  nowMs: number,
): string {
  if (!timestamped) return hexSha1(`${cookie} ${origin}`);
  const ts = Math.floor(nowMs / 1000);
  return `${ts}_${hexSha1(`${ts} ${cookie} ${origin}`)}`;
}

const hexSha1 = (text: string): string => bytesToHex(sha1(utf8ToBytes(text)));

function headersToRecord(init: RequestInit["headers"]): Record<string, string> | undefined {
  if (init === undefined) return undefined;
  return Object.fromEntries(new Headers(init).entries());
}
