import { GmessagesError } from "../errors.js";
import { create } from "@bufbuild/protobuf";
import { sha1 } from "@noble/hashes/legacy.js";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils.js";
import { CLIENT_VERSION } from "./codecs.js";
import type { ConfigVersion } from "../measured/gen/measured_pb.js";
import { AuthHeaderSchema, ConfigVersionSchema, type AuthHeader } from "../measured/gen/measured_pb.js";
import { z } from "zod";
import { parseLossless, type JsonValue } from "../codec/json.js";
import {
  absorbSetCookies,
  narrowJar,
  setCookieHeaders,
  toCookieHeader,
  type CookieJar,
} from "./cookies.js";
import { ROTATION_USER_AGENT } from "./rotation.js";
import { ladderDelayMs } from "./reconnect.js";

export type EndpointKind = "relay" | "rotation";

/**
 * Two User-Agents by endpoint. Measured: `accounts.google.com` rotation REFUSES the Android string with
 * a 403 and `hfcr=2147483647` ("never rotate again"), so rotation sends a desktop one. Not measured:
 * that the relay needs the Android one. It has only ever been called with it, and nothing recorded says
 * it cares; Google's own client sends whatever browser it runs in. Kept as the
 * known-working value, not as a requirement.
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
  readonly grpcStatus?: string | null;
  readonly reason?: string | null;
  readonly tachyonErrorCode?: number | null;
  readonly bodyExcerpt?: string | null;
  readonly cause?: unknown;
}

export class TransportError extends GmessagesError {
  readonly kind: TransportErrorKind;
  readonly url: string | null;
  readonly status: number | null;
  /** The gRPC status name the failed body carried, e.g. `UNAUTHENTICATED`. Null when it carried none. */
  readonly grpcStatus: string | null;
  /**
   * The `ErrorInfo` reason, e.g. `SESSION_COOKIE_INVALID` — the token that tells a dead jar from any
   * other 401 (measured live). Null when the body carried none this parser could read.
   */
  readonly reason: string | null;
  /**
   * The relay's own error code, from a `TachyonError` among the failed body's details: field 1 of the detail
   * whose type URL ends in `google.internal.communications.instantmessaging.v1.TachyonError`. Null when the
   * body carried none. {@link TACHYON_ERROR_ATTESTATION_REQUIRED} is the one with a known meaning.
   */
  readonly tachyonErrorCode: number | null;
  /**
   * The first {@link ERROR_BODY_EXCERPT_BYTES} of the failed body, for a caller that wants what the
   * parser did not. Kept OFF the message on purpose: the message is what gets logged.
   */
  readonly bodyExcerpt: string | null;

  constructor(message: string, init: TransportErrorInit) {
    super(message, { cause: init.cause });
    this.name = "TransportError";
    this.kind = init.kind;
    this.url = init.url ?? null;
    this.status = init.status ?? null;
    this.grpcStatus = init.grpcStatus ?? null;
    this.reason = init.reason ?? null;
    this.tachyonErrorCode = init.tachyonErrorCode ?? null;
    this.bodyExcerpt = init.bodyExcerpt ?? null;
  }
}

/** Unary relay attempts in all: `AA: 3` in Google's retry wrapper (`_.ZA`, the bundle, L40462-40466). */
export const UNARY_RELAY_ATTEMPTS = 3;
// On top of each ladder rung Google adds `floor(random() * 250) + 250` ms (the bundle, L39559-39560).
const UNARY_RETRY_JITTER_MIN_MS = 250;
const UNARY_RETRY_JITTER_SPAN_MS = 250;
/** How much of a failed body is kept on the error. Enough for Google's status JSON, never unbounded. */
export const ERROR_BODY_EXCERPT_BYTES = 2048;

export interface JarUpdate {
  readonly jar: CookieJar;
  readonly advanced: readonly string[];
  readonly removed: readonly string[];
}

export interface TransportDeps {
  /** Required, no global default: a bare `fetch` would go out unauthenticated. */
  readonly fetchImpl: typeof fetch;
  readonly now: () => number;
  /** Waits between unary retries. Defaults to a real timer; tests inject a fake. */
  readonly sleep?: (ms: number) => Promise<void>;
  /** Jitter source in [0, 1) for those retries. Defaults to Math.random. */
  readonly random?: () => number;
  /** Read on every request and again at absorption. The jar lives with the caller. */
  readonly getJar: () => CookieJar;
  /** Where absorbed rotations go. The caller owns persistence; this module never writes a file. */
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
 */
export class Transport {
  private readonly sleep: (ms: number) => Promise<void>;
  private readonly random: () => number;

  constructor(private readonly deps: TransportDeps) {
    this.sleep = deps.sleep ?? ((ms) => new Promise<void>((resolve) => setTimeout(resolve, ms)));
    this.random = deps.random ?? Math.random;
  }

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
   * A `typeof fetch` adapter for callers that own their own response handling, such as the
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

  /**
   * A call whose body this client reads here. Non-2xx rejects with a typed error carrying the status.
   *
   * Relay calls retry a 5xx or a network failure: {@link UNARY_RELAY_ATTEMPTS} in all, spaced by the
   * rebind ladder plus 250-499 ms of jitter (`a.Is.retry`, the bundle, L39543-39560, with `mv: DVa`,
   * the bundle, L40462-40466). Never a 4xx — the request is wrong, not the weather — and never rotation, which
   * runs on its own cadence against a host that answers a hot retry with 429.
   */
  async callUnary(request: TransportRequest): Promise<UnaryResponse> {
    const retries = (request.kind ?? "relay") === "relay";
    for (let attempt = 1; ; attempt += 1) {
      try {
        return await this.callUnaryOnce(request);
      } catch (error) {
        if (
          !retries ||
          attempt >= UNARY_RELAY_ATTEMPTS ||
          !isRetryable(error) ||
          request.signal?.aborted === true
        ) {
          throw error;
        }
        const jitter = UNARY_RETRY_JITTER_MIN_MS + Math.floor(this.random() * UNARY_RETRY_JITTER_SPAN_MS);
        await this.sleep(ladderDelayMs(attempt) + jitter);
      }
    }
  }

  private async callUnaryOnce(request: TransportRequest): Promise<UnaryResponse> {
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
      // Keep what the body says. A bare `HTTP 401` cannot tell dead cookies (`SESSION_COOKIE_INVALID`)
      // from a refused token, and that distinction is the whole of the recovery advice.
      const excerpt = await readExcerpt(res, ERROR_BODY_EXCERPT_BYTES);
      const facts = parseErrorBody(excerpt);
      const detail = [
        facts.grpcStatus,
        facts.reason,
        facts.tachyonErrorCode === null ? null : `TachyonError ${facts.tachyonErrorCode}`,
      ]
        .filter((part) => part !== null)
        .join(" ");
      throw new TransportError(`transport: HTTP ${res.status}${detail === "" ? "" : ` ${detail}`}`, {
        kind: res.status === 401 ? "unauthorized" : "http",
        url: request.url,
        status: res.status,
        grpcStatus: facts.grpcStatus,
        reason: facts.reason,
        tachyonErrorCode: facts.tachyonErrorCode,
        bodyExcerpt: excerpt,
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
      // `Q8a` (the bundle) sets Content-Type and X-User-Agent and leans on
      // `withCredentials`, so the browser stamps Origin on the cross-site XHR for it. This library is not
      // a browser, so it has to say it out loud.
      //
      // It also has to be the SAME origin the SAPISIDHASH below is computed over: that digest is
      // a claim about an origin, and a claim the request does not declare cannot be checked.
      headers.set("origin", origin);
      // The one header Google's gRPC-web transport adds to every relay call besides Content-Type
      // (`Q8a`, the bundle, L54205-54207). Scoped to this host with the key: `/web/config` is a page fetch,
      // not a gRPC-web call, and Google sends neither there.
      headers.set("x-user-agent", "grpc-web-javascript/0.1");
      // The API key belongs to this host: Google's `o()` attaches it to Tachyon calls only
      // (the bundle, L62305-62312). Whether `/web/config` minds it is UNMEASURED on a live jar — the 2026-08-03
      // probes varied the Authorization header, not the key, and all answered 200 on a stale jar — so
      // the key simply goes where Google sends it.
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

/** 5xx and network failures are weather; everything else is a verdict on the request. */
function isRetryable(error: unknown): boolean {
  if (!(error instanceof TransportError)) return false;
  if (error.kind === "network") return true;
  return error.kind === "http" && error.status !== null && error.status >= 500;
}

/**
 * The first `limit` bytes of a body, the rest cancelled. Bounded on purpose: an error page can be any
 * size, and this lives on an error object for as long as the caller keeps it.
 */
async function readExcerpt(res: Response, limit: number): Promise<string | null> {
  const reader = res.body?.getReader();
  if (!reader) return null;
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    while (size < limit) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
      size += value.length;
    }
  } catch {
    return null;
  } finally {
    void reader.cancel().catch(() => {});
  }
  const bytes = new Uint8Array(Math.min(size, limit));
  let offset = 0;
  for (const chunk of chunks) {
    const take = Math.min(chunk.length, bytes.length - offset);
    bytes.set(chunk.subarray(0, take), offset);
    offset += take;
    if (offset >= bytes.length) break;
  }
  return new TextDecoder().decode(bytes);
}

interface ErrorBodyFacts {
  readonly grpcStatus: string | null;
  readonly reason: string | null;
  readonly tachyonErrorCode: number | null;
}

/**
 * The relay's "attestation required" code: gRPC PERMISSION_DENIED (7) carrying a `TachyonError` detail whose
 * field 1 is 49.
 *
 * Google's client checks for exactly this (`pxa`, the bundle, L14263) on `Registration/SignInGaia` and
 * `Registration/RegisterRefresh`, and answers it by running BotGuard, Google's in-browser anti-abuse
 * program, and retrying once with the token it produces. This library does not run BotGuard. The transport
 * reports the challenge as itself and never retries it, so a consumer sees "attestation required" rather
 * than a refresh that silently fails until the token expires. Pairing can answer it once, with an
 * attestation a person minted in their browser. See {@link isAttestationChallenge}.
 */
export const TACHYON_ERROR_ATTESTATION_REQUIRED = 49;

const TACHYON_ERROR_TYPE = "google.internal.communications.instantmessaging.v1.TachyonError";

/**
 * Whether an error is the relay demanding a client attestation ({@link TACHYON_ERROR_ATTESTATION_REQUIRED}).
 * Structural, so it applies to anything carrying the transport's fields, wrapped or not.
 */
export function isAttestationChallenge(error: unknown): boolean {
  if (typeof error !== "object" || error === null) return false;
  const candidate = error as { tachyonErrorCode?: unknown; grpcStatus?: unknown; status?: unknown };
  return (
    candidate.tachyonErrorCode === TACHYON_ERROR_ATTESTATION_REQUIRED &&
    (candidate.grpcStatus === "PERMISSION_DENIED" || candidate.status === 403)
  );
}

/** The canonical gRPC status names, indexed by code. */
const GRPC_STATUS_NAMES: readonly string[] = [
  "OK",
  "CANCELLED",
  "UNKNOWN",
  "INVALID_ARGUMENT",
  "DEADLINE_EXCEEDED",
  "NOT_FOUND",
  "ALREADY_EXISTS",
  "PERMISSION_DENIED",
  "RESOURCE_EXHAUSTED",
  "FAILED_PRECONDITION",
  "ABORTED",
  "OUT_OF_RANGE",
  "UNIMPLEMENTED",
  "INTERNAL",
  "UNAVAILABLE",
  "DATA_LOSS",
  "UNAUTHENTICATED",
];

/**
 * The JSON error envelope Google's API gateway returns to a JSON request. Parsed once here, at the
 * boundary, and trusted after; a `details` list that does not fit reads as empty rather than failing the
 * whole body, since the status alone is still worth having.
 */
const JsonErrorBody = z.object({
  error: z.object({
    status: z.string().optional(),
    details: z.array(z.object({ reason: z.string().optional() })).catch([]),
  }),
});

/**
 * What a failed body says, in either of its two shapes. Under `application/json+protobuf` it is a pblite
 * `RpcStatus`, `[code, message, details]` (`MUa`, the bundle, L39722-39734; measured 2026-08-03 as
 * `[16, "Request had invalid authentication credentials …", …]` with an `ErrorInfo` of
 * `SESSION_COOKIE_INVALID` among the details). A JSON request gets
 * `{"error": {"code", "message", "status", "details": [{"reason": …}]}}`. The pblite detail's own
 * layout is unmeasured, so there the reason is the first identifier-shaped string inside the details,
 * or null — the excerpt is kept for anything sharper.
 */
function parseErrorBody(text: string | null): ErrorBodyFacts {
  const none: ErrorBodyFacts = { grpcStatus: null, reason: null, tachyonErrorCode: null };
  if (text === null || text === "") return none;
  let parsed: JsonValue;
  try {
    parsed = parseLossless(text);
  } catch {
    return none;
  }
  if (Array.isArray(parsed)) {
    const code = parsed[0];
    return {
      grpcStatus: typeof code === "number" ? (GRPC_STATUS_NAMES[code] ?? null) : null,
      reason: findReason(parsed[2], 4),
      tachyonErrorCode: findTachyonErrorCode(parsed[2]),
    };
  }
  const body = JsonErrorBody.safeParse(parsed);
  if (!body.success) return none;
  const { status, details } = body.data.error;
  return {
    grpcStatus: status ?? null,
    reason: details.find((detail) => detail.reason !== undefined)?.reason ?? null,
    // The JSON shape of a TachyonError detail is unmeasured, and the relay calls this matters for are
    // pblite; not guessed.
    tachyonErrorCode: null,
  };
}

/**
 * The `TachyonError` code among a pblite `RpcStatus`'s details, or null.
 *
 * Each detail is an `Any`, `[typeUrl, value]`. Google's client accepts the detail when the type URL's last
 * path segment is the TachyonError type and reads the code at the value's field 1 (`pxa`/`oxa`, the bundle,
 * L14263). The value arrives as a nested pblite array. A base64 string is also read (as protobuf), so a
 * relay that sends the bytes form is not misread as "no code".
 */
function findTachyonErrorCode(details: unknown): number | null {
  if (!Array.isArray(details)) return null;
  for (const detail of details) {
    if (!Array.isArray(detail) || typeof detail[0] !== "string") continue;
    if (detail[0].split("/").pop() !== TACHYON_ERROR_TYPE) continue;
    const value: unknown = detail[1];
    if (Array.isArray(value)) return typeof value[0] === "number" ? value[0] : null;
    if (typeof value === "string") return firstVarintField1(value);
    return null;
  }
  return null;
}

/** Field 1 of a base64-encoded protobuf message when it is a varint, else null. */
function firstVarintField1(base64: string): number | null {
  let bytes: Uint8Array;
  try {
    bytes = Uint8Array.from(atob(base64.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
  } catch {
    return null;
  }
  if (bytes[0] !== 0x08) return null; // field 1, wire type 0
  let result = 0;
  for (let i = 1, shift = 0; i < bytes.length && shift < 35; i += 1, shift += 7) {
    const byte = bytes[i] as number;
    result += (byte & 0x7f) * 2 ** shift;
    if ((byte & 0x80) === 0) return result;
  }
  return null;
}

/** An `ErrorInfo` reason is an UPPER_SNAKE identifier; type URLs, prose and status names are not. */
const REASON_SHAPE = /^[A-Z][A-Z0-9_]{2,}$/;

function findReason(value: unknown, depth: number): string | null {
  if (depth < 0) return null;
  if (typeof value === "string") {
    return REASON_SHAPE.test(value) && !GRPC_STATUS_NAMES.includes(value) ? value : null;
  }
  if (!Array.isArray(value)) return null;
  for (const item of value) {
    const found = findReason(item, depth - 1);
    if (found !== null) return found;
  }
  return null;
}
