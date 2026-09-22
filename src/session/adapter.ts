import type { AuthHeader } from "../measured/gen/measured_pb.js";
import type { JsonValue } from "../codec/json.js";
import type { CookieJar } from "./cookies.js";
import { runReceiveLoop, type LoopExit, type StreamRequest } from "./reconnect.js";
import { advanceSession } from "./rotation.js";
import type {
  ReceiveStreamOptions,
  RefreshResponse,
  Rotator,
  SessionStateStore,
  SessionTransport,
} from "./session.js";
import {
  createAuthHeader,
  Transport,
  TransportError,
  type EndpointKind,
} from "./transport.js";

/** Page-injected in Google's client, so configuration the adapter takes in. */
export interface AdapterEndpoints {
  /** `ReceiveMessages` long poll. Opened as a read stream; carries the auth header in its body. */
  readonly receiveUrl: string;
  /** `Registration/RegisterRefresh`. Mints the Tachyon token; signed, never bearer-authenticated. */
  readonly registerRefreshUrl: string;
  /** `messages.google.com/web/config`. A missing account email means the jar is dead (001, 018). */
  readonly configUrl: string;
  /**
   * The media endpoint, used by BOTH upload and download. Optional: absent means the media
   * flows are unreachable, which is stricter than reachable-but-unused, so nothing needs to compensate.
   *
   * It is a server-injected page constant rather than anything in the bundle, so it arrives as config the
   * same way the relay URLs do instead of being derived.
   */
  readonly mediaUrl?: string;
}

/**
 * The gen-derived seams. Injected rather than imported: `src/protocol/gen/` is regenerated
 * concurrently, so naming a generated message here would couple this module to a rename. The
 * envelope, its signature and the response shape are 007/008's; the config email is 001's; the
 * token bytes are 013's. This module only routes their results.
 */
export interface AdapterCodecs {
  /**
   * Places the minted auth header at the `ReceiveMessages` envelope field, the resume cursor at field 4,
   * and returns the body. `resume.lastSeenMicros` is the store's cursor when one is held; `nowMs` is the
   * host clock (Google's is skew-corrected, and that source is not wired here).
   */
  readonly buildReceiveRequest: (
    auth: AuthHeader,
    resume: { readonly lastSeenMicros?: bigint; readonly nowMs: number },
  ) => NonNullable<RequestInit["body"]>;
  /** Builds the `RegisterRefresh` body, signed against `signedAtMicros` (007/008). */
  readonly buildRegisterRefresh: (signedAtMicros: bigint) => NonNullable<RequestInit["body"]>;
  /** Classifies a `RegisterRefresh` pblite response into the obligation union. */
  readonly parseRefreshResponse: (body: readonly JsonValue[]) => RefreshResponse;
  /** Pulls the account email out of the config probe body, or null when it identifies nobody. */
  readonly parseConfigIdentity: (text: string) => string | null;
  /** The Tachyon token as stored is a string; the auth header wants its bytes (013, 104 bytes). */
  readonly decodeAuthToken: (token: string) => Uint8Array;
}

export interface AdapterDeps {
  /** Required, no global default: the chokepoint must never fall back to an unauthenticated fetch. */
  readonly fetchImpl: typeof fetch;
  readonly now: () => number;
  readonly sleep: (ms: number) => Promise<void>;
  /** Single source of truth for jar + token. The sink writes here; nothing else does. */
  readonly store: SessionStateStore;
  readonly endpoints: AdapterEndpoints;
  readonly codecs: AdapterCodecs;
  /** `X-Goog-Api-Key`, page-injected. */
  readonly apiKey?: string;
  readonly origin?: string;
  /** Per-request id for the auth header. Defaults to `crypto.randomUUID`. */
  readonly newRequestId?: () => string;
  /** Jitter source for the backoff, injected so tests pin the delay sequence. */
  readonly random?: () => number;
  /** The config probe's User-Agent kind. Unmeasured; defaults to the relay UA. */
  readonly configEndpointKind?: EndpointKind;
}

export interface SessionAdapter {
  readonly transport: SessionTransport;
  readonly rotator: Rotator;
  /** The one HTTP chokepoint, exposed so a future ungated ack/keepalive path reuses it. */
  readonly httpTransport: Transport;
}

/**
 * Wire the `Transport` to satisfy the `SessionTransport` and `Rotator`. Pure assembly: the
 * design decisions and the two-writer hazard finding are in.
 */
export function createSessionAdapter(deps: AdapterDeps): SessionAdapter {
  const { store, endpoints, codecs, fetchImpl, now, sleep } = deps;
  const newRequestId = deps.newRequestId ?? (() => crypto.randomUUID());

  // The single sink. `onJarUpdate` is the only path from an absorbed Set-Cookie to the store, which
  // is what keeps rotation, unary and stream absorption converging on one writer.
  const httpTransport = new Transport({
    fetchImpl,
    now,
    // The one sleep and the one jitter source, so the unary retry ladder runs on the same injected
    // clock as the receive loop's — a test pins both, and a real run cannot mix a fake with a real one.
    sleep,
    ...(deps.random !== undefined ? { random: deps.random } : {}),
    getJar: () => store.state.jar,
    onJarUpdate: (update) => store.setJar(update.jar),
    ...(deps.apiKey !== undefined ? { apiKey: deps.apiKey } : {}),
    // SAPISIDHASH is not required by the Tachyon relay, which was measured. Whether
    // messages.google.com/web/config needs it is unmeasured on a live jar (the 2026-08-03 probes all
    // answered 200 on a stale one, with and without it), so the header is sent because it costs nothing.
    sapisidHash: true,
    ...(deps.origin !== undefined ? { origin: deps.origin } : {}),
  });

  const authToken = (): Uint8Array | null => {
    const token = store.state.pairing?.tachyonToken;
    return token !== undefined && token !== "" ? codecs.decodeAuthToken(token) : null;
  };

  const buildReceiveStreamRequest = (): StreamRequest => {
    const token = authToken();
    if (token === null) {
      // Degenerate only: `refresh` runs before this on every attempt, so a token exists on the
      // connect path. A missing one means refresh never ran, which is a wiring fault, not weather.
      throw new TransportError("adapter: receive stream has no auth token", {
        kind: "credentials",
        url: endpoints.receiveUrl,
      });
    }
    const auth = createAuthHeader({ requestId: newRequestId(), tachyonAuthToken: token });
    // Read per attempt, never captured: the cursor advances with every block, and a reconnect must ask
    // for what arrived after the LAST one, not after the one the loop started on.
    const lastSeen = store.state.lastSeen;
    const lastSeenMicros = lastSeen !== null && /^\d+$/.test(lastSeen) ? BigInt(lastSeen) : undefined;
    return {
      url: endpoints.receiveUrl,
      init: {
        method: "POST",
        body: codecs.buildReceiveRequest(auth, {
          ...(lastSeenMicros !== undefined ? { lastSeenMicros } : {}),
          nowMs: now(),
        }),
      },
    };
  };

  const transport: SessionTransport = {
    async probeAccountEmail(): Promise<string | null> {
      const res = await httpTransport.send({
        url: endpoints.configUrl,
        kind: deps.configEndpointKind ?? "relay",
        method: "GET",
      });
      if (!res.ok) return null;
      return codecs.parseConfigIdentity(await res.text());
    },

    async registerRefresh(signedAtMicros: bigint): Promise<RefreshResponse> {
      const response = await httpTransport.callUnary({
        url: endpoints.registerRefreshUrl,
        kind: "relay",
        body: codecs.buildRegisterRefresh(signedAtMicros),
      });
      return codecs.parseRefreshResponse(response.body);
    },

    runReceiveStream(options: ReceiveStreamOptions): Promise<LoopExit> {
      return runReceiveLoop({
        fetchImpl: httpTransport.asFetch("relay"),
        sleep,
        signal: options.signal,
        onFrame: options.onFrame,
        sweep: options.sweep,
        refresh: options.refresh,
        buildRequest: buildReceiveStreamRequest,
        ...(deps.random !== undefined ? { random: deps.random } : {}),
        // The silence watchdog is off unless the caller names a threshold (Google's is page-injected
        // and unmeasured); forwarded here or it never reaches the loop at all.
        ...(options.silenceTimeoutMs !== undefined ? { silenceTimeoutMs: options.silenceTimeoutMs } : {}),
      });
    },
  };

  const rotator: Rotator = {
    // Through the transport on purpose: its Set-Cookie is absorbed at the one chokepoint and persisted
    // by the one sink, so the rotator never writes the jar itself.
    cycle: (jar: CookieJar) => advanceSession(jar, { fetchImpl: httpTransport.asFetch("rotation"), now }),
  };

  return { transport, rotator, httpTransport };
}
