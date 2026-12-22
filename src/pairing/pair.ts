// `pairFromCookies`: the whole bootstrap, from a signed-in account's cookies to session keys.
//
// `connect()` cannot serve this, because connecting requires a pairing and creating one is the point, so
// the transport, stream, framer and correlation are assembled here directly.
//
// The ordering matters. The reply to the init request arrives on the stream rather than in the POST
// response, and the POST answers 200 either way — so the stream request is ISSUED before init goes out.
// What the code does not do is wait for the stream to be open: the request is started and the flow moves
// on, which is the same ordering Google's own client uses. Whether the relay would hold a reply that beat
// the stream is an open question; every live pairing so far has answered on the stream, and the relay's
// 300 s hold on the message may be what covers the gap.

import { createDispatcher, type InboundEnvelope } from "../dispatch/dispatch.js";
import { CorrelationRegistry } from "../dispatch/correlation.js";
import { StreamFramer } from "../codec/framing.js";
import { pbliteParse } from "../codec/pblite.js";
import { fromBinary } from "@bufbuild/protobuf";
import { M_oAaSchema, TachyonEnvelopeSchema } from "../protocol/gen/bugle_pb.js";
import { buildRpcRequestBody } from "../dispatch/subscribe.js";
import { buildReceiveRequest, decodeAuthToken } from "../session/codecs.js";
import { createAuthHeader, isAttestationChallenge, Transport } from "../session/transport.js";
import { missingRequired, type CookieJar } from "../session/cookies.js";
import { AttestationRequiredError, MissingCookiesError } from "../session/session.js";
import { derivePayloadKeys, type PayloadKeys } from "../crypto/payload.js";
import { generateRefreshKey } from "../crypto/keys.js";
import type { SessionFileV1 } from "../session/import.js";
import { deriveSendMessageUrl, type Endpoints } from "../client/endpoints.js";
import { acceptServerInit, beginHandshake } from "./ukey2.js";
import { emojiVerificationCode, numericVerificationCode, verificationNumber } from "./verification.js";
import { attestationHeaders, type BrowserAttestation } from "./attestation.js";
import {
  buildSignInGaiaRequest,
  mobileIdentity,
  parseSignInGaiaResponse,
  SignInError,
  type DeviceIdentity,
} from "./sign-in.js";
import {
  buildPairingRequest,
  checkNegotiatedVersions,
  checkPairingResponse,
  parsePairingResponse,
  PairingError,
  PAIRING_FINISH_CHANNEL,
  PAIRING_INIT_CHANNEL,
  PAIRING_TTL_MICROS,
  type BrowserDetails,
} from "./request.js";

/** The action numbers the handshake travels on. Unnamed in the registry: see `operation-names.ts`. */
const ACTION_PAIRING_INIT = 44;
const ACTION_PAIRING_FINISH = 45;

/** How long a handshake reply may take, matching the relay's own hold on the message. */
const PAIRING_REPLY_TIMEOUT_MS = 300_000;

/** What a person is shown so they can compare it with their phone. */
export interface VerificationPrompt {
  /**
   * The emoji form, which is what every observed pairing displayed — or NULL when this build could not
   * render it.
   *
   * Null is rarer than the type suggests. A table revision this build does not describe is NOT what
   * produces it: that is refused with `UnsupportedVerificationRevisionError` before this prompt
   * exists, as Google's own client refuses it, because rendering the wrong glyph would make a legitimate
   * pairing look like an attack and no handset has been seen to show the numeric form instead. With the
   * revision already accepted, this is null only if the table lookup itself fails — a defect in the
   * table, not a version gap — and a caller seeing it should treat the pairing as unconfirmable rather
   * than fall back to `numeric`.
   */
  readonly emoji: string | null;
  /** The three-digit form. Implemented, never yet shown to a handset. */
  readonly numeric: string;
  /** The raw number both are derived from, for a caller presenting it some other way. */
  readonly number: number;
  /** Which table revision the relay confirmed, in case a caller wants to record it. */
  readonly codeVersion: number;
}

/**
 * Everything `pairFromCookies` needs. The one hook that cannot be defaulted is `onVerification`: a
 * person must compare the code on the handset, which is the protocol's design, not this library's.
 */
export interface PairFromCookiesOptions {
  readonly endpoints: Endpoints;
  /** A signed-in account's cookies. Nothing else authenticates this flow. */
  readonly cookies: CookieJar;
  /** Required, no global default — every credentialed request of the flow passes through it. */
  readonly fetchImpl: typeof fetch;
  readonly apiKey?: string;
  /**
   * Show the person the code, then RETURN. Do not wait for them to confirm here.
   *
   * The handset has nothing to show until the FINISH request goes out, and finish goes out when this
   * resolves — so a callback that blocks until the person taps is waiting for a prompt its own blocking
   * prevents, and the attempt expires unseen. The approval happens after; `pairFromCookies` waits on the
   * finish reply, which is where the relay's five-minute hold is actually spent.
   *
   * Awaited nonetheless, so a caller can render the code through an async sink before finish is sent.
   */
  readonly onVerification: (prompt: VerificationPrompt) => void | Promise<void>;
  readonly browser?: BrowserDetails;
  /**
   * Called when the relay refuses sign-in until the client attests (TachyonError 49). Resolve with an
   * attestation a person minted in their own browser, signed in to this account, and sign-in is retried
   * ONCE with it. Resolve with null, or leave this unset, and pairing ends with
   * `AttestationRequiredError`.
   *
   * This library never produces an attestation. It carries one, marks the request as answering a
   * challenge as Google's client does, and stops if the relay still refuses.
   */
  readonly onAttestationRequired?: () => BrowserAttestation | null | Promise<BrowserAttestation | null>;
  readonly signal?: AbortSignal;
  /** Injection seam for tests. Defaults to the real clock. */
  readonly clock?: {
    /** Milliseconds since epoch. */
    now: () => number;
  };
  /** Attempt/request-id source. Defaults to `crypto.randomUUID`. */
  readonly newId?: () => string;
  /** Cookie rotations absorbed during the flow, so a caller can persist the advanced jar. */
  readonly onJarUpdate?: (jar: CookieJar) => void;
}

/** Everything a session file needs, and nothing that is not established. */
export interface PairResult {
  readonly keys: PayloadKeys;
  readonly tachyonToken: string;
  readonly ttlMicros: bigint | null;
  readonly sessionId: string;
  readonly pairingId: string;
  readonly ownDevice: DeviceIdentity;
  readonly mobile: DeviceIdentity;
  readonly phoneRegistrationId: string;
  readonly keyDerivationVersion: number;
  /**
   * A freshly generated P-256 signing key, in the stored form.
   *
   * Not issued by the server and not sent to it: Google's client generates its own and never transmits
   * the public half. Without one a paired session can hold a token and never refresh it, so it would work
   * until the TTL expired and then die with no way back — which is why this is part of the result rather
   * than something a caller is left to remember.
   */
  readonly ecdsaRefreshKey: string;
  /** The jar as it stands after the flow, rotations included. */
  readonly cookies: CookieJar;
}

/**
 * A session file from a completed pairing, ready for `connect()`.
 *
 * Everything `connect()` needs and nothing invented: no stream cursor, because pairing establishes no
 * position in the stream, and a fabricated one would ask the relay to resume from a point this account
 * never reached.
 */
export function sessionFromPairing(result: PairResult): SessionFileV1 {
  return {
    version: 1,
    jar: result.cookies,
    pairing: {
      tachyonToken: result.tachyonToken,
      ecdsaRefreshKey: result.ecdsaRefreshKey,
      aesKey: Buffer.from(result.keys.encKey).toString("base64"),
      hmacKey: Buffer.from(result.keys.hmacKey).toString("base64"),
      pairingId: result.pairingId,
      device: {
        userId: String(result.mobile.type),
        sourceId: result.mobile.sourceId,
        network: result.mobile.network,
      },
      destRegistrationId: result.phoneRegistrationId,
      // The device id sign-in registered. Google's client stores it and sends it with every token
      // refresh (the bundle, L62333-62355); a session without it refreshes with that slot empty.
      signInDeviceId: `messages-web-${result.sessionId}`,
    },
    lastSeen: null,
  };
}

/** Field 9 is `pblite_binary`: the wire carries base64 of the id's bytes, not the id. */
const encodeDestination = (id: string): string => Buffer.from(id, "utf8").toString("base64");

/**
 * Pair this client with the phone on the account these cookies belong to.
 *
 * Resolves with the derived keys and everything needed to persist a session. Throws rather than returning a
 * partial result: a half-established pairing is not a thing a caller can do anything useful with.
 */
export async function pairFromCookies(options: PairFromCookiesOptions): Promise<PairResult> {
  const now = options.clock?.now ?? (() => Date.now());
  const newId = options.newId ?? (() => crypto.randomUUID());

  // ONE id for the device and the session. Google derives the sign-in device id from the session id, and
  // presenting a session id that does not match the registered device is not something to find out later.
  const sessionId = newId();

  // Generated up front so a failure to produce one happens before anything is sent, rather than after a
  // person has confirmed a code on their phone.
  const ecdsaRefreshKey = generateRefreshKey();

  let jar = options.cookies;

  // DBSC gate, before anything is sent. `__Secure-1PSIDRTS` means Chrome device-bound the session to a
  // hardware key; rotation then lives on-device and no external client can advance the jar, so it
  // authenticates and then dies at ~2h. `convertLegacySession` refuses such a jar at import; refuse it
  // here too, with the fix named, rather than let it fail silently after a person confirms a code.
  if (jar["__Secure-1PSIDRTS"]) {
    throw new PairingError(
      "these cookies are a DBSC device-bound session (contain __Secure-1PSIDRTS) and cannot be rotated " +
        "off-device; re-export from a non-DBSC browser",
    );
  }

  // The same required-cookie check `connect()` runs, and for the same reason it runs BEFORE anything is
  // sent: a jar missing one of these can sign in and complete the handshake — the relay floor is smaller
  // than the rotation floor — so without this gate a person confirms a code on their phone and is then
  // refused by `connect()` for a jar that was never going to sustain a session.
  const missing = missingRequired(jar);
  if (missing.length > 0) throw new MissingCookiesError(missing);

  const transport = new Transport({
    fetchImpl: options.fetchImpl,
    now,
    getJar: () => jar,
    onJarUpdate: (update) => {
      jar = update.jar;
      options.onJarUpdate?.(update.jar);
    },
    ...(options.apiKey !== undefined ? { apiKey: options.apiKey } : {}),
    // The account cookies are the whole credential here, so the hash they derive is mandatory.
    sapisidHash: true,
  });

  // ── sign in ────────────────────────────────────────────────────────────────────────────────────
  const signInUrl = deriveSignInUrl(options.endpoints.registerRefreshUrl);
  // One sign-in attempt. The nonce is fresh per attempt, as Google's builder makes it; the device id is
  // not, because it is the session id and everything after sign-in is keyed on it.
  const signInOnce = async (
    attestation: { readonly value: BrowserAttestation; readonly retry: boolean } | undefined,
  ): Promise<Parameters<typeof parseSignInGaiaResponse>[0]> =>
    (
      await transport.callUnary({
        url: signInUrl,
        kind: "relay",
        body: buildSignInGaiaRequest({
          deviceUuid: sessionId,
          nonce: crypto.getRandomValues(new Uint8Array(32)),
          ...(attestation ? { attestation } : {}),
        }),
        // The attested request names the browser that minted the attestation, and no other request does.
        ...(attestation ? { headers: attestationHeaders(attestation.value) } : {}),
      })
    ).body;

  let signInBody: Parameters<typeof parseSignInGaiaResponse>[0];
  try {
    signInBody = await signInOnce(undefined);
  } catch (error) {
    // The relay's challenge: gRPC 7 with TachyonError 49. Google's client answers it by running BotGuard
    // and retrying once with the result marked as a retry (`_.dI`, flow 3). This library cannot run
    // BotGuard, so the caller is asked for an attestation a person minted in their browser. One retry,
    // never a loop: a second refusal is the relay's answer.
    if (!isAttestationChallenge(error)) throw error;
    const minted = (await options.onAttestationRequired?.()) ?? null;
    if (minted === null) throw new AttestationRequiredError();
    try {
      signInBody = await signInOnce({ value: minted, retry: true });
    } catch (retryError) {
      if (isAttestationChallenge(retryError)) throw new AttestationRequiredError();
      throw retryError;
    }
  }
  const signIn = parseSignInGaiaResponse(signInBody);

  const ownDevice = signIn.ownDevice;
  if (ownDevice === null) {
    throw new SignInError("pairing: the sign-in response named no device for this client");
  }
  const phoneRegistrationId = signIn.phoneRegistrationId;
  if (phoneRegistrationId === null) {
    throw new PairingError(
      "pairing: this account has no phone registered, so there is nothing to pair with. Open Google " +
        "Messages on the handset and try again.",
    );
  }
  // Both identities, and the mobile one is not optional: sending an empty one is refused HTTP 403.
  const mobile = mobileIdentity(ownDevice);
  const device = { userId: String(mobile.type), sourceId: mobile.sourceId, network: mobile.network };

  // ── open the stream, BEFORE anything is sent ───────────────────────────────────────────────────
  const correlation = new CorrelationRegistry<InboundEnvelope>(now, PAIRING_REPLY_TIMEOUT_MS);
  const dispatcher = createDispatcher<InboundEnvelope, { case: undefined }>({
    // Plaintext only. The pairing exchange is unencrypted by necessity, and there are no keys to build a
    // cipher from — so a payload arriving at the ciphertext slot is not something this can read, and
    // pretending otherwise would hide it.
    readEnvelope: async (raw: string): Promise<InboundEnvelope> => {
      const envelope = pbliteParse(raw, TachyonEnvelopeSchema);
      const rpc = fromBinary(M_oAaSchema, envelope.message);
      return { requestId: rpc.f1, action: rpc.f4, payload: rpc.f5 };
    },
    // Nothing on this stream is a push worth decoding: the only frames that matter are the two correlated
    // handshake replies, and those are read by the caller below.
    readUpdate: () => ({ case: undefined }),
    correlator: correlation,
    emit: () => {},
  });

  const framer = new StreamFramer(dispatcher.onFrame);
  const streamAbort = new AbortController();
  options.signal?.addEventListener("abort", () => streamAbort.abort(), { once: true });
  const token = decodeAuthToken(signIn.tachyonToken);

  const stream = transport
    .send({
      url: options.endpoints.receiveUrl,
      kind: "relay",
      method: "POST",
      body: buildReceiveBody(newId(), token, now()),
      signal: streamAbort.signal,
    })
    .then(async (response) => {
      if (!response.body) return;
      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        framer.push(decoder.decode(value, { stream: true }));
      }
    })
    .catch(() => {
      // A dead stream surfaces as the correlation timing out, which names the actual problem.
    });

  const post = async (body: string): Promise<void> => {
    const response = await transport.send({ url: sendUrl(options.endpoints), kind: "relay", body });
    if (!response.ok) {
      throw new PairingError(`pairing: the relay answered HTTP ${response.status} to a handshake request`);
    }
    void response.body?.cancel().catch(() => {});
  };

  try {
    // ── the handshake ────────────────────────────────────────────────────────────────────────────
    const handshake = await beginHandshake();
    const attemptId = newId();
    // ONE timestamp for the attempt, carried by both legs. Google's client computes it once when the
    // attempt starts and reuses it on init and finish (the bundle, 62859 → 62866 and 62779). Its value
    // is server-corrected from `/web/timesource`; that endpoint is not consulted here, so this is the
    // host clock. Uncorrected but consistent, which is the property the two legs share.
    const startedAtMs = now();
    const send = async (action: number, payload: Uint8Array, messageType: number): Promise<Uint8Array> => {
      const requestId = newId();
      const body = buildRpcRequestBody({
        auth: createAuthHeader({ requestId: newId(), tachyonAuthToken: token }),
        requestId,
        sessionId,
        action,
        encryptedPayload: new Uint8Array(0),
        unencryptedPayload: payload,
        device,
        destRegistrationId: encodeDestination(phoneRegistrationId),
        messageType,
        ttlMicros: PAIRING_TTL_MICROS,
      });
      // Registered BEFORE the POST: the reply can reach the stream before the ack returns.
      const wait = correlation.register(requestId);
      try {
        await post(body);
      } catch (error) {
        // The registration outlives this throw, and the outer `finally` rejects it. Nothing awaits it by
        // then, so leaving it bare would take the caller's process down over a failure already reported.
        void wait.catch(() => {});
        throw error;
      }
      // The registry's deadline needs a driver and no loop runs during pairing, so the wait is raced
      // against its own timer. Without one, a reply that never arrives hangs the flow instead of failing
      // it, and no amount of waiting produces a better answer.
      let timer: ReturnType<typeof setTimeout> | undefined;
      try {
        const blocks = await Promise.race([
          wait,
          new Promise<never>((_resolve, reject) => {
            timer = setTimeout(() => {
              reject(
                new PairingError(
                  `pairing: action ${action} went unanswered for ${PAIRING_REPLY_TIMEOUT_MS}ms`,
                ),
              );
            }, PAIRING_REPLY_TIMEOUT_MS);
          }),
        ]);
        // A handshake reply is one block: the envelope read above carries no block fields, so the
        // registry settles it on arrival. Anything beyond the first would be a second reply to the same
        // request, which the protocol does not send.
        const reply = blocks[0];
        if (reply === undefined) {
          throw new PairingError(`pairing: action ${action} resolved with no reply block`);
        }
        return reply.payload;
      } finally {
        if (timer !== undefined) clearTimeout(timer);
      }
    };

    const init = parsePairingResponse(
      await send(
        ACTION_PAIRING_INIT,
        buildPairingRequest({
          attemptId,
          ukey2Message: handshake.clientInit,
          startedAtMs,
          proposeVersions: true,
          ...(options.browser ? { browser: options.browser } : {}),
        }),
        PAIRING_INIT_CHANNEL,
      ),
    );
    checkPairingResponse(init, attemptId, "init");
    if (init.serverInit === null) {
      throw new PairingError("pairing init: the relay acknowledged the request and returned no server init");
    }

    const secrets = await acceptServerInit(handshake, init.serverInit);
    // Versions last of the init checks, as Google reads them (the bundle, 62926-62927), and BEFORE any
    // code is shown: a revision this build cannot render is a pairing the person cannot confirm, and the
    // key-derivation version is otherwise only consulted after they have.
    checkNegotiatedVersions(init);
    // The revision is known by now, so the table cannot refuse it for being unknown. What is left for
    // the catch is the lookup itself failing — a defect in the table, not a version gap — and that is
    // the only case the prompt's `emoji` is null. See `VerificationPrompt.emoji`.
    let emoji: string | null;
    try {
      emoji = emojiVerificationCode(secrets.authKey, init.verificationCodeVersion);
    } catch {
      emoji = null;
    }
    await options.onVerification({
      emoji,
      numeric: numericVerificationCode(secrets.authKey),
      number: verificationNumber(secrets.authKey),
      codeVersion: init.verificationCodeVersion,
    });

    const finish = parsePairingResponse(
      await send(
        ACTION_PAIRING_FINISH,
        buildPairingRequest({
          attemptId,
          ukey2Message: secrets.clientFinished,
          startedAtMs,
          // Finish must not re-propose: the versions were settled on the init reply.
          proposeVersions: false,
          // Since late August 2026 the relay refuses a finish without the attestation (detail 32).
          attestationRevision: init.attestationRevision,
          ...(options.browser ? { browser: options.browser } : {}),
        }),
        PAIRING_FINISH_CHANNEL,
      ),
    );
    checkPairingResponse(finish, attemptId, "finish");

    return {
      keys: await derivePayloadKeys(secrets.nextKey, init.keyDerivationVersion),
      tachyonToken: signIn.tachyonToken,
      ttlMicros: signIn.ttlMicros,
      sessionId,
      pairingId: attemptId,
      ownDevice,
      mobile,
      phoneRegistrationId,
      keyDerivationVersion: init.keyDerivationVersion,
      ecdsaRefreshKey,
      cookies: jar,
    };
  } finally {
    // Abort and walk away. The reader loop is NOT awaited: it ends when the aborted request unwinds, and
    // waiting on it makes cleanup depend on the transport honouring the signal promptly. It does not always,
    // and a `finally` that blocks swallows whatever error sent us here — the failure then presents as a hang
    // with no cause, which is strictly worse than a stream that closes a moment late.
    streamAbort.abort();
    correlation.failAll(new PairingError("pairing: the flow ended"));
    void stream.catch(() => {});
  }
}

/** `Registration/SignInGaia` sits beside `RegisterRefresh`, so it is derived rather than configured. */
function deriveSignInUrl(registerRefreshUrl: string): string {
  const derived = registerRefreshUrl.replace(/RegisterRefresh$/, "SignInGaia");
  if (derived === registerRefreshUrl) {
    throw new PairingError(
      `pairing: cannot derive the sign-in URL from ${registerRefreshUrl}, which does not end in RegisterRefresh`,
    );
  }
  return derived;
}

const sendUrl = (endpoints: Endpoints): string => deriveSendMessageUrl(endpoints.receiveUrl);

/**
 * The long-poll body. Pairing holds no stream cursor — it establishes no position in the stream — so
 * the resume carries only the clock, and the codec's fallback window (now − 60 s, what Google's client
 * sends on a fresh load) applies. Earlier pairings were answered on a body carrying the header alone.
 */
function buildReceiveBody(requestId: string, token: Uint8Array, nowMs: number): string {
  return buildReceiveRequest(createAuthHeader({ requestId, tachyonAuthToken: token }), { nowMs });
}
