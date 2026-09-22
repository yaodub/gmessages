// Issue a named operation and await its correlated response: POST the SendMessage body for the ack, then
// await the real response off the receive stream, matched by request id.
//
// This layer sends when it is called, whatever the operation's direction. Whether a call SHOULD happen
// is not a question answerable at this altitude — gating belongs to the policy layer above the library.
// What that layer needs from this one is a description of the act, and that is `NamedOperation` plus
// `OUTBOUND_DESPITE_READ_LABEL` in operation-names.ts. See docs/AGENTS.md.

import { GmessagesError } from "../errors.js";
import type { AuthHeader } from "../measured/gen/measured_pb.js";
import { CorrelationTimeoutError } from "./correlation.js";
import { buildRpcRequestBody } from "./subscribe.js";
import type { NamedOperation } from "./operation-names.js";

/** The relay refused the POST or the awaited response never arrived. `status` is the HTTP code when there was one. */
export class DispatchError extends GmessagesError {
  constructor(message: string, public readonly status?: number, options?: { cause?: unknown }) {
    super(message, options);
    this.name = "DispatchError";
  }
}

/**
 * Per-call switches.
 *
 * `includeDestRegistration` puts the paired phone's registration id in the body's field 9. this library dropped
 * it globally after it produced HTTP 404 / TachyonError 29 on reads, and that was right for reads. But
 * a capture of Google's own client archiving a conversation SENDS it, and the same account's own
 * registration id is already in this library's session file. So it is neither always-wrong nor always-right:
 * the relay wants it for mutations it has to deliver to the handset, and rejects it where it makes no
 * sense. Hence a per-call decision rather than a global one.
 */
export interface IssueOptions {
  readonly includeDestRegistration?: boolean;
  /** Overrides the destination for this call, already in the encoded form field 9 carries. */
  readonly destRegistrationId?: string;
  /** Which channel to send on. Pairing init needs one that is not the default. */
  readonly messageType?: number;
  /** How long the relay holds the message, in microseconds. Overrides the per-action default in {@link ACTION_TTL_MICROS}. */
  readonly ttlMicros?: bigint;
  /** The outer envelope's ack-class marker. Overrides the per-action default in {@link ACTION_ACK_CLASS}. */
  readonly ackClass?: number;
  /** How long to wait for the correlated reply. Overrides the per-action default in {@link ACTION_TIMEOUT_MS}. */
  readonly timeoutMs?: number;
}

/** The ack a SendMessage POST returns. The real response arrives later, on the stream. */
export interface Ack {
  readonly ok: boolean;
  readonly status: number;
}

/** What `register` accepts alongside the request id. Mirrors `RegisterOptions` without importing the registry. */
export interface RegisterRequestOptions {
  readonly timeoutMs?: number;
  readonly resequence?: boolean;
}

export interface DispatchDeps {
  /**
   * Built per call, never captured. The header carries the Tachyon token, and a refresh reinstalls that
   * token on every refresh — a header held in a closure would sign against one the store has
   * already replaced, and the relay would answer 401 for a session that is perfectly healthy.
   * Same reasoning as `buildRegisterRefresh`'s `currentToken` in the composition root.
   *
   * Takes the request id because the header's own field-1 request id MUST equal the envelope's:
   * Google mints one id per call and writes it to both (`requestId: h` at `the bundle, L45182`, `45201`).
   */
  readonly auth: (requestId: string) => Promise<AuthHeader>;
  /**
   * The session id, or a getter for it. A getter because the server can REASSIGN the session id on a
   * BROWSER_ACTIVE alert (confirmed in the bundle), and a request built after that must carry
   * the new one.
   */
  readonly sessionId: string | (() => string);
  /** Fresh correlation id per call. For SUBSCRIBE the caller uses the sessionId instead; every
   *  other operation gets a unique id so its response is told apart from the push stream. */
  readonly newRequestId: () => string;
  /** the cipher over the pairing keys. */
  readonly encrypt: (plaintext: Uint8Array) => Promise<Uint8Array>;
  /**
   * Register a correlation id; resolves with the DECRYPTED payload of EVERY block of the reply, in
   * order, once the final block arrives. Most replies are one block.
   */
  readonly register: (requestId: string, options?: RegisterRequestOptions) => Promise<Uint8Array[]>;
  /** POST the SendMessage body; resolve with the ack. Does not read the stream. */
  readonly post: (body: string) => Promise<Ack>;
  /**
   * The device identity for the body's field 1. Read per call from the store, like
   * `auth`, so a session re-imported mid-run is picked up. Absent means the session file carries none,
   * and a read refuses rather than sending a body the relay will answer 400 to.
   */
  readonly device?: () => { readonly userId: string; readonly sourceId: string; readonly network: string } | undefined;
  readonly destRegistrationId?: () => string | undefined;
}

/** 24 hours in microseconds: Google's `Ff: 864E5` (milliseconds) times `1E3` at `the bundle, L45193`. */
export const TTL_24H_MICROS = 86_400_000n * 1000n;

/**
 * The per-action TTL Google sets on the SendMessage request's field 5, read off every `_.iK` call at
 * `the bundle, L57677-59409`: `Ff: 864E5` on reads 1, 2, 6, 21, 26, 28, 29, 31, 32, 43, 49, 52, 53, 56 and on
 * 12, 17, 22 (`the bundle, L58401`, `58464`, `58229`, `58432`, `57814`, `58491`, `58300`, `58643`,
 * `59122`, `58369`, `58343`, `58252`, `58269`, `58286`, `59075`, `58002`, `58796`/`58809`). No TTL on 16,
 * on the writes 3/9/10/13/15/19/23/25/38, or on reads 27/33/36/37. Actions 44/45/47/48 pass the caller's
 * own value through and are the pairing flow's business, not this table's. Action 32 is not implemented
 * here; it is listed so the table is Google's table rather than a subset of it.
 */
export const ACTION_TTL_MICROS: ReadonlyMap<number, bigint> = new Map(
  [1, 2, 6, 12, 17, 21, 22, 26, 28, 29, 31, 32, 43, 49, 52, 53, 56].map((action) => [action, TTL_24H_MICROS]),
);

/** The outer envelope's ack-class marker per action: 2 for typing (`dH: 2`, `the bundle, L59071`), 0 everywhere else. */
export const ACTION_ACK_CLASS: ReadonlyMap<number, number> = new Map([[12, 2]]);

/** Google's default reply timeout: `XY` falls back to `6E5` ms (`the bundle, L57572`). */
export const DEFAULT_TIMEOUT_MS = 600_000;

/**
 * Per-action reply timeouts that differ from Google's default. Every UPDATE_CONVERSATION caller now uses
 * the default: the rename path's 15 s timeout (`rW: 15E3` in the 2026-07-30 build) is gone from the
 * 2026-09-18 build, whose action-15 dispatch carries no timeout option at all (`the bundle, L59042-59047`).
 *
 * DIVERGENCE, on purpose: LIST_CONVERSATIONS has NO timeout in Google's client (`XY: 0`,
 * `the bundle, L58400`, and `d > 0 && …` at `the bundle, L57578` skips the timer). A request that can never fail is a
 * request that can hang a caller forever, so it is bounded at the default here instead.
 */
export const ACTION_TIMEOUT_MS: ReadonlyMap<number, number> = new Map([[1, DEFAULT_TIMEOUT_MS]]);

/** Actions whose reply blocks Google reorders by block index (`Gx: !0`): `the bundle, L58224`, `58427`, `58339`, `58264`. */
export const RESEQUENCED_ACTIONS: ReadonlySet<number> = new Set([6, 21, 49, 53]);

/** `MessageType.BUGLE_ANNOTATION`: what the first LIST_CONVERSATIONS of a session goes out as. */
export const MESSAGE_TYPE_BUGLE_ANNOTATION = 16;

/**
 * Issues named operations: encrypt the plaintext, POST it for the ack, await the real response off the
 * receive stream by request id. Every `api/` free function takes one of these; `connect` builds it.
 * It sends whatever it is told — gating is the policy layer's job (docs/AGENTS.md).
 */
export class OperationDispatcher {
  /**
   * Action types already issued through this dispatcher: Google's `m7` (`the bundle, L57681-57682`), a
   * per-service set. Only one decision reads it: the FIRST LIST_CONVERSATIONS of a session goes out with
   * message type 16 (`the bundle, L61592-61598`). `_.iK` also derives a first-seen flag for every action, but
   * feeds it only to telemetry (`Yka: f`, `the bundle, L57727`, `57741`), so nothing else changes on first use.
   */
  private readonly issuedActions = new Set<number>();

  constructor(private readonly deps: DispatchDeps) {}

  /**
   * Build and POST — then return WITHOUT waiting for a correlated response.
   *
   * Google registers no waiter for a request it passes no response parser (`b.Xd ? a.mM(…) : _.E({…})`,
   * `the bundle, L57683-57704`), and that is actions 10, 12, 17, 22, 25 and 27:
   * the POST's ack IS the completion. Typing (12) was measured here timing out after the
   * full correlation window when awaited, and MARK_READ (10) was measured answering a ZERO-byte
   * correlated reply — harmless: with no waiter registered it is simply reported
   * as an unmatched response and dropped.
   */
  async issueOneWay(op: NamedOperation, plaintext: Uint8Array, options: IssueOptions = {}): Promise<void> {
    const name = op.semantic ?? `ACTION_${op.action}`;
    const device = this.deps.device?.();
    if (device === undefined && op.action !== 16) {
      throw new DispatchError(`${name}: the session file carries no device identity`);
    }
    const requestId = this.deps.newRequestId();
    const body = buildRpcRequestBody({
      auth: await this.deps.auth(requestId),
      requestId,
      sessionId: this.sessionId(),
      action: op.action,
      encryptedPayload: await this.encryptOrThrow(plaintext),
      ...(device ? { device } : {}),
      ...this.perActionFields(op.action, options),
    });
    this.issuedActions.add(op.action);
    const ack = await this.deps.post(body);
    if (!ack.ok) {
      throw new DispatchError(`${name}: SendMessage POST returned HTTP ${ack.status}`, ack.status);
    }
  }

  /**
   * Build, POST, and await the correlated response — raw decrypted bytes of the LAST block. `plaintext`
   * is the request payload before encryption (the caller encodes the operation's request message; the
   * binary-vs-pblite choice is the caller's and is what a live read confirms).
   *
   * The last block, because that is what Google's single-answer callers keep: `_.wh` is a last-value
   * promise (`the bundle, L3744`). A caller that must merge every block uses
   * {@link issueRawAll}.
   */
  async issueRaw(op: NamedOperation, plaintext: Uint8Array, options: IssueOptions = {}): Promise<Uint8Array> {
    const blocks = await this.issueRawAll(op, plaintext, options);
    // `register` resolves only on a completed reply, which has at least the block that completed it.
    return blocks[blocks.length - 1] ?? new Uint8Array(0);
  }

  /**
   * Build, POST, and await EVERY block of the correlated response, in order. Each block is a complete
   * response message of the operation's type; Google parses them independently and the caller merges
   * (`scan` over the repeated field, `the bundle, L58220-58237`).
   */
  async issueRawAll(
    op: NamedOperation,
    plaintext: Uint8Array,
    options: IssueOptions = {},
  ): Promise<Uint8Array[]> {
    const name = op.semantic ?? `ACTION_${op.action}`;
    const requestId = this.deps.newRequestId();
    const bytes = await this.encryptOrThrow(plaintext);
    // A data-plane action without the device identity is refused HERE, with the cause named, rather
    // than sent and answered HTTP 400 "invalid argument" by the relay. SUBSCRIBE is exempt:
    // the relay special-cases it, which is why the subscribe worked without one.
    const device = this.deps.device?.();
    if (device === undefined && op.action !== 16) {
      throw new DispatchError(
        `${name}: the session file carries no device identity, which the relay requires for ` +
          `data-plane actions — re-import a session whose legacy file has \`mobile\``,
      );
    }
    const destination =
      options.destRegistrationId ??
      (options.includeDestRegistration ? this.deps.destRegistrationId?.() : undefined);
    // The FIRST LIST_CONVERSATIONS of a session, and only that, goes out as BUGLE_ANNOTATION:
    // `d = !this.m7.has(1); d && (…, e = 16); _.iK(this, {HL: e, …, Fc: 1})` (`the bundle, L58384-58398`),
    // and `HL` absent falls back to 2 (`the bundle, L45190`). No other action reads the set (§5.10).
    const firstListing = op.action === 1 && !this.issuedActions.has(1);
    const messageType =
      options.messageType ?? (firstListing ? MESSAGE_TYPE_BUGLE_ANNOTATION : undefined);
    const body = buildRpcRequestBody({
      auth: await this.deps.auth(requestId),
      requestId,
      sessionId: this.sessionId(),
      action: op.action,
      encryptedPayload: bytes,
      ...(device ? { device } : {}),
      ...(destination ? { destRegistrationId: destination } : {}),
      ...(messageType !== undefined ? { messageType } : {}),
      ...this.perActionFields(op.action, options),
    });
    this.issuedActions.add(op.action);

    const timeoutMs = options.timeoutMs ?? ACTION_TIMEOUT_MS.get(op.action);
    // Register BEFORE the POST: the stream can deliver the response before the ack returns.
    const wait = this.deps.register(requestId, {
      ...(timeoutMs !== undefined ? { timeoutMs } : {}),
      ...(RESEQUENCED_ACTIONS.has(op.action) ? { resequence: true } : {}),
    });
    // Both failures below abandon a registration that the session's sweep, or its death, rejects later.
    // Nothing awaits it once this throws, so leaving it bare turns a reported HTTP error into an
    // unhandled rejection that takes the host process with it.
    let ack: Ack;
    try {
      ack = await this.deps.post(body);
    } catch (error) {
      void wait.catch(() => {});
      throw error;
    }
    if (!ack.ok) {
      void wait.catch(() => {});
      throw new DispatchError(`${name}: SendMessage POST returned HTTP ${ack.status}`, ack.status);
    }
    try {
      return await wait;
    } catch (error) {
      // A timeout is NOT "not done". The relay accepted the POST, so the phone may still act on it —
      // a send may still be delivered. Said in the error, because a caller that
      // reads a timeout as failure and retries a send double-sends, irreversibly.
      if (error instanceof CorrelationTimeoutError) {
        throw new DispatchError(
          `${name}: no reply within ${timeoutMs ?? "the registry's"} ms — the relay accepted the ` +
            `request, so the phone may still act on it; a ${op.direction} timeout is not a failure to ` +
            `send, do not retry blindly`,
          undefined,
          { cause: error },
        );
      }
      throw error;
    }
  }

  private sessionId(): string {
    const { sessionId } = this.deps;
    return typeof sessionId === "function" ? sessionId() : sessionId;
  }

  /** The TTL and ack-class slots: the per-action defaults unless the call overrides them. */
  private perActionFields(
    action: number,
    options: IssueOptions,
  ): { readonly ttlMicros?: bigint; readonly ackClass?: number } {
    const ttlMicros = options.ttlMicros ?? ACTION_TTL_MICROS.get(action);
    const ackClass = options.ackClass ?? ACTION_ACK_CLASS.get(action);
    return {
      ...(ttlMicros !== undefined ? { ttlMicros } : {}),
      ...(ackClass !== undefined ? { ackClass } : {}),
    };
  }

  /**
   * Encrypt the request, or pass an empty payload straight through.
   *
   * An operation with no request fields encodes to zero bytes, and that is not an error: Google's
   * own client sets no payload field for it. Encrypting nothing would still produce IV+HMAC bytes
   * and claim a payload exists, so the empty case is forwarded as empty and `buildRpcRequestBody`
   * omits field 5 entirely.
   */
  private async encryptOrThrow(plaintext: Uint8Array): Promise<Uint8Array> {
    if (plaintext.length === 0) return plaintext;
    return this.deps.encrypt(plaintext);
  }
}
