// Issue a named operation and await its correlated response: POST the SendMessage body for the ack, then
// await the real response off the receive stream, matched by request id.
//
// This layer sends when it is called, whatever the operation's direction. Whether a call SHOULD happen
// is not a question answerable at this altitude — gating belongs to the policy layer above the library.
// What that layer needs from this one is a description of the act, and that is `NamedOperation` plus
// `OUTBOUND_DESPITE_READ_LABEL` in operation-names.ts. See docs/AGENTS.md.

import { GmessagesError } from "../errors.js";
import type { AuthHeader } from "../measured/gen/measured_pb.js";
import { buildRpcRequestBody } from "./subscribe.js";
import type { NamedOperation } from "./operation-names.js";

/** The relay refused the POST or the awaited response never arrived. `status` is the HTTP code when there was one. */
export class DispatchError extends GmessagesError {
  constructor(message: string, public readonly status?: number) {
    super(message);
    this.name = "DispatchError";
  }
}

/**
 * Per-call switches. Only one so far, and it is per-call for a measured reason.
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
  /** How long the relay holds the message, in microseconds. */
  readonly ttlMicros?: bigint;
}

/** The ack a SendMessage POST returns. The real response arrives later, on the stream. */
export interface Ack {
  readonly ok: boolean;
  readonly status: number;
}

export interface DispatchDeps {
  /**
   * Built per call, never captured. The header carries the Tachyon token, and a refresh reinstalls that
   * token on every refresh — a header held in a closure would sign against one the store has
   * already replaced, and the relay would answer 401 for a session that is perfectly healthy.
   * Same reasoning as `buildRegisterRefresh`'s `currentToken` in the composition root.
   */
  readonly auth: () => Promise<AuthHeader>;
  readonly sessionId: string;
  /** Fresh correlation id per call. For SUBSCRIBE the caller uses the sessionId instead; every
   *  other operation gets a unique id so its response is told apart from the push stream. */
  readonly newRequestId: () => string;
  /** the cipher over the pairing keys. */
  readonly encrypt: (plaintext: Uint8Array) => Promise<Uint8Array>;
  /** Register a correlation id; resolves with the DECRYPTED response bytes when the stream matches. */
  readonly register: (requestId: string) => Promise<Uint8Array>;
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

/**
 * Issues named operations: encrypt the plaintext, POST it for the ack, await the real response off the
 * receive stream by request id. Every `api/` free function takes one of these; `connect` builds it.
 * It sends whatever it is told — gating is the policy layer's job (docs/AGENTS.md).
 */
export class OperationDispatcher {
  constructor(private readonly deps: DispatchDeps) {}

  /**
   * Build and POST — then return WITHOUT waiting for a correlated response.
   *
   * Some actions never answer. Typing (12) was measured timing out after the full 30s correlation
   * window: the relay accepts the POST and sends nothing back, because announcing that someone is
   * typing has no reply to give. `issueRaw` would wait forever for one, so a fire-and-forget operation
   * needs its own path rather than a flag on the other, and the ack IS the completion.
   *
   * Deliberately empirical about WHICH operations these are. A response-less action is not reliably
   * one-way: MARK_READ (10) records no response codec either, and it answers with a zero-byte
   * correlated response. So the caller states the semantics it measured instead of a rule inferring
   * them.
   */
  async issueOneWay(op: NamedOperation, plaintext: Uint8Array): Promise<void> {
    const name = op.semantic ?? `ACTION_${op.action}`;
    const device = this.deps.device?.();
    if (device === undefined && op.action !== 16) {
      throw new DispatchError(`${name}: the session file carries no device identity`);
    }
    const body = buildRpcRequestBody({
      auth: await this.deps.auth(),
      requestId: this.deps.newRequestId(),
      sessionId: this.deps.sessionId,
      action: op.action,
      encryptedPayload: await this.encryptOrThrow(plaintext),
      ...(device ? { device } : {}),
    });
    const ack = await this.deps.post(body);
    if (!ack.ok) {
      throw new DispatchError(`${name}: SendMessage POST returned HTTP ${ack.status}`, ack.status);
    }
  }

  /**
   * Build, POST, and await the correlated response — raw decrypted bytes. `plaintext` is the
   * request payload before encryption (the caller encodes the operation's request message; the
   * binary-vs-pblite choice is the caller's and is what a live read confirms).
   */
  async issueRaw(
    op: NamedOperation,
    plaintext: Uint8Array,
    options: IssueOptions = {},
  ): Promise<Uint8Array> {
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
    const body = buildRpcRequestBody({
      auth: await this.deps.auth(),
      requestId,
      sessionId: this.deps.sessionId,
      action: op.action,
      encryptedPayload: bytes,
      ...(device ? { device } : {}),
      ...(destination ? { destRegistrationId: destination } : {}),
      ...(options.messageType !== undefined ? { messageType: options.messageType } : {}),
      ...(options.ttlMicros !== undefined ? { ttlMicros: options.ttlMicros } : {}),
    });

    // Register BEFORE the POST: the stream can deliver the response before the ack returns.
    const wait = this.deps.register(requestId);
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
    return wait;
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
