// The two pairing requests, actions 44 and 45.
//
// The envelope requirements are invisible in a descriptor and each was found by a request being refused:
// an empty mobile identity earns HTTP 403, a destination that is not the phone's registration id earns
// HTTP 404, and a sign-in header without the config version earns HTTP 400.
//
// The receive stream must be OPEN before action 44 goes out, because the ServerInit comes back on it
// rather than in the POST response.

import { GmessagesError } from "../errors.js";
import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import { Action44ResponseSchema, M_ctSchema, M_LEaSchema, M_UEaSchema } from "../protocol/gen/bugle_pb.js";

/**
 * The channel action 44 travels on.
 *
 * Pairing init goes out on a different channel from ordinary traffic. Sent on the message channel
 * instead, it is accepted and never reaches the handset — a silent failure, since the POST still
 * answers 200.
 */
export const PAIRING_INIT_CHANNEL = 20;

/** The channel action 45 travels on: the ordinary message channel, unlike init. */
export const PAIRING_FINISH_CHANNEL = 2;

/**
 * How long the relay should hold a pairing message, in microseconds.
 *
 * Five minutes, matching the window the client gives a person to compare the code on their phone. It is
 * stated rather than defaulted because the default is far shorter than a human takes.
 */
export const PAIRING_TTL_MICROS = 300_000_000n;

/** The browser this client presents while pairing. Cosmetic to the protocol, shown to the user. */
export interface BrowserDetails {
  readonly userAgent: string;
  readonly browserType: number;
  readonly os: string;
  readonly deviceType: number;
}

/** The details shown on the phone by default. Change them to label the pairing something recognizable. */
export const DEFAULT_BROWSER_DETAILS: BrowserDetails = {
  userAgent:
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) " +
    "Chrome/151.0.0.0 Safari/537.36",
  browserType: 2,
  os: "Mac OS",
  deviceType: 1,
};

/** Inputs to one pairing request — action 44 (init) or 45 (finish), distinguished by `proposeVersions`. */
export interface PairingRequestInit {
  /** One id for the whole attempt. Both actions carry it, and the responses echo it back. */
  readonly attemptId: string;
  /** The wrapped UKEY2 message: ClientInit for action 44, ClientFinished for action 45. */
  readonly ukey2Message: Uint8Array;
  /** Epoch milliseconds. */
  readonly startedAtMs: number;
  readonly browser?: BrowserDetails;
  /**
   * Whether this is the INIT request.
   *
   * Init proposes the verification-code and key-derivation versions; finish must omit them. Google's own
   * builder sets them on init only, and the finish response echoes what the server already confirmed —
   * so re-proposing on finish would be arguing with a settled negotiation.
   */
  readonly proposeVersions: boolean;
}

/** The verification-code version this client proposes. Pinned to 1, like {@link PROPOSED_KEY_DERIVATION_VERSION}. */
export const PROPOSED_VERIFICATION_CODE_VERSION = 1;
/** The key-derivation version this client proposes. Pinned to 1; v1 is HKDF over the handshake's next key. */
export const PROPOSED_KEY_DERIVATION_VERSION = 1;

/** The container both pairing actions send, as binary protobuf. */
export function buildPairingRequest(init: PairingRequestInit): Uint8Array {
  const browser = init.browser ?? DEFAULT_BROWSER_DETAILS;
  const container = create(M_ctSchema, {
    f1: init.attemptId,
    f2: create(M_LEaSchema, {
      f1: browser.userAgent,
      f2: browser.browserType,
      f3: browser.os,
      f6: browser.deviceType,
    }),
    f3: BigInt(init.startedAtMs),
    // A typed submessage, not bytes: the handshake produces the envelope as bytes, so it is parsed back
    // into the container's own message type rather than re-encoded from parts.
    f4: fromBinary(M_UEaSchema, init.ukey2Message),
    ...(init.proposeVersions
      ? { f5: PROPOSED_VERIFICATION_CODE_VERSION, f6: PROPOSED_KEY_DERIVATION_VERSION }
      : {}),
  });
  return toBinary(M_ctSchema, container);
}

/** What action 44's response carries, once decoded. */
export interface PairingInitResponse {
  readonly status: number;
  readonly errorDetail: number;
  readonly acknowledged: boolean;
  readonly attemptId: string;
  /** The wrapped UKEY2 ServerInit, or null when the relay returned none. */
  readonly serverInit: Uint8Array | null;
  readonly verificationCodeVersion: number;
  readonly keyDerivationVersion: number;
}

/** A pairing attempt refused, mismatched, or timed out — at either the init or the finish stage. */
export class PairingError extends GmessagesError {
  constructor(message: string) {
    super(message);
    this.name = "PairingError";
  }
}

/**
 * Decode a pairing response.
 *
 * Both actions answer with the same message. Field 5 carries the peer's UKEY2 envelope, which is present
 * on the init reply and absent on the finish one, so a null there is not an error at the finish stage.
 */
export function parsePairingResponse(payload: Uint8Array): PairingInitResponse {
  const message = fromBinary(Action44ResponseSchema, payload);
  return {
    status: message.f1,
    errorDetail: message.f2,
    acknowledged: message.f3,
    attemptId: message.f4,
    serverInit: message.f5 ? toBinary(M_UEaSchema, message.f5) : null,
    verificationCodeVersion: message.f6,
    keyDerivationVersion: message.f7,
  };
}

/**
 * Check a pairing response, at the stage it came from.
 *
 * The acknowledged flag is checked on INIT ONLY, and that asymmetry is load-bearing rather than
 * sloppiness. Google's finish handler validates the attempt id and a zero status and never reads the
 * flag; applying the init rule to the finish rejects a pairing the phone has already accepted, which is
 * the worst possible moment to fail — the user has confirmed, the keys are derivable, and the client
 * throws anyway. Measured 2026-08-06.
 */
export function checkPairingResponse(
  response: { status: number; errorDetail: number; acknowledged: boolean; attemptId: string },
  expectedAttemptId: string,
  stage: "init" | "finish",
): void {
  if (response.attemptId !== "" && response.attemptId !== expectedAttemptId) {
    throw new PairingError(`pairing ${stage}: the response belongs to a different attempt`);
  }
  if (response.status !== 0) {
    throw new PairingError(
      `pairing ${stage}: the relay returned status ${response.status} (detail ${response.errorDetail})`,
    );
  }
  if (stage === "init" && !response.acknowledged) {
    throw new PairingError(`pairing init: the relay did not acknowledge the request`);
  }
}
