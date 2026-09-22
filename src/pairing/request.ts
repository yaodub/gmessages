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

/**
 * Why a pairing failed, as far as the relay said.
 *
 * The named reasons are the ones Google's own client distinguishes (`R6a`, the bundle, L59756-59773):
 * the phone's error detail 5 is a wrong verification code chosen on the handset, 7 is a cancel on the
 * handset, 2, 3 and 6 are all a timeout, and 32, 33 and 35 are the relay refusing the pairing over a
 * client attestation — none supplied, one that did not match, or a revision above what the client
 * declared. This library sends no attestation, so `attestation-required` means the relay now demands a
 * step this client does not perform; it is reported, never worked around. Every other detail, and every
 * failure that is not a relay status at all, is `unknown` — the raw numbers are on the error for those.
 */
export type PairingFailureReason = "wrong-code" | "cancelled" | "timed-out" | "attestation-required" | "unknown";

/** Everything a {@link PairingError} can carry beyond its message. */
export interface PairingErrorDetails {
  readonly reason?: PairingFailureReason;
  /** The relay's status (field 1), when the failure was a non-zero status. */
  readonly status?: number;
  /** The relay's error detail (field 2), when the failure was a non-zero status. */
  readonly errorDetail?: number;
}

/** A pairing attempt refused, mismatched, or timed out — at either the init or the finish stage. */
export class PairingError extends GmessagesError {
  readonly reason: PairingFailureReason;
  /** Null unless the relay answered with a non-zero status. */
  readonly status: number | null;
  /** Null unless the relay answered with a non-zero status. */
  readonly errorDetail: number | null;

  constructor(message: string, details: PairingErrorDetails = {}) {
    super(message);
    this.name = "PairingError";
    this.reason = details.reason ?? "unknown";
    this.status = details.status ?? null;
    this.errorDetail = details.errorDetail ?? null;
  }
}

/**
 * The relay confirmed a verification-code table revision this build does not describe.
 *
 * Thrown BEFORE any code is shown, which is what Google's own client does (`S6a`, the bundle,
 * 59774-59778: clamp to 1, throw if it was higher). Continuing was the alternative — show the numeric
 * code and hope — but no handset has ever been observed showing the numeric form, so a pairing that
 * continued past this point would be one the person could not confirm. The fix is a newer build of this
 * library carrying the revision, not a retry.
 */
export class UnsupportedVerificationRevisionError extends PairingError {
  constructor(readonly revision: number) {
    super(
      `pairing init: the relay confirmed verification-code revision ${revision}, and this build ` +
        `describes up to ${PROPOSED_VERIFICATION_CODE_VERSION}; upgrade rather than retry`,
    );
    this.name = "UnsupportedVerificationRevisionError";
  }
}

/**
 * Google's error-detail switch (`R6a`, the bundle, L59756-59773), applied on both legs as Google's
 * client applies it to the init and the finish reply. Detail 32, 33 and 35 are new in the 2026-09-18
 * build.
 */
function failureReason(errorDetail: number): PairingFailureReason {
  switch (errorDetail) {
    case 5:
      return "wrong-code";
    case 7:
      return "cancelled";
    case 2:
    case 3:
    case 6:
      return "timed-out";
    case 32:
    case 33:
    case 35:
      return "attestation-required";
    default:
      return "unknown";
  }
}

const REASON_TEXT: Record<PairingFailureReason, string> = {
  "wrong-code": "the wrong verification code was chosen on the phone",
  cancelled: "the pairing was cancelled on the phone",
  "timed-out": "the pairing timed out",
  "attestation-required": "the relay requires a client attestation, which this library does not send",
  unknown: "the relay refused the pairing",
};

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
    // The status says "failed"; the DETAIL says why. Google's client switches on field 2 once field 1 is
    // non-zero, on both legs, so the reason is mapped from the detail and the raw pair is kept alongside.
    const reason = failureReason(response.errorDetail);
    throw new PairingError(
      `pairing ${stage}: ${REASON_TEXT[reason]} — the relay returned status ${response.status} ` +
        `(detail ${response.errorDetail})`,
      { reason, status: response.status, errorDetail: response.errorDetail },
    );
  }
  if (stage === "init" && !response.acknowledged) {
    throw new PairingError(`pairing init: the relay did not acknowledge the request`);
  }
}

/**
 * Refuse a negotiated version this build cannot honour, on the INIT reply and before any code is shown.
 *
 * Google's own client clamps both confirmed versions to 1 and throws if either was higher (`S6a`/`T6a`,
 * the bundle, 59774-59783), read straight off the init response (59943-59944). The point of doing it
 * here rather than where each version is consumed: the verification-code version is consumed when the
 * code is rendered and the key-derivation version only AFTER finish — after the person has confirmed on
 * the phone. Failing there turns a version gap into a pairing the handset believes succeeded.
 */
export function checkNegotiatedVersions(response: {
  verificationCodeVersion: number;
  keyDerivationVersion: number;
}): void {
  if (response.verificationCodeVersion > PROPOSED_VERIFICATION_CODE_VERSION) {
    throw new UnsupportedVerificationRevisionError(response.verificationCodeVersion);
  }
  if (response.keyDerivationVersion > PROPOSED_KEY_DERIVATION_VERSION) {
    throw new PairingError(
      `pairing init: the relay confirmed key-derivation version ${response.keyDerivationVersion}, and ` +
        `this build supports up to ${PROPOSED_KEY_DERIVATION_VERSION}; upgrade rather than retry`,
    );
  }
}
