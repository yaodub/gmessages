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
  /**
   * The attestation revision the init reply confirmed. FINISH ONLY: when present, the container carries the
   * attestation for that revision at field 8 (see {@link PAIRING_ATTESTATION_NOTICE}); init leaves it out.
   */
  readonly attestationRevision?: number;
}

/**
 * The verification-code revision this client proposes on init (field 5), and the highest it accepts back.
 * Google's client proposes a fixed 2 (`mLa`, the bundle, L23185-23187) and refuses anything higher from the
 * init reply (`Zdb`, the bundle, L62760-62764). The relay may confirm a lower one, and 0, 1 and 2 each select
 * their own emoji table (see `emoji-table.ts`), so this must not exceed the revisions that file carries.
 */
export const PROPOSED_VERIFICATION_CODE_VERSION = 2;
/** The key-derivation version this client proposes. Pinned to 1; v1 is HKDF over the handshake's next key. */
export const PROPOSED_KEY_DERIVATION_VERSION = 1;
/**
 * The client-attestation revision this client proposes on init (field 7), and the highest it accepts back.
 * Google's client proposes 0 and refuses anything higher from the init reply (`aeb`, the bundle, L62770). A 0 is the protobuf default, so the proposal is invisible on the wire, as Google's is.
 */
export const SUPPORTED_ATTESTATION_REVISION = 0;

/**
 * The client attestation for revision 0, sent at field 8 of the pairing FINISH request.
 *
 * Google's own client sends this fixed sentence (`beb`, the bundle, L62775-62789). It was behind a page flag until
 * December 2026 and is now always sent. Since late August 2026 the relay refuses a finish
 * without it: status 3, detail 32. It is a notice, not a credential. Sending it means the client states, as
 * Google's own client does, that use of this undocumented API without express authorization is prohibited by
 * the Google API Terms of Service. The library sends it because pairing cannot complete without it. See
 * docs/PAIRING.md.
 */
export const PAIRING_ATTESTATION_NOTICE =
  "This is an undocumented API. Use or access of undocumented Google APIs without express authorization is " +
  "prohibited per the Google API Terms of Service (https://developers.google.com/terms).";

/** The attestation for a confirmed revision, as Google's switch maps it: revision 0 is the notice, any other "". */
function attestationFor(revision: number): string {
  return revision === 0 ? PAIRING_ATTESTATION_NOTICE : "";
}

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
      ? {
          f5: PROPOSED_VERIFICATION_CODE_VERSION,
          f6: PROPOSED_KEY_DERIVATION_VERSION,
          f7: SUPPORTED_ATTESTATION_REVISION,
        }
      : {}),
    ...(init.attestationRevision !== undefined ? { f8: attestationFor(init.attestationRevision) } : {}),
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
  /** Field 9: the client-attestation revision the relay confirmed. 0 when absent, which is the default. */
  readonly attestationRevision: number;
}

/**
 * Why a pairing failed, as far as the relay said.
 *
 * The named reasons are the ones Google's own client distinguishes (`Ydb`, the bundle, L62742-62759):
 * the phone's error detail 5 is a wrong verification code chosen on the handset, 7 is a cancel on the
 * handset, 2, 3 and 6 are all a timeout, and 32, 33 and 35 are the relay refusing the pairing over a
 * client attestation — none supplied, one that did not match, or a revision above what the client
 * declared. This library sends the revision-0 attestation ({@link PAIRING_ATTESTATION_NOTICE}), so
 * `attestation-required` now means the relay wants something other than what Google's client sent when
 * this was written: upgrade rather than retry. Every other detail, and every failure that is not a relay
 * status at all, is `unknown` — the raw numbers are on the error for those.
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
 * Thrown BEFORE any code is shown, which is what Google's own client does (`Zdb`, the bundle,
 * L62760-62764: clamp to 2, throw if it was higher). Continuing was the alternative — show the numeric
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
 * Google's error-detail switch (`Ydb`, the bundle, L62742-62759), applied on both legs as Google's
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
  "attestation-required": "the relay refused the client attestation this library sent",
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
    attestationRevision: message.f9,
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
 * Google's own client clamps the confirmed verification-code revision to 2 and the key-derivation version
 * to 1, and throws if either was higher (`Zdb`/`$db`, the bundle, L62760-62769), read straight off the init
 * response (L62926-62927). The point of doing it here rather than where each version is consumed: the
 * verification-code version is consumed when the code is rendered and the key-derivation version only
 * AFTER finish — after the person has confirmed on the phone. Failing there turns a version gap into a
 * pairing the handset believes succeeded.
 */
export function checkNegotiatedVersions(response: {
  verificationCodeVersion: number;
  keyDerivationVersion: number;
  /** Optional for callers that predate it; absent reads as 0, the protobuf default. */
  attestationRevision?: number;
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
  const attestationRevision = response.attestationRevision ?? 0;
  if (attestationRevision > SUPPORTED_ATTESTATION_REVISION) {
    // Google's `aeb` throws here too, and reports it as detail 35. There is no attestation to send for an
    // unknown revision, and sending none earns detail 32 after the person has confirmed.
    throw new PairingError(
      `pairing init: the relay confirmed client-attestation revision ${attestationRevision}, and this ` +
        `build supports up to ${SUPPORTED_ATTESTATION_REVISION}; upgrade rather than retry`,
      { reason: "attestation-required" },
    );
  }
}
