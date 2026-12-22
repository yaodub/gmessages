/**
 * The pairing workbench: everything needed to drive the sequence by hand, exported as the
 * `gmessages/pairing` subpath.
 *
 * The package root exports the mainline — `pairFromCookies` in, a session out — because that is the
 * whole story for almost every consumer. The pieces live here instead, one import away, so the root's
 * autocomplete stays the client API rather than a handshake toolkit. The constants that are easy to get
 * wrong carry the measurement that established them — each was found by a live request being refused.
 *
 * @packageDocumentation
 */

export { acceptServerInit, beginHandshake, HandshakeError, HANDSHAKE_CIPHER_P256_SHA512, NEXT_PROTOCOL, UKEY2_VERSION } from "./ukey2.js";
export type { Handshake, HandshakeSecrets } from "./ukey2.js";
export {
  emojiVerificationCode,
  numericVerificationCode,
  pairingEmojiTable,
  verificationNumber,
  VerificationError,
} from "./verification.js";
export { PAIRING_EMOJI, PAIRING_EMOJI_REVISIONS } from "./emoji-table.js";
// The sign-in call that precedes the handshake, and the only request here that authenticates on
// cookies alone. Its body is compared slot for slot against Google's own builder.
export {
  buildSignInGaiaRequest,
  createDeviceId,
  encodeSignInNonce,
  mobileIdentity,
  parseSignInGaiaResponse,
  SignInError,
  SIGN_IN_MODE_DEVICE_LIST,
  SIGN_IN_MODE_TOKEN,
  SIGN_IN_NONCE_BYTES,
} from "./sign-in.js";
export type { DeviceIdentity, SignInRequestInit, SignInResult } from "./sign-in.js";
// The browser attestation sign-in can be challenged for. Carried, never produced: see attestation.ts.
export {
  attestationHeaders,
  encodeAttestation,
  parseBrowserAttestation,
  AttestationFormatError,
} from "./attestation.js";
export type { BrowserAttestation, BrowserClientHints } from "./attestation.js";
// The script a person runs in their own browser to mint one, and the page to run it on.
export { BROWSER_ATTESTATION_PAGE_URL, BROWSER_ATTESTATION_SCRIPT } from "./mint-script.js";
export { pairFromCookies, sessionFromPairing } from "./pair.js";
export type { PairFromCookiesOptions, PairResult, VerificationPrompt } from "./pair.js";
export {
  buildPairingRequest,
  checkNegotiatedVersions,
  checkPairingResponse,
  parsePairingResponse,
  DEFAULT_BROWSER_DETAILS,
  PairingError,
  UnsupportedVerificationRevisionError,
  PAIRING_FINISH_CHANNEL,
  PAIRING_INIT_CHANNEL,
  PAIRING_TTL_MICROS,
  PROPOSED_KEY_DERIVATION_VERSION,
  PROPOSED_VERIFICATION_CODE_VERSION,
  PAIRING_ATTESTATION_NOTICE,
  SUPPORTED_ATTESTATION_REVISION,
} from "./request.js";
export type {
  BrowserDetails,
  PairingErrorDetails,
  PairingFailureReason,
  PairingInitResponse,
  PairingRequestInit,
} from "./request.js";
// Thrown by `pairFromCookies` before anything is sent, for a jar `connect()` would refuse afterwards.
export { MissingCookiesError } from "../session/session.js";
export { derivePayloadKeys } from "../crypto/payload.js";
export type { PayloadKeys } from "../crypto/payload.js";
export type { CookieJar } from "../session/cookies.js";
export type { JsonValue } from "../codec/json.js";
