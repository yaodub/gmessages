/**
 * A TypeScript client for Google Messages for web, whose protocol shapes are verified against Google's
 * own descriptors rather than inferred.
 *
 * The surface is narrow on purpose: widening later is easy, narrowing after people depend on something
 * is not. So the codecs, the framing state machine, the transport and the correlation registry all stay
 * internal. `connect` opens a session; everything a client can then do is a free function over
 * `client.operations`, so what a caller can do is exactly what it imported — and the `build*Plaintext`
 * builders construct any outbound act's exact bytes without sending, which is the preview seam a policy
 * layer gates on (docs/AGENTS.md). Read docs/SECURITY.md before storing a session file anywhere.
 *
 * @packageDocumentation
 */

// ── Errors ────────────────────────────────────────────────────────────────────────────────────────
// Every error this library throws extends this one class. Catch it to answer "was this gmessages?",
// or match `error.code` where class identity does not survive (duplicated package copies).
export { GmessagesError } from "./errors.js";

// ── Connecting ────────────────────────────────────────────────────────────────────────────────────
export { connect } from "./client/connect.js";
export type {
  AccountNotice,
  Client,
  ClientEnvelope,
  ClientEvent,
  ConnectOptions,
  ServerEventUnion_Event,
} from "./client/connect.js";
export {
  deriveAckMessagesUrl,
  deriveSendMessageUrl,
  EndpointError,
  GOOGLE_ENDPOINTS,
  GOOGLE_WEB_API_KEY,
} from "./client/endpoints.js";
export type { Endpoints } from "./client/endpoints.js";

// ── Session state ─────────────────────────────────────────────────────────────────────────────────
// A session comes from one of two bootstraps: `pairFromCookies` below creates one against a signed-in
// account's cookies, and `convertLegacySession` adopts one a browser already established.
export { convertLegacySession, serializeSessionFile, SessionImportError } from "./session/import.js";
export type { ConvertOptions, SessionFileV1, SessionImportErrorKind } from "./session/import.js";
export { generateRefreshKey } from "./crypto/keys.js";
export { nodeFileStore } from "./session/node-file-store.js";
export type { PairingState, SessionState, SessionStore } from "./session/persist.js";
export { parseCookieJar, CookieParseError } from "./session/cookies.js";
export type { CookieJar } from "./session/cookies.js";
// A jar missing a required cookie is refused by `connect()` and by `pairFromCookies` alike, with this.
export { MissingCookiesError } from "./session/session.js";
// The relay demanding a BotGuard attestation: thrown by `connect()` and `pairFromCookies`, and reported as
// the `attestation-required` death reason on a live session. `isAttestationChallenge` recognises the
// underlying transport error anywhere else.
export { AttestationRequiredError } from "./session/session.js";
export { isAttestationChallenge, TACHYON_ERROR_ATTESTATION_REQUIRED } from "./session/transport.js";
export type { DeathReason, RotationEvent, RotationOutcome } from "./session/session.js";

// ── Pairing ───────────────────────────────────────────────────────────────────────────────────────
// Cookies in, payload keys out. `pairFromCookies` is the whole bootstrap and the only path here that
// starts without a credential: it signs in on cookies, finds the phone among the account's registrations,
// opens the stream, exchanges the UKEY2 handshake, shows a person a code, and derives the session keys.
//
// Only the mainline is exported here. The pieces — the UKEY2 handshake, the sign-in request, the
// verification-code math, the channel constants — live in the `gmessages/pairing` subpath, for a caller
// that wants to drive the sequence itself.
export { pairFromCookies, sessionFromPairing } from "./pairing/pair.js";
export type { PairFromCookiesOptions, PairResult, VerificationPrompt } from "./pairing/pair.js";
// What `onAttestationRequired` resolves with: an attestation a person minted in their own browser.
export { parseBrowserAttestation, AttestationFormatError } from "./pairing/attestation.js";
export type { BrowserAttestation, BrowserClientHints } from "./pairing/attestation.js";
export { BROWSER_ATTESTATION_PAGE_URL, BROWSER_ATTESTATION_SCRIPT } from "./pairing/mint-script.js";
export { PairingError, UnsupportedVerificationRevisionError } from "./pairing/request.js";
export type { PairingErrorDetails, PairingFailureReason } from "./pairing/request.js";

// ── Reading ───────────────────────────────────────────────────────────────────────────────────────
export {
  cursor,
  cursorFromMessage,
  getContactThumbnails,
  getConversation,
  getFullSizeMedia,
  getConversationType,
  getParticipantThumbnails,
  groupIdOf,
  isDefaultSmsApp,
  participantsOf,
  listContacts,
  listConversations,
  listConversationsPage,
  listMessages,
  listMessagesPage,
  listTopContacts,
  ReadError,
  FOLDER_ARCHIVE,
  FOLDER_INBOX,
} from "./api/reads.js";
export { conversationIdOf, conversationKind, toConversationSummary, toConversationTypeInfo } from "./api/types.js";
export type { ListConversationsOptions, ListPage } from "./api/reads.js";
export type {
  ContactRecord,
  ContactThumbnail,
  ConversationParticipant,
  ConversationKind,
  ConversationSummary,
  ConversationTypeInfo,
} from "./api/types.js";

// ── Sending ───────────────────────────────────────────────────────────────────────────────────────
export { buildMediaSendPlaintext, buildSendPlaintext, generateTmpId, sendMessage, SendError } from "./api/send.js";
export type { MediaAttachment, SendParams } from "./api/send.js";

// ── Other mutations ───────────────────────────────────────────────────────────────────────────────
// The build*Plaintext builders are exported beside the capabilities on purpose: they construct an
// operation's exact request bytes without issuing anything, which is what a policy layer's preview of
// an outbound act is made of. See docs/AGENTS.md.
export {
  buildMarkReadPlaintext,
  buildReactionPlaintext,
  buildTypingPlaintext,
  buildConversationActionPlaintext,
  markRead,
  parseConversationUpdateReply,
  parseReactionReply,
  parseSendReply,
  sendReaction,
  setTyping,
  updateConversation,
  CONVERSATION_ARCHIVE,
  CONVERSATION_BLOCK,
  CONVERSATION_MARK_UNREAD,
  CONVERSATION_UNARCHIVE,
  CONVERSATION_UNBLOCK,
  REACTABLE_EMOJI,
  REACTION_ADD,
  REACTION_REMOVE,
  SEND_STATUS_SUCCESS,
  WriteError,
} from "./api/writes.js";
export type {
  ConversationActionParams,
  ConversationTarget,
  ConversationUpdateContext,
  ConversationUpdateResult,
  MarkReadParams,
  ReactionParams,
  ReactionResult,
  SendReply,
  TypingParams,
} from "./api/writes.js";
export { reactionWireCode, REACTIONS, REACTION_WIRE_CODE_UNLISTED } from "./protocol/reactions.js";
export {
  buildActivityPlaintext,
  buildDeletePlaintext,
  deleteMessage,
  notifyActivity,
  parseDeleteReply,
  ACTIVITY_ACTIVE,
  ACTIVITY_INACTIVE,
} from "./api/writes-measured.js";
export type { DeleteResult } from "./api/writes-measured.js";
export {
  getOrCreateConversation,
  getOrCreateConversationResult,
  parseGetOrCreateConversationReply,
  ConversationError,
  GET_OR_CREATE_STATUS_SUCCESS,
} from "./api/conversations.js";
export type { GetOrCreateConversationResult } from "./api/conversations.js";

// ── Media ─────────────────────────────────────────────────────────────────────────────────────────
export { downloadMedia, uploadMedia, MediaError } from "./api/media.js";
export type { MediaDeps, UploadedMedia } from "./api/media.js";
export { mediaFormatFor, mediaKindOf, MEDIA_FORMATS } from "./protocol/media-formats.js";

// ── Receiving ─────────────────────────────────────────────────────────────────────────────────────
// The status codes are public because DIRECTION is not otherwise answerable: `isOwnMessage` settles
// only this client's own sends, and a message sent from the paired HANDSET carries that conversation's
// participant id rather than this device's. Use `directionOf`, not equality against `STATUS_INBOUND`:
// an incoming message sits at 100 only in its plain received state, and the other 1xx codes are
// incoming too.
export {
  createMessageTracker,
  describeMessage,
  deliveryStateOf,
  directionOf,
  failureReasonOf,
  isOwnMessage,
  isRenderable,
  isSystemRow,
  messageConversationIdOf,
  messageIdOf,
  messagesOf,
  mmsDownloadStateOf,
  reportsDelivery,
  CONVERSATION_TYPE_RCS,
  CONVERSATION_TYPE_SMS,
  FAILURE_REASON_CODES,
  OBSERVED_STATUS,
  SEEN_STATUS_CODES,
  STATUS_DELETED,
  STATUS_FAILED_CODES,
  STATUS_INBOUND,
  STATUS_PENDING_CODES,
  STATUS_SENDING,
  STATUS_SENT_CODES,
  STATUS_SMS_COMPLETE,
  STATUS_RCS_DELIVERED,
  STATUS_RCS_DISPLAYED,
  SYSTEM_STATUS_CODES,
} from "./api/inbound.js";
export type {
  DeliveryState,
  InboundAttachment,
  InboundMessage,
  MessageDirection,
  MessageEvent,
  MmsDownloadState,
} from "./api/inbound.js";
export type { InboundEnvelope, InboundEvent } from "./dispatch/dispatch.js";

// ── Operations ────────────────────────────────────────────────────────────────────────────────────
// Named for what this client has established they do. An action it has not exercised has no name, and
// `operationByAction` is how the few exercised-but-unexplained ones are reached.
export {
  nameEvidence,
  operationByAction,
  operationByName,
  FIRE_AND_FORGET_ACTIONS,
  NAMED_OPERATIONS,
  OUTBOUND_DESPITE_READ_LABEL,
} from "./dispatch/operation-names.js";
export type { NamedOperation, NameEvidence, OutwardVisibleFact } from "./dispatch/operation-names.js";
export type { Direction } from "./protocol/operations.js";
export {
  DispatchError,
  OperationDispatcher,
  ACTION_ACK_CLASS,
  ACTION_TIMEOUT_MS,
  ACTION_TTL_MICROS,
  DEFAULT_TIMEOUT_MS,
  RESEQUENCED_ACTIONS,
  TTL_24H_MICROS,
} from "./dispatch/operation-dispatch.js";
export type { IssueOptions } from "./dispatch/operation-dispatch.js";
