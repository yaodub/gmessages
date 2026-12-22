// The relay's URLs. Three are injected by the page and one is derived from another.
//
// Nothing here is invented. An invented endpoint would send traffic somewhere Google did not name, so a
// URL is either read off Google's own page — `GOOGLE_ENDPOINTS` records those, as measured — or refused.
// `connect` still takes the values explicitly rather than defaulting, so pointing the client somewhere
// else (a proxy, a future rename) stays a normal call, not an override of hidden state.

import { GmessagesError } from "../errors.js";

/** A URL that cannot be derived or a session file that cannot start a connection. Thrown before any network use. */
export class EndpointError extends GmessagesError {
  constructor(message: string) {
    super(message);
    this.name = "EndpointError";
  }
}

/**
 * The three method paths on the Messaging service, each a literal in Google's own client.
 *
 * The client holds ONE injected base and appends the whole method path to it, so the URLs differ only
 * in the trailing method name. That is what makes deriving one from another a fact rather than a guess.
 * `AckMessages` is the delivery-ack stub (`the bundle, L54251`).
 */
const MESSAGING_SERVICE_PATH = "/$rpc/google.internal.communications.instantmessaging.v1.Messaging";
const RECEIVE_MESSAGES_PATH = `${MESSAGING_SERVICE_PATH}/ReceiveMessages`;
const SEND_MESSAGE_PATH = `${MESSAGING_SERVICE_PATH}/SendMessage`;
const ACK_MESSAGES_PATH = `${MESSAGING_SERVICE_PATH}/AckMessages`;

/**
 * Where the client sends everything, credentials included.
 *
 * This object is a TRUST BOUNDARY, not a convenience: the library performs no host validation, so
 * whatever URLs are passed here receive the cookie jar and the Tachyon token (see docs/SECURITY.md,
 * "Where the credentials go"). Use {@link GOOGLE_ENDPOINTS} unless you are deliberately routing
 * through something you control, and construct the value from constants, never from configuration an
 * untrusted party can influence.
 */
export interface Endpoints {
  /** `Messaging/ReceiveMessages`. The long poll the push stream arrives on. */
  readonly receiveUrl: string;
  /** `Registration/RegisterRefresh`. Mints the auth token; signed rather than bearer-authenticated. */
  readonly registerRefreshUrl: string;
  /** The web config. A missing account identity here means the cookie jar is dead. */
  readonly configUrl: string;
  /** Media upload and download, one URL for both. Absent means the media flows are unavailable. */
  readonly mediaUrl?: string;
}

/**
 * The endpoints messages.google.com itself uses, read off the live page's injection — measured values,
 * not guesses, which is why the library may state them. Pass this to `connect` unless you have a reason
 * to route elsewhere.
 */
export const GOOGLE_ENDPOINTS: Endpoints = {
  receiveUrl:
    "https://instantmessaging-pa.clients6.google.com/$rpc/google.internal.communications.instantmessaging.v1.Messaging/ReceiveMessages",
  registerRefreshUrl:
    "https://instantmessaging-pa.clients6.google.com/$rpc/google.internal.communications.instantmessaging.v1.Registration/RegisterRefresh",
  configUrl: "https://messages.google.com/web/config",
  mediaUrl: "https://instantmessaging-pa.googleapis.com/upload",
};

/**
 * The web client's `X-Goog-Api-Key`, as the page injects it into every browser that loads
 * messages.google.com. An identifier for the web client, not a credential: it carries no account and
 * grants nothing on its own, which is why it can sit in a public constant.
 */
export const GOOGLE_WEB_API_KEY = "AIzaSyCA4RsOZUFrm9whhtGosPlJLmVPnfSHKz8";

/**
 * Google's attestation service, as the web client calls it: `Waa/Create` on `waa-pa.googleapis.com`
 * (the bundle, L61668-61672). This library never calls it. The browser script in `pairing/mint-script.ts`
 * does, from the person's own browser.
 */
export const GOOGLE_ATTESTATION_CREATE_URL =
  "https://waa-pa.googleapis.com/$rpc/google.internal.waa.v1.Waa/Create";

/**
 * The `X-Goog-Api-Key` Google's bundle ships for the attestation service and for nothing else
 * (the bundle, L61684). Like {@link GOOGLE_WEB_API_KEY}, an identifier every browser receives, not a
 * credential.
 */
export const GOOGLE_ATTESTATION_API_KEY = "AIzaSyBGb5fGAyC-pRcRU6MUHb__b_vKha71HRE";

/**
 * The `SendMessage` URL, from the injected receive URL.
 *
 * Strict rather than best-effort: a receive URL that does not carry the known method path is refused by
 * name instead of having a URL guessed off it.
 */
export function deriveSendMessageUrl(receiveUrl: string): string {
  return deriveMessagingUrl(receiveUrl, SEND_MESSAGE_PATH, "send");
}

/**
 * The `AckMessages` URL, from the injected receive URL — the same derivation as the send URL, since
 * Google's client appends this method path to the one base too (`the bundle, L54251`).
 */
export function deriveAckMessagesUrl(receiveUrl: string): string {
  return deriveMessagingUrl(receiveUrl, ACK_MESSAGES_PATH, "ack");
}

function deriveMessagingUrl(receiveUrl: string, methodPath: string, label: string): string {
  let parsed: URL;
  try {
    parsed = new URL(receiveUrl);
  } catch {
    throw new EndpointError(`receiveUrl is not a URL, so no ${label} URL can be derived from it`);
  }
  if (!parsed.pathname.endsWith(RECEIVE_MESSAGES_PATH)) {
    throw new EndpointError(
      `receiveUrl does not end in ${RECEIVE_MESSAGES_PATH}, so the ${label} URL cannot be derived from it. ` +
        "Pass the URL the page injects, whole.",
    );
  }
  const base = parsed.pathname.slice(0, parsed.pathname.length - RECEIVE_MESSAGES_PATH.length);
  return `${parsed.origin}${base}${methodPath}`;
}
