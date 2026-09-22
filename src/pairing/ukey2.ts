// The UKEY2 half of Gaia pairing: an authenticated ECDH exchange over two messages. The client commits to
// a public key, the server answers with its own, and the client then reveals what it committed to.
//
// The commitment is a SHA-512 over the FINISHED message, which is why that message is built first.
//
// One HKDF detail looks like a mistake and is not: the protocol's LABEL is passed as the salt and the
// transcript as the info, the reverse of how the two are normally used. Swapping them derives keys that
// are internally consistent and that the phone will never agree with.

import { GmessagesError } from "../errors.js";
import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import {
  CipherCommitmentSchema,
  EcP256PublicKeySchema,
  GenericPublicKeySchema,
  Ukey2ClientFinishedSchema,
  Ukey2ClientInitSchema,
  Ukey2MessageSchema,
  Ukey2ServerInitSchema,
} from "../protocol/gen/ukey2_pb.js";
import { hkdfSha256 } from "../crypto/payload.js";

/** A UKEY2 exchange that failed its field checks or key agreement. Abandon the attempt; never retry blind. */
export class HandshakeError extends GmessagesError {
  constructor(message: string) {
    super(message);
    this.name = "HandshakeError";
  }
}

const subtle = globalThis.crypto.subtle;
const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text);
const bufferSource = (view: Uint8Array): Uint8Array<ArrayBuffer> => view as Uint8Array<ArrayBuffer>;

/** The only version this exchange speaks; the client's own validator refuses anything else. */
export const UKEY2_VERSION = 1;

/** P-256 with SHA-512, which is why a commitment is 64 bytes. */
export const HANDSHAKE_CIPHER_P256_SHA512 = 100;

/** The cipher the session runs afterwards, named in the clear during the handshake. */
export const NEXT_PROTOCOL = "AES_256_CBC-HMAC_SHA256";

/** Nonce length both sides require, exactly. */
const RANDOM_BYTES = 32;

/** A P-256 coordinate. The wire form prefixes a zero byte, making 33. */
const COORDINATE_BYTES = 32;

/** GenericPublicKey.type for an EC P-256 key. */
const PUBLIC_KEY_TYPE_EC_P256 = 1;

const AUTH_LABEL = utf8("UKEY2 v1 auth");
const NEXT_LABEL = utf8("UKEY2 v1 next");

const CLIENT_INIT = 2;
/** The only type a reply may carry. Google's own client checks it before reading anything else. */
const SERVER_INIT = 3;
const CLIENT_FINISH = 4;

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}

const fromBase64Url = (text: string): Uint8Array => new Uint8Array(Buffer.from(text, "base64url"));
const toBase64Url = (bytes: Uint8Array): string => Buffer.from(bytes).toString("base64url");

/** SHA-512, the commitment hash that pairs with cipher 100. */
async function sha512(bytes: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await subtle.digest("SHA-512", bufferSource(bytes)));
}

/** SHA-256 over the raw ECDH output. The hash is part of the protocol, not a convenience. */
async function sha256(bytes: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await subtle.digest("SHA-256", bufferSource(bytes)));
}

/** Wrap a serialized handshake message in the envelope both sides exchange. */
function wrap(messageType: number, messageData: Uint8Array): Uint8Array {
  return toBinary(Ukey2MessageSchema, create(Ukey2MessageSchema, { messageType, messageData }));
}

/**
 * A P-256 public key in the form the handshake carries it: a GenericPublicKey holding both
 * coordinates, each with a leading zero byte.
 *
 * The zero prefix is what Google's client emits and is not decoration — it makes an unsigned
 * coordinate unambiguous where a leading 0x80 bit would otherwise read as negative.
 */
async function encodePublicKey(publicKey: CryptoKey): Promise<Uint8Array> {
  const jwk = await subtle.exportKey("jwk", publicKey);
  if (!jwk.x || !jwk.y) throw new HandshakeError("the ECDH public key exported without coordinates");
  const point = create(EcP256PublicKeySchema, {
    x: concat(new Uint8Array([0]), fromBase64Url(jwk.x)),
    y: concat(new Uint8Array([0]), fromBase64Url(jwk.y)),
  });
  return toBinary(
    GenericPublicKeySchema,
    create(GenericPublicKeySchema, { type: PUBLIC_KEY_TYPE_EC_P256, ecP256PublicKey: point }),
  );
}

/**
 * Read a coordinate back to exactly 32 bytes.
 *
 * Two adjustments, both of which Google's client makes: a 33-byte value must lead with the zero byte
 * that was added on the way out, and a SHORTER value is left-padded. The short case is real — a
 * coordinate whose top bytes are zero serializes shorter, and importing it at its natural length
 * fails, so this is not defensive coding.
 */
function normaliseCoordinate(raw: Uint8Array, which: string): Uint8Array {
  let value = raw;
  if (value.length === COORDINATE_BYTES + 1) {
    if (value[0] !== 0) {
      throw new HandshakeError(`${which} is ${value.length} bytes but does not lead with a zero byte`);
    }
    value = value.subarray(1);
  }
  if (value.length > COORDINATE_BYTES) {
    throw new HandshakeError(`${which} is ${value.length} bytes, more than a P-256 coordinate holds`);
  }
  if (value.length === COORDINATE_BYTES) return value;
  const padded = new Uint8Array(COORDINATE_BYTES);
  padded.set(value, COORDINATE_BYTES - value.length);
  return padded;
}

/** Import the peer's key from a serialized GenericPublicKey. */
async function importPeerKey(serialized: Uint8Array): Promise<CryptoKey> {
  const generic = fromBinary(GenericPublicKeySchema, serialized);
  const point = generic.ecP256PublicKey;
  if (!point) throw new HandshakeError("the peer's public key carries no P-256 point");
  return subtle.importKey(
    "jwk",
    {
      kty: "EC",
      crv: "P-256",
      x: toBase64Url(normaliseCoordinate(point.x, "the peer's x coordinate")),
      y: toBase64Url(normaliseCoordinate(point.y, "the peer's y coordinate")),
    },
    { name: "ECDH", namedCurve: "P-256" },
    true,
    [],
  );
}

/**
 * State carried between the two messages.
 *
 * The transcript matters as much as the key: both serialized messages feed the HKDF that produces the
 * auth key, so a handshake cannot be resumed from the key alone.
 */
export interface Handshake {
  readonly privateKey: CryptoKey;
  /** The serialized ClientInit envelope, verbatim — half the transcript. */
  readonly clientInit: Uint8Array;
  /** The serialized ClientFinished envelope, committed to in ClientInit and sent as action 45. */
  readonly clientFinished: Uint8Array;
}

/** What the exchange yields once the server has answered. */
export interface HandshakeSecrets {
  /** The key the human-visible verification code is read from. */
  readonly authKey: Uint8Array;
  /** The key the session's payload keys derive from. */
  readonly nextKey: Uint8Array;
  /** The action-45 body, unchanged from `Handshake`, so the caller need not keep both. */
  readonly clientFinished: Uint8Array;
}

/**
 * Start the exchange: generate a key, commit to it, and produce the action-44 body.
 *
 * The finished message is built FIRST because the commitment is a hash over it. That ordering is the
 * security property: the client is bound to one key before it learns the server's.
 */
export async function beginHandshake(): Promise<Handshake> {
  // extractable: false — the flag applies to the PRIVATE key, and nothing here ever exports it; only
  // the public half leaves (via `encodePublicKey`), and public keys export regardless of this flag.
  const pair = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
  const clientFinished = wrap(
    CLIENT_FINISH,
    toBinary(
      Ukey2ClientFinishedSchema,
      create(Ukey2ClientFinishedSchema, { publicKey: await encodePublicKey(pair.publicKey) }),
    ),
  );
  const init = create(Ukey2ClientInitSchema, {
    version: UKEY2_VERSION,
    random: globalThis.crypto.getRandomValues(new Uint8Array(RANDOM_BYTES)),
    cipherCommitments: [
      create(CipherCommitmentSchema, {
        handshakeCipher: HANDSHAKE_CIPHER_P256_SHA512,
        commitment: await sha512(clientFinished),
      }),
    ],
    nextProtocol: NEXT_PROTOCOL,
  });
  return {
    privateKey: pair.privateKey,
    clientInit: wrap(CLIENT_INIT, toBinary(Ukey2ClientInitSchema, init)),
    clientFinished,
  };
}

/**
 * Validate the server's reply, complete the ECDH, and derive both keys.
 *
 * Every check here is one Google's own client makes, and each is a refusal rather than a warning. A
 * ServerInit that fails any of them is not a degraded handshake to continue with: it is either a
 * different protocol version or an attacker, and both want the same answer.
 */
export async function acceptServerInit(
  handshake: Handshake,
  serverInitEnvelope: Uint8Array,
): Promise<HandshakeSecrets> {
  const envelope = fromBinary(Ukey2MessageSchema, serverInitEnvelope);
  // Type first, before a byte of the inside is read — the first check Google's client makes (`Wna`, the
  // bundle, 10938). An ALERT or a reflected ClientInit can carry bytes that happen to parse as a
  // ServerInit, and validating those fields would be validating the wrong message.
  if (envelope.messageType !== SERVER_INIT) {
    throw new HandshakeError(
      `the server's envelope is message type ${envelope.messageType}, not ${SERVER_INIT} (SERVER_INIT)`,
    );
  }
  if (envelope.messageData.length === 0) {
    throw new HandshakeError("the server's envelope carries no message data");
  }
  const init = fromBinary(Ukey2ServerInitSchema, envelope.messageData);
  if (init.version !== UKEY2_VERSION) {
    throw new HandshakeError(`the server proposed UKEY2 version ${init.version}, not ${UKEY2_VERSION}`);
  }
  if (init.random.length !== RANDOM_BYTES) {
    throw new HandshakeError(`the server's nonce is ${init.random.length} bytes, not ${RANDOM_BYTES}`);
  }
  if (init.handshakeCipher !== HANDSHAKE_CIPHER_P256_SHA512) {
    throw new HandshakeError(
      `the server chose handshake cipher ${init.handshakeCipher}, not ${HANDSHAKE_CIPHER_P256_SHA512}`,
    );
  }
  if (init.publicKey.length === 0) throw new HandshakeError("the server sent no public key");

  const peer = await importPeerKey(init.publicKey);
  const raw = await subtle.deriveBits({ name: "ECDH", public: peer }, handshake.privateKey, 256);
  const sharedSecret = await sha256(new Uint8Array(raw));

  // The transcript is both envelopes as they went over the wire, in order. Re-serializing either one
  // would risk a different encoding of the same message, so the bytes are used verbatim.
  const transcript = concat(handshake.clientInit, serverInitEnvelope);
  return {
    authKey: await hkdfSha256(sharedSecret, AUTH_LABEL, transcript),
    nextKey: await hkdfSha256(sharedSecret, NEXT_LABEL, transcript),
    clientFinished: handshake.clientFinished,
  };
}
