// The handshake, differentialled against Google's own implementation.
//
// The shapes are settled elsewhere (pairing-oracle.test.ts probes the descriptors). What is at risk
// here is everything the shapes do not pin: which hash goes where, whether the commitment covers the
// wrapped or unwrapped message, and above all the HKDF argument order — the protocol passes its LABEL
// as the salt and the transcript as the info, which is backwards from normal use and derives a
// perfectly self-consistent wrong answer if flipped.
//
// So the assertions run Google's functions and this client's side by side on the same inputs. A
// round-trip against a simulated peer would prove only internal consistency, which is exactly the
// property a swapped salt still has.
//
// Coordinates: `hkdf`, `clientFinishedBuilder`, `ukey2EnvelopeSerializer` and `cipherCommitmentBuilder`
// are minified module-locals that move on a Google rebuild; oracle-symbols.ts names them per build.

import { describe, expect, test } from "vitest";
import { fromBinary } from "@bufbuild/protobuf";
import { loadOracle } from "./js-oracle.js";
import { S } from "./oracle-symbols.js";
import {
  GenericPublicKeySchema,
  Ukey2ClientFinishedSchema,
  Ukey2ClientInitSchema,
  Ukey2MessageSchema,
} from "../src/protocol/gen/ukey2_pb.js";
import { acceptServerInit, beginHandshake, HandshakeError } from "../src/pairing/ukey2.js";
import { hkdfSha256 } from "../src/crypto/payload.js";
import {
  emojiVerificationCode,
  numericVerificationCode,
  pairingEmojiTable,
  verificationNumber,
  VerificationError,
} from "../src/pairing/verification.js";
import { PAIRING_EMOJI } from "../src/pairing/emoji-table.js";

const subtle = globalThis.crypto.subtle;
const utf8 = (s: string): Uint8Array => new TextEncoder().encode(s);

/** The keypair shape Google's builders read. The DOM's `CryptoKeyPair` is not in this project's lib set. */
interface KeyPair {
  readonly publicKey: CryptoKey;
  readonly privateKey: CryptoKey;
}

/** Google's HKDF wrapper: `{key, salt, info}` in, 32 bytes out. */
type GoogleHkdf = (a: { key: Uint8Array; salt: Uint8Array; info: Uint8Array }) => Promise<Uint8Array>;

describe("the handshake against Google's own implementation", () => {
  test("the HKDF agrees, INCLUDING the label-as-salt inversion", async () => {
    const googleHkdf = loadOracle().local<GoogleHkdf>(S.hkdf);
    const ikm = globalThis.crypto.getRandomValues(new Uint8Array(32));
    const transcript = globalThis.crypto.getRandomValues(new Uint8Array(96));

    for (const label of ["UKEY2 v1 auth", "UKEY2 v1 next"]) {
      const mine = await hkdfSha256(ikm, utf8(label), transcript);
      const theirs = await googleHkdf({ key: ikm, salt: utf8(label), info: transcript });
      expect(Buffer.from(mine).toString("hex")).toBe(Buffer.from(theirs).toString("hex"));
    }

    // Non-vacuousness: the swap this test exists to catch must actually produce something different.
    const swapped = await hkdfSha256(ikm, transcript, utf8("UKEY2 v1 auth"));
    const correct = await hkdfSha256(ikm, utf8("UKEY2 v1 auth"), transcript);
    expect(Buffer.from(swapped).toString("hex")).not.toBe(Buffer.from(correct).toString("hex"));
  });

  test("this client's finished message matches Google's, byte for byte", async () => {
    const oracle = loadOracle();
    // `clientFinishedBuilder` builds the wrapped finished message from a keypair;
    // `ukey2EnvelopeSerializer` serializes the envelope.
    const googleFinished = oracle.local<(a: KeyPair) => Promise<unknown>>(S.clientFinishedBuilder);
    const serializeEnvelope = oracle.local<(m: unknown) => Uint8Array>(S.ukey2EnvelopeSerializer);

    const handshake = await beginHandshake();
    // Google's builder needs the same key, so it is handed the pair this client just made. Only the
    // public half is read.
    const pair = { publicKey: await publicKeyOf(handshake), privateKey: handshake.privateKey };
    const theirs = serializeEnvelope(await googleFinished(pair as KeyPair));

    expect(Buffer.from(handshake.clientFinished).toString("hex")).toBe(
      Buffer.from(theirs).toString("hex"),
    );
  });

  test("the commitment is SHA-512 over the WRAPPED finished message", async () => {
    const oracle = loadOracle();
    // CipherCommitment is one of the few classes with no binary serializer attached, so the
    // commitment is read through the message base's `toJSON()`, which yields pblite — slot 1 is field 2,
    // and a bytes field arrives base64-encoded.
    const googleCommitment = oracle.local<(a: KeyPair) => Promise<{ toJSON: () => unknown[] }>>(
      S.cipherCommitmentBuilder,
    );

    const handshake = await beginHandshake();
    const pair = { publicKey: await publicKeyOf(handshake), privateKey: handshake.privateKey };
    const commitment = fromBinary(
      Ukey2ClientInitSchema,
      fromBinary(Ukey2MessageSchema, handshake.clientInit).messageData,
    ).cipherCommitments[0]!;

    // Compare the hash Google's own builder carries with ours. Reading it out of Google's message
    // rather than recomputing is the point — a recomputation would share this client's assumption
    // about WHICH message gets hashed, which is the thing under test.
    const theirs = (await googleCommitment(pair as KeyPair)).toJSON();
    expect(theirs[0]).toBe(100); // slot 0 = field 1, the handshake cipher
    const theirCommitment = new Uint8Array(Buffer.from(String(theirs[1]), "base64"));

    expect(Buffer.from(commitment.commitment).toString("hex")).toBe(
      Buffer.from(theirCommitment).toString("hex"),
    );
    expect(commitment.commitment.length).toBe(64); // SHA-512, which is what cipher 100 implies
  });
});

describe("the handshake's own behaviour", () => {
  test("ClientInit carries a fresh nonce and the named next protocol", async () => {
    const first = await beginHandshake();
    const second = await beginHandshake();
    const initOf = (bytes: Uint8Array) =>
      fromBinary(Ukey2ClientInitSchema, fromBinary(Ukey2MessageSchema, bytes).messageData);

    const a = initOf(first.clientInit);
    expect(a.version).toBe(1);
    expect(a.random.length).toBe(32);
    expect(a.nextProtocol).toBe("AES_256_CBC-HMAC_SHA256");
    expect(fromBinary(Ukey2MessageSchema, first.clientInit).messageType).toBe(2); // CLIENT_INIT
    expect(fromBinary(Ukey2MessageSchema, first.clientFinished).messageType).toBe(4); // CLIENT_FINISH

    // A reused nonce or a reused key would make two pairings derive the same verification code.
    expect(Buffer.from(a.random).toString("hex")).not.toBe(
      Buffer.from(initOf(second.clientInit).random).toString("hex"),
    );
  });

  test("both sides of a completed exchange derive the same keys", async () => {
    const handshake = await beginHandshake();
    const { envelope, secrets } = await simulatePeer(handshake);
    const mine = await acceptServerInit(handshake, envelope);

    expect(Buffer.from(mine.authKey).toString("hex")).toBe(Buffer.from(secrets.authKey).toString("hex"));
    expect(Buffer.from(mine.nextKey).toString("hex")).toBe(Buffer.from(secrets.nextKey).toString("hex"));
    expect(mine.authKey.length).toBe(32);
  });

  test("a different peer key derives a different verification code", async () => {
    // The property a human is relying on: an interposed party cannot make both ends show the same
    // thing. Two independent peers must produce two codes.
    const handshake = await beginHandshake();
    const first = await acceptServerInit(handshake, (await simulatePeer(handshake)).envelope);
    const second = await acceptServerInit(handshake, (await simulatePeer(handshake)).envelope);
    expect(verificationNumber(first.authKey)).not.toBe(verificationNumber(second.authKey));
  });

  test("every check Google's client makes is a refusal here too", async () => {
    const handshake = await beginHandshake();
    const { serverInit, publicKey } = await peerParts(handshake);
    const { create, toBinary } = await import("@bufbuild/protobuf");
    const { Ukey2ServerInitSchema } = await import("../src/protocol/gen/ukey2_pb.js");

    const envelopeOf = (fields: Record<string, unknown>) =>
      toBinary(
        Ukey2MessageSchema,
        create(Ukey2MessageSchema, {
          messageType: 3,
          messageData: toBinary(
            Ukey2ServerInitSchema,
            create(Ukey2ServerInitSchema, { ...serverInit, ...fields }),
          ),
        }),
      );

    await expect(acceptServerInit(handshake, envelopeOf({ version: 2 }))).rejects.toThrow(HandshakeError);
    await expect(
      acceptServerInit(handshake, envelopeOf({ random: new Uint8Array(16) })),
    ).rejects.toThrow(/nonce is 16 bytes/);
    await expect(acceptServerInit(handshake, envelopeOf({ handshakeCipher: 99 }))).rejects.toThrow(
      /handshake cipher 99/,
    );
    await expect(
      acceptServerInit(handshake, envelopeOf({ publicKey: new Uint8Array(0) })),
    ).rejects.toThrow(/no public key/);
    // The envelope's TYPE is checked before anything inside is read, the first check Google's client
    // makes: the same valid ServerInit bytes under the ClientInit type (2) are refused.
    const mistyped = toBinary(
      Ukey2MessageSchema,
      create(Ukey2MessageSchema, {
        messageType: 2,
        messageData: fromBinary(Ukey2MessageSchema, envelopeOf({ publicKey })).messageData,
      }),
    );
    await expect(acceptServerInit(handshake, mistyped)).rejects.toThrow(/message type 2, not 3/);
    // And the happy path still works, so the refusals above are not rejecting everything.
    await expect(acceptServerInit(handshake, envelopeOf({ publicKey }))).resolves.toBeDefined();
  });
});

describe("verification codes", () => {
  const keyFor = (n: number): Uint8Array => {
    const key = new Uint8Array(32);
    new DataView(key.buffer).setUint32(0, n);
    return key;
  };

  test("the numeric code reproduces Google's rounding, quirks included", () => {
    // Not a digit reversal. Google divides and ROUNDS, so digits carry. These are the values its own
    // expression produces, and matching them is the requirement.
    expect(numericVerificationCode(keyFor(123))).toBe("321");
    expect(numericVerificationCode(keyFor(567))).toBe("776");
    expect(numericVerificationCode(keyFor(999))).toBe("900");
    expect(numericVerificationCode(keyFor(45))).toBe("550");
    expect(numericVerificationCode(keyFor(950))).toBe("050");
    // Always three characters, for every possible input.
    for (let n = 0; n < 1000; n++) expect(numericVerificationCode(keyFor(n))).toHaveLength(3);
  });

  test("the emoji code selects by modulo over the 305-entry table", () => {
    expect(PAIRING_EMOJI).toHaveLength(305);
    expect(new Set(PAIRING_EMOJI).size).toBe(304); // the duplicate is Google's and must stay
    // 121 is the index a live pairing capture resolved to, having fetched exactly that emoji's SVG.
    expect(emojiVerificationCode(keyFor(121))).toBe(PAIRING_EMOJI[121]);
    expect(emojiVerificationCode(keyFor(121 + 305))).toBe(PAIRING_EMOJI[121]);
  });

  test("a revision patches the table rather than replacing it", () => {
    const base = pairingEmojiTable(0);
    const next = pairingEmojiTable(1);
    expect(base).toHaveLength(305);
    // Revision 1 adds 14 and removes 10, over a table whose 305 entries include one duplicate — so the
    // Set collapses to 304 before the patch applies.
    expect(next).toHaveLength(304 + 14 - 10);
    expect(next).not.toContain("\u{1F4BB}"); // removed by revision 1
    expect(next).toContain("\u{1F432}"); // added by revision 1
  });

  test("revision 2 patches revision 1's table, not the base", () => {
    const one = pairingEmojiTable(1);
    const two = pairingEmojiTable(2);
    // Deletes 44 of revision 1's entries and appends 43 new ones.
    expect(two).toHaveLength(308 - 44 + 43);
    expect(new Set(two).size).toBe(307);
    expect(two).not.toContain("\u{1F618}"); // first of the 44 removed by revision 2
    expect(two).not.toContain("\u{1F319}"); // last of them
    expect(two).not.toContain("\u{1F4BB}"); // revision 1's removals stay removed
    expect(two).toContain("\u{1F432}"); // revision 1's additions stay
    // The survivors keep their order and the additions follow them, in Google's order.
    const survivors = one.filter((entry) => two.includes(entry));
    expect(survivors).toHaveLength(308 - 44);
    expect(two.slice(0, survivors.length)).toEqual(survivors);
    expect(two[survivors.length]).toBe("\u{1FA89}");
    expect(two[306]).toBe("\u{1F9FC}");
    // Selection is the same modulo, over this revision's own length.
    expect(emojiVerificationCode(keyFor(306), 2)).toBe("\u{1F9FC}");
    expect(emojiVerificationCode(keyFor(306 + 307), 2)).toBe("\u{1F9FC}");
    expect(emojiVerificationCode(keyFor(0xffffffff), 2)).toBe(two[0xffffffff % 307]);
    // Building revision 2 leaves the lower revisions as they were.
    expect(pairingEmojiTable(1)).toEqual(one);
    expect(pairingEmojiTable(0)).toBe(PAIRING_EMOJI);
  });

  test("an unknown revision refuses rather than guessing", () => {
    expect(() => pairingEmojiTable(3)).toThrow(VerificationError);
    expect(() => emojiVerificationCode(keyFor(1), 3)).toThrow(VerificationError);
    expect(() => pairingEmojiTable(-1)).toThrow(VerificationError);
  });

  test("a short auth key is refused", () => {
    expect(() => verificationNumber(new Uint8Array(3))).toThrow(VerificationError);
  });
});

/** Recover the public half from a handshake's private key by re-deriving it from the finished message. */
async function publicKeyOf(handshake: { clientFinished: Uint8Array }): Promise<CryptoKey> {
  const finished = fromBinary(
    Ukey2ClientFinishedSchema,
    fromBinary(Ukey2MessageSchema, handshake.clientFinished).messageData,
  );
  const generic = fromBinary(GenericPublicKeySchema, finished.publicKey);
  const point = generic.ecP256PublicKey!;
  const strip = (b: Uint8Array) => (b.length === 33 ? b.subarray(1) : b);
  return subtle.importKey(
    "jwk",
    {
      kty: "EC",
      crv: "P-256",
      x: Buffer.from(strip(point.x)).toString("base64url"),
      y: Buffer.from(strip(point.y)).toString("base64url"),
    },
    { name: "ECDH", namedCurve: "P-256" },
    true,
    [],
  );
}

/** The pieces a peer would send, so a test can vary one field at a time. */
async function peerParts(handshake: { clientInit: Uint8Array }) {
  const { create, toBinary } = await import("@bufbuild/protobuf");
  const { EcP256PublicKeySchema, GenericPublicKeySchema: GK } = await import(
    "../src/protocol/gen/ukey2_pb.js"
  );
  const pair = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const jwk = await subtle.exportKey("jwk", pair.publicKey);
  const withZero = (s: string) => {
    const raw = new Uint8Array(Buffer.from(s, "base64url"));
    const out = new Uint8Array(raw.length + 1);
    out.set(raw, 1);
    return out;
  };
  const publicKey = toBinary(
    GK,
    create(GK, {
      type: 1,
      ecP256PublicKey: create(EcP256PublicKeySchema, { x: withZero(jwk.x!), y: withZero(jwk.y!) }),
    }),
  );
  return {
    pair,
    publicKey,
    serverInit: {
      version: 1,
      random: globalThis.crypto.getRandomValues(new Uint8Array(32)),
      handshakeCipher: 100,
      publicKey,
    },
  };
}

/**
 * A peer that completes the exchange independently, deriving from ITS private key and this client's
 * public one. Agreement then means both halves computed the same secret from opposite directions.
 */
async function simulatePeer(handshake: { clientInit: Uint8Array; clientFinished: Uint8Array }) {
  const { create, toBinary } = await import("@bufbuild/protobuf");
  const { Ukey2ServerInitSchema } = await import("../src/protocol/gen/ukey2_pb.js");
  const { pair, serverInit } = await peerParts(handshake);
  const envelope = toBinary(
    Ukey2MessageSchema,
    create(Ukey2MessageSchema, {
      messageType: 3,
      messageData: toBinary(Ukey2ServerInitSchema, create(Ukey2ServerInitSchema, serverInit)),
    }),
  );
  const raw = await subtle.deriveBits(
    { name: "ECDH", public: await publicKeyOf(handshake) },
    pair.privateKey,
    256,
  );
  const shared = new Uint8Array(await subtle.digest("SHA-256", new Uint8Array(raw)));
  const transcript = new Uint8Array(handshake.clientInit.length + envelope.length);
  transcript.set(handshake.clientInit, 0);
  transcript.set(envelope, handshake.clientInit.length);
  return {
    envelope,
    secrets: {
      authKey: await hkdfSha256(shared, utf8("UKEY2 v1 auth"), transcript),
      nextKey: await hkdfSha256(shared, utf8("UKEY2 v1 next"), transcript),
    },
  };
}
