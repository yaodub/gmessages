// Verifies, offline: no account, no network, no filesystem. Every key here is
// generated in-process and thrown away.
//
// The suite's spine is a round trip: raw bytes → each at-rest encoding → back to the same bytes.
// That is the only assertion that can catch a mis-decode, because a wrong 32-byte scalar is
// indistinguishable from a right one everywhere downstream — it signs, it verifies against its own
// public key, and only Google's relay knows it is the wrong key. The rejection arms carry the other
// half of the entry's claim: what cannot be read is named, and what is named never contains the key.

import { generateKeyPairSync, type KeyObject } from "node:crypto";
import { p256 } from "@noble/curves/nist.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { describe, expect, test } from "vitest";
import {
  decodeRefreshKey,
  readRefreshKey,
  refreshKeyFingerprint,
  RefreshKeyError,
  resolveRefreshKeyReadings,
  type RefreshKeyEncoding,
} from "../src/crypto/keys.js";

interface Sample {
  readonly raw: Uint8Array;
  readonly node: KeyObject;
  readonly jwk: { kty: string; crv: string; d: string; x: string; y: string };
}

function generate(curve = "prime256v1"): Sample {
  const { privateKey } = generateKeyPairSync("ec", { namedCurve: curve });
  const jwk = privateKey.export({ format: "jwk" }) as Sample["jwk"];
  return { raw: new Uint8Array(Buffer.from(jwk.d, "base64url")), node: privateKey, jwk };
}

/** A key whose standard base64 uses `+` or `/`, so the two alphabets genuinely differ on it. */
function generateWithAlphabetSplit(): Sample {
  for (let i = 0; i < 200; i += 1) {
    const sample = generate();
    if (/[+/]/.test(Buffer.from(sample.raw).toString("base64"))) return sample;
  }
  throw new Error("no key with a +/ in its base64 after 200 tries");
}

const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString("hex");
const b64 = (bytes: Uint8Array): string => Buffer.from(bytes).toString("base64");
const b64url = (bytes: Uint8Array): string => Buffer.from(bytes).toString("base64url");

/** Every at-rest form of one key, labelled with the encoding `readRefreshKey` must report. */
function encodings(sample: Sample): ReadonlyArray<{ encoding: RefreshKeyEncoding; label: string; text: string }> {
  const { raw, node, jwk } = sample;
  return [
    { encoding: "hex", label: "hex, lower case", text: hex(raw) },
    { encoding: "hex", label: "hex, upper case", text: hex(raw).toUpperCase() },
    { encoding: "base64", label: "base64, padded", text: b64(raw) },
    { encoding: "base64", label: "base64, unpadded", text: b64(raw).replace(/=+$/, "") },
    { encoding: "base64url", label: "base64url, padded", text: `${b64url(raw)}=` },
    { encoding: "base64url", label: "base64url, unpadded", text: b64url(raw) },
    { encoding: "jwk", label: "jwk with the public point", text: JSON.stringify(jwk) },
    {
      encoding: "jwk",
      label: "jwk, private component only",
      text: JSON.stringify({ kty: "EC", crv: "P-256", d: jwk.d }),
    },
    { encoding: "pkcs8-pem", label: "pkcs8 pem", text: node.export({ format: "pem", type: "pkcs8" }) as string },
    { encoding: "sec1-pem", label: "sec1 pem", text: node.export({ format: "pem", type: "sec1" }) as string },
    {
      encoding: "pkcs8-der-base64",
      label: "pkcs8 der, base64",
      text: b64(new Uint8Array(node.export({ format: "der", type: "pkcs8" }))),
    },
    {
      encoding: "sec1-der-base64",
      label: "sec1 der, base64",
      text: b64(new Uint8Array(node.export({ format: "der", type: "sec1" }))),
    },
  ];
}

/** Nothing derived from key material may appear in an error. Windows, not equality: a fragment leaks too. */
function assertNoLeak(message: string, sample: Sample): void {
  const material = [hex(sample.raw), b64(sample.raw), b64url(sample.raw), sample.jwk.d];
  for (const secret of material) {
    for (let i = 0; i + 12 <= secret.length; i += 1) {
      expect(message).not.toContain(secret.slice(i, i + 12));
    }
  }
}

function expectRefreshKeyError(run: () => unknown): RefreshKeyError {
  try {
    run();
  } catch (error) {
    if (error instanceof RefreshKeyError) return error;
    throw error;
  }
  throw new Error("expected a RefreshKeyError, and nothing was thrown");
}

describe("the round trip: every accepted form returns the same 32 bytes", () => {
  const sample = generateWithAlphabetSplit();

  for (const form of encodings(sample)) {
    test(`${form.label} decodes to the key it was made from`, () => {
      const reading = readRefreshKey(form.text);
      expect(Array.from(reading.privateKey)).toEqual(Array.from(sample.raw));
      expect(reading.encoding).toBe(form.encoding);
      expect(reading.privateKey).toHaveLength(32);
    });
  }

  test("an openssl-generated key is accepted, EC PARAMETERS block and all", () => {
    // `openssl ecparam -name prime256v1 -genkey` is the canonical recipe and writes an EC PARAMETERS
    // block BEFORE the key. Dispatching on the first `-----BEGIN` label refused it as "not a private
    // key this reads", while `node:crypto` parses the same text without complaint.
    const sec1 = sample.node.export({ format: "pem", type: "sec1" }) as string;
    const openssl = `-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n${sec1}`;

    const reading = readRefreshKey(openssl);
    expect(Array.from(reading.privateKey)).toEqual(Array.from(sample.raw));
    expect(reading.encoding).toBe("sec1-pem");
  });

  test("a file with no private-key block says which blocks it did find", () => {
    const params = "-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n";
    const error = expectRefreshKeyError(() => decodeRefreshKey(params));
    expect(error.message).toContain("EC PARAMETERS");
  });

  test("surrounding whitespace is tolerated in every form", () => {
    for (const form of encodings(sample)) {
      expect(Array.from(decodeRefreshKey(`\n  ${form.text.trim()}  \n`))).toEqual(Array.from(sample.raw));
    }
  });

  test("eight independently generated keys survive every form", () => {
    for (let i = 0; i < 8; i += 1) {
      const other = generate();
      for (const form of encodings(other)) {
        expect(Array.from(decodeRefreshKey(form.text))).toEqual(Array.from(other.raw));
      }
    }
  });

  test("the decoded bytes are the same SCALAR, not merely 32 well-formed bytes", () => {
    // The claim this module exists to support. A decode can produce a valid-looking key that is a
    // different scalar; the only way to tell is to sign with the decoded key and verify under the
    // ORIGINAL public key. Signing is done directly here so the check stays inside this layer.
    const pem = sample.node.export({ format: "pem", type: "pkcs8" }) as string;
    const digest = sha256(new TextEncoder().encode("req-1:1700000000000000"));
    const signature = p256.sign(digest, decodeRefreshKey(pem), { prehash: false, format: "der" });
    expect(
      p256.verify(signature, digest, p256.getPublicKey(sample.raw), { prehash: false, format: "der" }),
    ).toBe(true);
  });
});

describe("what is refused, and how it says so", () => {
  test("an empty key is its own kind, not an unrecognised encoding", () => {
    expect(expectRefreshKeyError(() => decodeRefreshKey("")).kind).toBe("empty");
    expect(expectRefreshKeyError(() => decodeRefreshKey("   \n ")).kind).toBe("empty");
  });

  test("the placeholder every fixture carries today is refused, and names its candidates", () => {
    // `"refresh-key"` is what test/adapter.test.ts and test/session.test.ts store. Before this
    // module it flowed to `signRegisterRefresh` and would have died there, or worse, not died.
    const error = expectRefreshKeyError(() => decodeRefreshKey("refresh-key"));
    expect(error.kind).toBe("unrecognised");
    expect(error.shape).toContain("11 chars");
    expect(error.message).toContain("hex:");
    expect(error.message).toContain("base64");
  });

  test("a 63-character hex string is refused and the length is reported", () => {
    const error = expectRefreshKeyError(() => decodeRefreshKey(hex(generate().raw).slice(0, 63)));
    expect(error.kind).toBe("unrecognised");
    expect(error.message).toContain("hex: needs 64 chars, saw 63");
  });

  test("a 48-byte base64 blob is refused rather than truncated to 32", () => {
    const blob = b64(new Uint8Array(48).fill(9));
    const error = expectRefreshKeyError(() => decodeRefreshKey(blob));
    expect(error.kind).toBe("unrecognised");
    expect(error.message).toContain("decoded 48 bytes, need 32");
  });

  test("non-canonical base64 is refused: unused trailing bits would decode to a plausible key", () => {
    const sample = generate();
    const canonical = b64(sample.raw);
    let mutated: string | null = null;
    for (const char of "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/") {
      const candidate = `${canonical.slice(0, 42)}${char}=`;
      if (candidate !== canonical && Buffer.from(candidate, "base64").toString("base64") !== candidate) {
        mutated = candidate;
        break;
      }
    }
    expect(mutated).not.toBeNull();
    const error = expectRefreshKeyError(() => decodeRefreshKey(mutated!));
    expect(error.kind).toBe("unrecognised");
    expect(error.message).toContain("not canonical base64");
  });

  test("a mixed-alphabet string belongs to neither base64 reading", () => {
    const error = expectRefreshKeyError(() => decodeRefreshKey(`${"A".repeat(41)}+-_/`));
    expect(error.kind).toBe("unrecognised");
    expect(error.message).toContain("not canonical base64");
    expect(error.message).toContain("not canonical base64url");
  });

  test("32 zero bytes are 32 bytes and are not a key", () => {
    const error = expectRefreshKeyError(() => decodeRefreshKey("00".repeat(32)));
    expect(error.kind).toBe("invalid-scalar");
    expect(error.message).toContain("hex");
  });

  test("the curve order itself is out of range, and reported as such", () => {
    const order = "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551";
    expect(expectRefreshKeyError(() => decodeRefreshKey(order)).kind).toBe("invalid-scalar");
  });

  test("a P-384 JWK is a wrong-curve error, not an unrecognised string", () => {
    const other = generate("secp384r1");
    const error = expectRefreshKeyError(() => decodeRefreshKey(JSON.stringify(other.jwk)));
    expect(error.kind).toBe("unsupported-curve");
    expect(error.message).toContain("P-384");
    assertNoLeak(error.message, other);
  });

  test("a P-384 PKCS#8 PEM is caught by the same arm", () => {
    const other = generate("secp384r1");
    const pem = other.node.export({ format: "pem", type: "pkcs8" }) as string;
    const error = expectRefreshKeyError(() => decodeRefreshKey(pem));
    expect(error.kind).toBe("unsupported-curve");
    expect(error.message).toContain("P-384");
  });

  test("an encrypted PEM says it is encrypted rather than failing obscurely", () => {
    const sample = generate();
    const pem = sample.node.export({
      format: "pem",
      type: "pkcs8",
      cipher: "aes-256-cbc",
      passphrase: "not-the-operator's",
    }) as string;
    const error = expectRefreshKeyError(() => decodeRefreshKey(pem));
    expect(error.kind).toBe("unrecognised");
    expect(error.message).toContain("encrypted");
    expect(error.shape).toContain('PEM "ENCRYPTED PRIVATE KEY"');
  });

  test("a JWK whose d is the wrong length is refused, not truncated to 32", () => {
    // The one path that reaches the length gate with something other than 32 bytes: the base64
    // readings check the length before they get there, so without this a truncating decode would
    // pass the whole suite. Found by mutation 1 surviving.
    const wide = b64url(new Uint8Array(48).fill(5));
    const error = expectRefreshKeyError(() => decodeRefreshKey(JSON.stringify({ kty: "EC", crv: "P-256", d: wide })));
    expect(error.kind).toBe("unrecognised");
    expect(error.message).toContain("jwk: decoded 48 bytes, need 32");
  });

  test("a JWK whose d disagrees with its x/y is refused", () => {
    const sample = generate();
    const other = generate();
    const error = expectRefreshKeyError(() =>
      decodeRefreshKey(JSON.stringify({ ...sample.jwk, d: other.jwk.d })),
    );
    expect(error.kind).toBe("unrecognised");
    expect(error.message).toContain("jwk:");
  });

  test("a JWK for a symmetric key is refused by kty, and its k never appears", () => {
    const error = expectRefreshKeyError(() =>
      decodeRefreshKey(JSON.stringify({ kty: "oct", k: b64url(new Uint8Array(32).fill(3)) })),
    );
    expect(error.kind).toBe("unrecognised");
    expect(error.message).toContain('not "EC"');
    expect(error.message).not.toContain(b64url(new Uint8Array(32).fill(3)));
  });

  test("a string that starts as JSON and is not JSON says so without quoting itself", () => {
    const error = expectRefreshKeyError(() => decodeRefreshKey('{"kty":"EC","d":'));
    expect(error.kind).toBe("unrecognised");
    expect(error.message).toContain("does not parse");
    expect(error.message).not.toContain('"kty"');
  });
});

describe("errors carry shape, never the key", () => {
  test("no rejection message contains key material in any encoding", () => {
    const sample = generate();
    const rejected = [
      hex(sample.raw).slice(0, 63),
      `${b64(sample.raw).slice(0, 43)}`.slice(0, 42),
      sample.jwk.d.slice(0, 20),
      JSON.stringify({ kty: "oct", k: sample.jwk.d }),
      `${b64(sample.raw)}extra`,
    ];
    for (const input of rejected) {
      const error = expectRefreshKeyError(() => decodeRefreshKey(input));
      expect(error.message).not.toContain(input);
      assertNoLeak(error.message, sample);
    }
  });

  test("shape is length plus alphabet class, and nothing else", () => {
    const sample = generate();
    expect(expectRefreshKeyError(() => decodeRefreshKey(hex(sample.raw).slice(0, 63)).toString()).shape).toBe(
      "63 chars, hex alphabet",
    );
    expect(expectRefreshKeyError(() => decodeRefreshKey("refresh-key")).shape).toBe(
      "11 chars, base64url alphabet",
    );
    expect(expectRefreshKeyError(() => decodeRefreshKey("not a key at all!")).shape).toBe(
      "17 chars, no recognised alphabet",
    );
  });
});

describe("the ambiguity guard", () => {
  const first = generate();
  const second = generate();

  test("two readings of the same key agree, and one is returned", () => {
    const resolved = resolveRefreshKeyReadings([
      { encoding: "base64", privateKey: first.raw },
      { encoding: "base64url", privateKey: first.raw },
    ]);
    expect(Array.from(resolved.privateKey)).toEqual(Array.from(first.raw));
    expect(resolved.encoding).toBe("base64");
  });

  test("two readings of DIFFERENT keys throw rather than picking one", () => {
    const error = expectRefreshKeyError(() =>
      resolveRefreshKeyReadings([
        { encoding: "hex", privateKey: first.raw },
        { encoding: "base64", privateKey: second.raw },
      ]),
    );
    expect(error.kind).toBe("ambiguous");
    expect(error.message).toContain("hex → ");
    expect(error.message).toContain("base64 → ");
    // Named by fingerprint, so the disagreement is diagnosable and neither key is in the log.
    expect(error.message).toContain(refreshKeyFingerprint(first.raw));
    expect(error.message).toContain(refreshKeyFingerprint(second.raw));
    assertNoLeak(error.message, first);
    assertNoLeak(error.message, second);
  });

  test("no readings at all is the unrecognised arm, not the ambiguous one", () => {
    expect(expectRefreshKeyError(() => resolveRefreshKeyReadings([])).kind).toBe("unrecognised");
  });

  test("the shipped forms cannot reach the ambiguous arm", () => {
    // The entry's claim as a check: over generated keys, every accepted form resolves to exactly
    // one reading. If a ninth encoding ever overlaps an existing one, this fails before the
    // operator's session does.
    for (let i = 0; i < 12; i += 1) {
      const sample = generate();
      for (const form of encodings(sample)) {
        expect(() => readRefreshKey(form.text)).not.toThrow();
      }
    }
  });

  test("a 64-character hex key is read as hex, never as the 48 bytes base64 would give", () => {
    const sample = generate();
    const text = hex(sample.raw);
    expect(Buffer.from(text, "base64")).toHaveLength(48); // the collision that never becomes ambiguity
    expect(readRefreshKey(text).encoding).toBe("hex");
  });
});

describe("the fingerprint", () => {
  test("is 8 hex characters, stable, and derived from the public key", () => {
    const sample = generate();
    const fingerprint = refreshKeyFingerprint(sample.raw);
    expect(fingerprint).toMatch(/^[0-9a-f]{8}$/);
    expect(refreshKeyFingerprint(sample.raw)).toBe(fingerprint);
    expect(fingerprint).toBe(
      Buffer.from(sha256(p256.getPublicKey(sample.raw))).toString("hex").slice(0, 8),
    );
  });

  test("separates two keys and contains neither", () => {
    const a = generate();
    const b = generate();
    expect(refreshKeyFingerprint(a.raw)).not.toBe(refreshKeyFingerprint(b.raw));
    assertNoLeak(refreshKeyFingerprint(a.raw), a);
  });
});
