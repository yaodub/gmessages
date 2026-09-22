// Verifies the media-cipher claims. The truncation suite comes first because it is the
// entry's falsifier: the AAD's byte-0 last-chunk flag is what binds the chunk sequence together,
// and every other property here (round-trip, chunk arithmetic, tamper detection) passes with a
// broken flag. Drop the final chunk and decryption must fail rather than silently return a prefix.

import { describe, expect, test } from "vitest";
import {
  CHUNK_OVERHEAD,
  ENCRYPTED_CHUNK_SIZE,
  HEADER_EXPONENT,
  MEDIA_KEY_LENGTH,
  PLAINTEXT_CHUNK_SIZE,
  MediaCipherError,
  buildAad,
  decryptMedia,
  encryptMedia,
  generateMediaKey,
} from "../src/crypto/media.js";

// getRandomValues rejects requests over 65536 bytes; fill in quota-sized windows.
function randomBytes(n: number): Uint8Array {
  const out = new Uint8Array(n);
  for (let offset = 0; offset < n; offset += 65536) {
    globalThis.crypto.getRandomValues(out.subarray(offset, Math.min(offset + 65536, n)));
  }
  return out;
}

function expectedChunks(n: number): number {
  return n === 0 ? 0 : Math.ceil(n / PLAINTEXT_CHUNK_SIZE);
}

function flipByte(bytes: Uint8Array, pos: number): Uint8Array {
  const copy = bytes.slice();
  copy[pos] = (copy[pos] ?? 0) ^ 0xff;
  return copy;
}

// The nonce occupies the first 12 bytes of each chunk; ciphertext begins right after.
const NONCE_START = 12;

const KEY = generateMediaKey();

describe("truncation is detected (the entry's falsifier)", () => {
  test("dropping the final chunk fails decryption rather than returning a prefix", async () => {
    // Three chunks, so a truncated stream still leaves a full, structurally valid container.
    const plaintext = randomBytes(PLAINTEXT_CHUNK_SIZE * 2 + 1234);
    const container = await encryptMedia(KEY, plaintext);
    const chunks = expectedChunks(plaintext.length);
    expect(chunks).toBe(3);

    // All but the last chunk are exactly ENCRYPTED_CHUNK_SIZE; keep header + the first two.
    const truncated = container.subarray(0, 2 + (chunks - 1) * ENCRYPTED_CHUNK_SIZE);
    await expect(decryptMedia(KEY, truncated)).rejects.toThrow();
  });

  test("a two-chunk stream truncated to one chunk also fails", async () => {
    const plaintext = randomBytes(PLAINTEXT_CHUNK_SIZE + 1);
    const container = await encryptMedia(KEY, plaintext);
    expect(expectedChunks(plaintext.length)).toBe(2);
    const truncated = container.subarray(0, 2 + ENCRYPTED_CHUNK_SIZE);
    await expect(decryptMedia(KEY, truncated)).rejects.toThrow();
  });
});

describe("round-trip at the boundary sizes", () => {
  for (const n of [0, 1, PLAINTEXT_CHUNK_SIZE, PLAINTEXT_CHUNK_SIZE + 1, PLAINTEXT_CHUNK_SIZE * 3 + 12345]) {
    test(`${n} bytes round-trips`, async () => {
      const plaintext = randomBytes(n);
      const container = await encryptMedia(KEY, plaintext);
      const recovered = await decryptMedia(KEY, container);
      expect(recovered).toEqual(plaintext);
    });
  }
});

describe("header is exactly [0x00, 0x0F], always", () => {
  for (const n of [0, 1, PLAINTEXT_CHUNK_SIZE, PLAINTEXT_CHUNK_SIZE + 1]) {
    test(`${n}-byte payload writes [0, 15]`, async () => {
      const container = await encryptMedia(KEY, randomBytes(n));
      expect(container[0]).toBe(0);
      expect(container[1]).toBe(HEADER_EXPONENT);
      expect(HEADER_EXPONENT).toBe(15);
    });
  }
});

describe("chunk arithmetic and the ciphertext-length formula", () => {
  for (const n of [0, 1, PLAINTEXT_CHUNK_SIZE - 1, PLAINTEXT_CHUNK_SIZE, PLAINTEXT_CHUNK_SIZE + 1, PLAINTEXT_CHUNK_SIZE * 4]) {
    test(`${n} bytes -> ceil(n/32740) chunks, length 2 + chunks*28 + n`, async () => {
      const container = await encryptMedia(KEY, randomBytes(n));
      const chunks = expectedChunks(n);
      expect(container.length).toBe(2 + chunks * CHUNK_OVERHEAD + n);
      // The overhead observed in the container matches exactly the chunk count.
      expect(container.length - 2 - n).toBe(chunks * CHUNK_OVERHEAD);
    });
  }

  test("an empty payload produces zero chunks: the 2-byte header alone", async () => {
    const container = await encryptMedia(KEY, new Uint8Array(0));
    expect(container).toEqual(new Uint8Array([0, HEADER_EXPONENT]));
  });
});

describe("AAD correctness (F6b)", () => {
  test("last chunk sets byte 0 to 1; earlier chunks leave it 0", () => {
    expect(Array.from(buildAad(0, 100, 100))).toEqual([1, 0, 0, 0, 0]); // endOffset >= total
    expect(Array.from(buildAad(0, 50, 100))).toEqual([0, 0, 0, 0, 0]); // not last
    expect(Array.from(buildAad(0, 200, 100))).toEqual([1, 0, 0, 0, 0]); // overshoot still last
  });

  test("the chunk index is big-endian in bytes 1..4", () => {
    // endOffset < total keeps the flag off, isolating the index bytes.
    expect(Array.from(buildAad(0x01020304, 0, 1))).toEqual([0, 0x01, 0x02, 0x03, 0x04]);
    expect(Array.from(buildAad(258, 0, 1))).toEqual([0, 0x00, 0x00, 0x01, 0x02]);
    expect(Array.from(buildAad(1, 0, 100))).toEqual([0, 0x00, 0x00, 0x00, 0x01]);
    // and the flag composes with a non-zero index on the last chunk.
    expect(Array.from(buildAad(258, 100, 100))).toEqual([1, 0x00, 0x00, 0x01, 0x02]);
  });
});

describe("tamper detection per chunk (nonce, ciphertext, tag)", () => {
  test("flipping a nonce byte fails decryption", async () => {
    const container = await encryptMedia(KEY, randomBytes(1000));
    await expect(decryptMedia(KEY, flipByte(container, 2))).rejects.toThrow(); // first nonce byte
  });

  test("flipping a ciphertext byte fails decryption", async () => {
    const container = await encryptMedia(KEY, randomBytes(1000));
    await expect(decryptMedia(KEY, flipByte(container, 2 + NONCE_START + 10))).rejects.toThrow();
  });

  test("flipping a tag byte fails decryption", async () => {
    const container = await encryptMedia(KEY, randomBytes(1000));
    await expect(decryptMedia(KEY, flipByte(container, container.length - 1))).rejects.toThrow();
  });
});

describe("malformed containers are rejected loudly", () => {
  test("a chunk shorter than 28 bytes is rejected", async () => {
    const container = new Uint8Array([0, HEADER_EXPONENT, ...randomBytes(20)]);
    await expect(decryptMedia(KEY, container)).rejects.toBeInstanceOf(MediaCipherError);
  });

  test("a header first byte other than 0x00 throws", async () => {
    const container = new Uint8Array([1, HEADER_EXPONENT]);
    await expect(decryptMedia(KEY, container)).rejects.toBeInstanceOf(MediaCipherError);
  });

  test("a header exponent below 5 is rejected (chunk size must exceed 28)", async () => {
    await expect(decryptMedia(KEY, new Uint8Array([0, 4]))).rejects.toBeInstanceOf(MediaCipherError);
    await expect(decryptMedia(KEY, new Uint8Array([0, 5, ...randomBytes(28)]))).rejects.toThrow(); // exp 5 passes the gate, fails auth
  });

  test("an unsupported key size is rejected on both paths", async () => {
    await expect(encryptMedia(new Uint8Array(8), randomBytes(10))).rejects.toBeInstanceOf(MediaCipherError);
    await expect(decryptMedia(new Uint8Array(8), new Uint8Array([0, HEADER_EXPONENT]))).rejects.toBeInstanceOf(MediaCipherError);
  });

  test("a 16-byte key round-trips: the primitive takes AES-128 as Google's does, the gate above it does not", async () => {
    // Two layers, each matching its counterpart: the cipher accepts [16, 32]; `downloadMedia` decrypts
    // only on 32 and passes a 16-byte key's bytes through (media.test.ts). A caller who holds a 16-byte
    // key and wants it used calls this directly.
    const key = randomBytes(16);
    const plaintext = randomBytes(1000);
    expect(await decryptMedia(key, await encryptMedia(key, plaintext))).toEqual(plaintext);
  });
});

describe("key generation", () => {
  test("generateMediaKey mints 32 bytes (AES-256)", () => {
    expect(generateMediaKey().length).toBe(MEDIA_KEY_LENGTH);
  });
});

// The fail-open gates that once lived here (`encryptIfEnabled` / `decryptIfKeyed`, modelling Google's
// `azc` / `$yc`) were deleted with their suite: unused by the shipped paths and a misuse magnet
//. The shipped paths are tested where they live — `uploadMedia` always encrypts (media.test.ts) and
// `downloadMedia` applies the download gate's own test: 32 bytes decrypts, anything else passes through.
