// Attachments are encrypted client-side before upload, and the key travels with the MESSAGE rather than
// with the bytes, which is what lets a recipient decrypt.
//
// Chunked AES-256-GCM: 32 KiB chunks of `nonce(12) || ciphertext || tag(16)`. The additional authenticated
// data binds each chunk to its index and to a last-chunk flag, so a chunk cannot be reordered, dropped or
// replayed from another transfer without the tag failing — with one exception the format cannot close:
// cutting a container back to its 2-byte header removes every chunk, and an empty result carries nothing
// to authenticate. See `decryptMedia`.

import { GmessagesError } from "../errors.js";

export class MediaCipherError extends GmessagesError {
  constructor(message: string) {
    super(message);
    this.name = "MediaCipherError";
  }
}

/** Nonce prepended to every chunk. A length other than 12 throws in Google's own primitive. */
export const NONCE_LENGTH = 12;
/** GCM tag appended to every chunk (WebCrypto `tagLength: 128`). */
export const TAG_LENGTH = 16;
/** Per-chunk container overhead: nonce + tag. */
export const CHUNK_OVERHEAD = NONCE_LENGTH + TAG_LENGTH; // 28
/** Encrypted chunk stride. The literal `32768` passed to `a.j(c, 32768)`. */
export const ENCRYPTED_CHUNK_SIZE = 32768;
/** Plaintext consumed per chunk = encrypted stride − overhead. */
export const PLAINTEXT_CHUNK_SIZE = ENCRYPTED_CHUNK_SIZE - CHUNK_OVERHEAD; // 32740
/**
 * Header exponent written on encrypt. Hardcoded literal `15` in `new Uint8Array([0, 15])`; the
 * bundle never derives it from the chunk size, and neither does this — deriving would be
 * correct-looking and divergent.
 */
export const HEADER_EXPONENT = 15;
/** The key `G$b` mints inline (AES-256). The decrypt gate only fires on this length. */
export const MEDIA_KEY_LENGTH = 32;

// The primitive `_.dxa` accepts these key sizes; anything else throws "unsupported AES key size".
const AES_KEY_LENGTHS: readonly number[] = [16, 32];

/** Fresh 32-byte AES-256 key (minted inline in `G$b`). */
export function generateMediaKey(): Uint8Array {
  const key = new Uint8Array(MEDIA_KEY_LENGTH);
  globalThis.crypto.getRandomValues(key);
  return key;
}

/**
 * The 5-byte AAD (`i$b`). Bytes 1..4 hold the 0-based chunk index big-endian; byte 0 is a
 * last-chunk flag, set to 1 when this chunk's end offset reaches the total length. That flag is
 * the truncation defence: without it, dropping trailing chunks leaves every remaining chunk
 * still authenticating, since the index alone stays valid.
 */
export function buildAad(chunkIndex: number, endOffset: number, totalLength: number): Uint8Array {
  // The index occupies bytes 1..4 — 32 bits. A value at or above 2^32 overflows into byte 0 and forges
  // the last-chunk flag (buildAad(2^32) writes [1,0,0,0,0], indistinguishable from the real last chunk);
  // a negative or fractional index writes nowhere. Unreachable through encrypt/decrypt, which would need
  // a ~140 PB payload to reach index 2^32, but this is exported, so the bound is enforced not assumed.
  if (!Number.isInteger(chunkIndex) || chunkIndex < 0 || chunkIndex >= 2 ** 32) {
    throw new MediaCipherError(`chunk index ${chunkIndex} does not fit the 4-byte AAD index field`);
  }
  const aad = new Uint8Array(5);
  let a = chunkIndex;
  for (let f = 4; a > 0; f--) {
    aad[f] = a % 256;
    a = Math.floor(a / 256);
  }
  if (endOffset >= totalLength) aad[0] = 1;
  return aad;
}

// @types/node v26 narrows BufferSource to Uint8Array<ArrayBuffer>; a plain Uint8Array widens to
// Uint8Array<ArrayBufferLike> and is rejected at the WebCrypto boundary. Re-view over a definite
// ArrayBuffer (no copy in the common case). Load-bearing: it reads as redundant and is not.
function bufferSource(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  return bytes.buffer instanceof ArrayBuffer
    ? new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength)
    : new Uint8Array(bytes);
}

async function importMediaKey(key: Uint8Array): Promise<CryptoKey> {
  if (!AES_KEY_LENGTHS.includes(key.length)) {
    throw new MediaCipherError(`unsupported AES key size: ${key.length}`);
  }
  return globalThis.crypto.subtle.importKey("raw", bufferSource(key), { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
}

function concat(parts: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const part of parts) total += part.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

/**
 * Encrypt to the container `[0x00, 0x0F]` then repeated `nonce(12) || ciphertext || tag(16)`
 * (`n$b` / `k$b`). An empty payload produces zero chunks — the 2-byte header alone.
 */
export async function encryptMedia(key: Uint8Array, plaintext: Uint8Array): Promise<Uint8Array> {
  const cryptoKey = await importMediaKey(key);
  const total = plaintext.length;
  const parts: Uint8Array[] = [new Uint8Array([0, HEADER_EXPONENT])];
  let index = 0;
  // Encrypt strides by the PLAINTEXT chunk size (32740); decrypt strides by the ENCRYPTED size
  // (32768). The two differ by CHUNK_OVERHEAD and must not be conflated.
  for (let offset = 0; offset < total; index++) {
    const end = Math.min(offset + PLAINTEXT_CHUNK_SIZE, total);
    const chunk = plaintext.subarray(offset, end);
    offset = end;
    const aad = buildAad(index, end, total);
    const nonce = new Uint8Array(NONCE_LENGTH);
    globalThis.crypto.getRandomValues(nonce);
    const sealed = new Uint8Array(
      await globalThis.crypto.subtle.encrypt(
        { name: "AES-GCM", iv: bufferSource(nonce), tagLength: 128, additionalData: bufferSource(aad) },
        cryptoKey,
        bufferSource(chunk),
      ),
    );
    parts.push(nonce, sealed);
  }
  return concat(parts);
}

/**
 * Decrypt a container produced by {@link encryptMedia} (`o$b` / `l$b`). Throws loudly on a bad
 * header byte, an out-of-range exponent, an unsupported key size, a short chunk, or any GCM
 * authentication failure — matching Google's primitive rather than returning a prefix.
 *
 * ONE truncation this cannot catch, and the format is why: a container cut back to its 2-byte header
 * has no chunks left, so it decrypts to zero bytes with nothing to authenticate. The AAD's last-chunk
 * flag defends every other truncation by binding a chunk to its index and to the end of the stream, but
 * with all chunks gone there is no flag to check and no length bound anywhere in the container. An empty
 * result is therefore indistinguishable from a legitimately empty attachment — Google's own format has
 * the same hole. A caller who knows the expected size should check it.
 */
export async function decryptMedia(key: Uint8Array, container: Uint8Array): Promise<Uint8Array> {
  const cryptoKey = await importMediaKey(key);
  if (container.length < 2) {
    throw new MediaCipherError("container shorter than the 2-byte header");
  }
  if (container[0] !== 0) {
    throw new MediaCipherError(`header byte 0 must be 0x00, got ${container[0]}`); // Error("wi")
  }
  const exponent = container[1];
  if (exponent === undefined) throw new MediaCipherError("missing header exponent");
  const chunkSize = 2 ** exponent;
  if (chunkSize <= CHUNK_OVERHEAD) {
    // E6b: chunk size must be > 28, so the exponent must be >= 5.
    throw new MediaCipherError(`header exponent ${exponent} yields chunk size ${chunkSize} <= ${CHUNK_OVERHEAD}`);
  }
  const body = container.subarray(2);
  const total = body.length;
  const parts: Uint8Array[] = [];
  let index = 0;
  // Stride by the ENCRYPTED chunk size read from the header, not the plaintext size.
  for (let offset = 0; offset < total; index++) {
    const end = Math.min(offset + chunkSize, total);
    const chunk = body.subarray(offset, end);
    offset = end;
    if (chunk.length < CHUNK_OVERHEAD) {
      throw new MediaCipherError(`chunk of ${chunk.length} bytes is shorter than ${CHUNK_OVERHEAD}`);
    }
    const nonce = chunk.subarray(0, NONCE_LENGTH);
    const sealed = chunk.subarray(NONCE_LENGTH);
    const aad = buildAad(index, end, total);
    let opened: Uint8Array;
    try {
      opened = new Uint8Array(
        await globalThis.crypto.subtle.decrypt(
          { name: "AES-GCM", iv: bufferSource(nonce), tagLength: 128, additionalData: bufferSource(aad) },
          cryptoKey,
          bufferSource(sealed),
        ),
      );
    } catch {
      // WebCrypto throws a bare DOMException (OperationError) when the GCM tag does not verify — a
      // reordered, truncated or corrupted chunk. Wrap it so the doc's "throws loudly" promise means a
      // MediaCipherError a caller can catch, not a host DOMException that is not a GmessagesError. The
      // cause is dropped: it carries no detail beyond the failure and keeps the message key-material-free.
      throw new MediaCipherError(`chunk ${index} failed GCM authentication`);
    }
    parts.push(opened);
  }
  return concat(parts);
}

// Google's client wraps these primitives in two FAIL-OPEN gates: an upload gate (`G$b`) that sends
// plaintext when a server flag says encryption is off, and a download gate (`F$b`) that passes bytes
// through undecrypted whenever the key is absent or not exactly 32 bytes. Both were once modelled here,
// unused by the shipped paths, and were deleted: an exported "maybe encrypt" is a misuse magnet.
// `uploadMedia` always mints a 32-byte key and encrypts; `downloadMedia` applies the download gate's
// own test (32 bytes decrypts, anything else passes through), so an attachment Google's client would
// show is one this library shows too. The two layers agree with Google at both levels on purpose: the
// primitive here takes 16 or 32 bytes like `_.dxa` (AES_KEY_LENGTHS), while the gate above it decrypts
// only on 32 like `F$b` — a 16-byte key reaches `decryptMedia` only when a caller invokes it directly.
