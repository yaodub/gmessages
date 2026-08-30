// Upload and download attachments. Both directions hit one URL, which the live config response supplies
// rather than the bundle, so it is injected as config rather than hard-coded here.

import { GmessagesError } from "../errors.js";
import {
  DeviceSchema,
  MediaInfoSchema,
  StartMediaUploadRequestSchema,
  UploadMediaResponseSchema,
  DownloadAttachmentRequestSchema,
  type AuthHeader,
} from "../measured/gen/measured_pb.js";
import { create, toBinary, fromBinary } from "@bufbuild/protobuf";
import { encryptMedia, decryptMedia, generateMediaKey, MEDIA_KEY_LENGTH } from "../crypto/media.js";

/** An upload or download failure; the message carries a bounded snippet of what the server said. */
export class MediaError extends GmessagesError {
  constructor(message: string, public readonly status?: number) {
    super(message);
    this.name = "MediaError";
  }
}

/**
 * How many bytes of an unparseable response get hex-rendered into the error.
 *
 * Enough to tell an HTML error page from JSON from a protobuf with an unexpected field, which is the whole
 * diagnostic question. The cap matters because the responder is not always Google: an upstream proxy can
 * answer with a megabyte of HTML, and hex doubles whatever it is handed.
 */
const ERROR_HEX_PREFIX_BYTES = 64;

/** How much of an error body is worth carrying into the message. */
const ERROR_TEXT_LIMIT = 200;

/**
 * At most `limit` bytes of a response body, decoded as UTF-8, with the remainder cancelled.
 *
 * Byte-capped rather than character-capped, because the cap exists to bound memory and a decoded length
 * cannot be known before reading. A multi-byte sequence straddling the cut decodes to a replacement
 * character, which is fine in a diagnostic string and is why nothing parses the result. Cancelling the rest
 * also releases the connection instead of leaving it parked until GC.
 */
async function readCapped(res: Response, limit: number): Promise<string> {
  const reader = res.body?.getReader();
  if (!reader) return "";
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (total < limit) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
      total += value.length;
    }
  } finally {
    void reader.cancel().catch(() => {});
  }
  const buf = new Uint8Array(total);
  let at = 0;
  for (const chunk of chunks) {
    buf.set(chunk, at);
    at += chunk.length;
  }
  return new TextDecoder().decode(buf.subarray(0, limit));
}

/**
 * A failure message that includes what the server said.
 *
 * A bare "HTTP 400" from an upload is close to useless: the request has four headers, a body, and a URL
 * handed over by a previous request, and the status alone does not say which one it disliked. Google returns
 * a plain-text reason here, so it is worth carrying.
 *
 * Read through the stream with a cap rather than `res.text()` and a slice. The responder is not always
 * Google, and buffering a proxy's megabyte of HTML in order to keep 200 characters of it is exactly the
 * payload discovery this is meant to avoid.
 */
async function describeFailure(label: string, res: Response): Promise<MediaError> {
  let detail = "";
  try {
    detail = (await readCapped(res, ERROR_TEXT_LIMIT)).trim();
  } catch {
    // A body that cannot be read is not worth failing differently over.
  }
  return new MediaError(`${label} returned HTTP ${res.status}${detail ? `: ${detail}` : ""}`, res.status);
}

/** The upload type the attachment path uses. Written as 1; anything else means 0 (spec). */
const ATTACHMENT_UPLOAD_TYPE = 1;

/**
 * Base64 if the text really is base64, otherwise its UTF-8 bytes.
 *
 * The round trip is the test. Node's base64 decoder is lenient to the point of uselessness for validation,
 * so comparing a re-encode against the input is the only way to tell a base64 payload from a plain one.
 */
function decodeResponseBody(raw: Uint8Array): Uint8Array {
  const text = Buffer.from(raw).toString("ascii").trim();
  const decoded = Buffer.from(text, "base64");
  const strip = (v: string): string => v.replace(/=+$/, "");
  if (decoded.length > 0 && strip(decoded.toString("base64")) === strip(text)) return new Uint8Array(decoded);
  return raw;
}

/** Standard base64 WITH padding, not base64url. The bundle uses alphabet 0 (`+/=`) for both flows. */
const toStandardBase64 = (bytes: Uint8Array): string => Buffer.from(bytes).toString("base64");

/** What `uploadMedia`/`downloadMedia` need. `client.media` is one of these, or null when no media URL was set. */
export interface MediaDeps {
  /** The `.../upload` endpoint. Same url for both directions. */
  readonly mediaUrl: string;
  /** Built per call, like every other authenticated request: the Tachyon token is refreshed underneath. */
  readonly auth: () => Promise<AuthHeader>;
  /** Read per call from the store, so a session re-imported mid-run is picked up. */
  readonly device: () => { readonly userId: string; readonly sourceId: string; readonly network: string } | undefined;
  /** Required, no global default — media auth rides in these requests, same trust boundary as `connect`'s. */
  readonly fetchImpl: typeof fetch;
}

/** What an upload hands back: everything a media send (`buildMediaSendPlaintext`) needs. */
export interface UploadedMedia {
  readonly mediaId: string;
  /** The key the RECIPIENT needs. It travels in the message, not with the bytes. */
  readonly key: Uint8Array;
  readonly sizeBytes: bigint;
}

/**
 * Encrypt, then upload in two phases, and return the handle a send needs.
 *
 * Phase 1 posts base64 of a binary `StartMediaUploadRequest` as the BODY, with the size and type as
 * `X-Goog-Upload-Header-*`. It carries no cookies and no Authorization header — the auth rides inside that
 * base64 metadata, which is why the request looks unauthenticated and is not.
 *
 * Phase 2 posts the ciphertext to the url phase 1 hands back. `Content-Length` is the ENCRYPTED length,
 * since that is what is actually transferred, while `Content-Type` stays the ORIGINAL mime so the recipient
 * learns what the plaintext is.
 */
export async function uploadMedia(
  deps: MediaDeps,
  plaintext: Uint8Array,
  mimeType: string,
): Promise<UploadedMedia> {
  if (plaintext.length === 0) throw new MediaError("nothing to upload");
  if (mimeType === "") throw new MediaError("a mime type is required; the recipient has no other clue");

  const device = deps.device();
  if (device === undefined) {
    throw new MediaError("the session carries no device identity, which the upload handshake requires");
  }

  const key = generateMediaKey();
  const ciphertext = await encryptMedia(key, plaintext);

  const start = create(StartMediaUploadRequestSchema, {
    uploadType: ATTACHMENT_UPLOAD_TYPE,
    header: await deps.auth(),
    // `userId` is a decimal string in the session file; field 1 is a varint on the wire (see the schema).
    device: create(DeviceSchema, {
      type: Number(device.userId),
      sourceId: device.sourceId,
      network: device.network,
    }),
  });

  const startRes = await deps.fetchImpl(deps.mediaUrl, {
    method: "POST",
    headers: {
      "X-Goog-Upload-Protocol": "resumable",
      "X-Goog-Upload-Command": "start",
      "X-Goog-Upload-Header-Content-Length": String(ciphertext.length),
      "X-Goog-Upload-Header-Content-Type": mimeType.toLowerCase(),
    },
    body: toStandardBase64(toBinary(StartMediaUploadRequestSchema, start)),
  });
  if (!startRes.ok) throw await describeFailure("upload start", startRes);

  const uploadUrl = startRes.headers.get("X-Goog-Upload-URL");
  // Phase 1 answers in headers; its body is never read. An unread body keeps its connection out of the
  // pool until GC, so leaving it open leaks a socket per upload. Cancelled here rather than in either
  // branch below so both exits are covered, matching the three other call sites in this package.
  void startRes.body?.cancel().catch(() => {});
  if (!uploadUrl) {
    // Without this header there is nowhere to send the bytes, and continuing would post them at the start
    // endpoint, which is a different request entirely.
    throw new MediaError("upload start returned no X-Goog-Upload-URL");
  }

  const finishRes = await deps.fetchImpl(uploadUrl, {
    method: "POST",
    headers: {
      // Exactly this string, comma and single space, for the final chunk (spec).
      "X-Goog-Upload-Command": "upload, finalize",
      "X-Goog-Upload-Offset": "0",
      "X-Goog-Upload-Header-Content-Length": String(ciphertext.length),
      "X-Goog-Upload-Header-Content-Type": mimeType.toLowerCase(),
    },
    body: ciphertext,
  });
  if (!finishRes.ok) throw await describeFailure("upload finalize", finishRes);

  // The response is TEXT, base64 of a binary protobuf (spec). The client decodes it unconditionally
  // and falls back to UTF-8 bytes only when the decode THROWS — which in Node it never does:
  // `Buffer.from(x, "base64")` silently drops anything invalid and returns garbage. So an earlier form of
  // this had a dead catch and handed a mangled buffer to the parser, which failed with "illegal tag: field
  // no 0" and said nothing about why. Validate by round-trip instead, and fall back deliberately.
  // Read BYTES, not text. The client reads `responseText`, which works for it because the payload happens
  // to be ASCII-safe, but decoding binary through UTF-8 corrupts any byte over 0x7f and there is no reason
  // to inherit that. `decodeResponseBody` still handles the base64 case the spec describes.
  const raw = new Uint8Array(await finishRes.arrayBuffer());
  if (raw.length === 0) throw new MediaError("upload finalize returned an empty body");
  const decoded = decodeResponseBody(raw);
  let mediaId: string;
  try {
    mediaId = fromBinary(UploadMediaResponseSchema, decoded).media?.mediaId ?? "";
  } catch (cause) {
    // The bytes, not just the failure: a response that does not parse is a protocol question, and the first
    // few bytes usually answer it (an HTML error page, JSON, or a protobuf with an unexpected field). Only
    // the prefix is rendered and the true length is reported beside it, so the message stays readable when
    // the thing that answered was not Google.
    const shown = Math.min(decoded.length, ERROR_HEX_PREFIX_BYTES);
    const prefix = Buffer.from(decoded.subarray(0, shown)).toString("hex");
    throw new MediaError(
      `upload response did not parse as UploadMediaResponse ` +
        `(${decoded.length} bytes, first ${shown}: ${prefix}${decoded.length > shown ? "…" : ""}): ` +
        `${(cause as Error).message}`,
    );
  }
  if (mediaId === "") throw new MediaError("upload response carried no media id");

  return { mediaId, key, sizeBytes: BigInt(plaintext.length) };
}

/**
 * Fetch an attachment and decrypt it.
 *
 * The request rides ENTIRELY in a header: base64 of a binary `DownloadAttachmentRequest` in
 * `X-Goog-Download-Metadata`, on a GET with no body. The mime type comes back on the response rather than
 * from the request.
 *
 * A 32-byte key means the bytes are encrypted, and NO key — `undefined` or zero-length — means they are
 * not, because encryption is flag-gated in the client (spec) and an unencrypted upload mints no key at
 * all, so a caller holding no key is a normal case rather than an error. A non-empty key of any other
 * length is neither: it is a malformed key, and it is refused rather than passed off as plaintext.
 *
 * That last case is where this deliberately differs from Google's own download gate (`$yc`), which
 * passes ANY non-32-byte key through untouched as if the bytes were plaintext. Here a caller has stated
 * a key explicitly, so a wrong-length one is a bug worth reporting rather than a flag to read as "not
 * encrypted". (A fail-open model of Google's gate used to live in crypto/media.ts; deleted.)
 */
export async function downloadMedia(
  deps: MediaDeps,
  mediaId: string,
  key?: Uint8Array,
): Promise<{ readonly bytes: Uint8Array; readonly mimeType: string }> {
  if (mediaId === "") throw new MediaError("no media id");

  const request = create(DownloadAttachmentRequestSchema, {
    info: create(MediaInfoSchema, { mediaId, mediaType: 1 }),
    header: await deps.auth(),
  });

  const res = await deps.fetchImpl(deps.mediaUrl, {
    method: "GET",
    headers: {
      "X-Goog-Download-Metadata": toStandardBase64(toBinary(DownloadAttachmentRequestSchema, request)),
    },
  });
  if (!res.ok) throw await describeFailure("download", res);

  const mimeType = res.headers.get("Content-Type") ?? "application/octet-stream";
  const body = new Uint8Array(await res.arrayBuffer());
  // An empty body is an error rather than an empty attachment; the client treats it the same way.
  if (body.length === 0) throw new MediaError("download returned an empty body");

  // Per the doc above: a 32-byte key means encrypted. NO key means plaintext — and "no key" is both
  // `undefined` AND a zero-length key, which is how an unencrypted attachment actually arrives. That
  // empty-key case used to throw, breaking the normal unencrypted download (#19). A NON-empty
  // wrong-length key is a different thing — a malformed key, not an unencrypted attachment — and is
  // still refused rather than passed through as ciphertext-shaped garbage.
  if (key === undefined || key.length === 0) return { bytes: body, mimeType };
  if (key.length !== MEDIA_KEY_LENGTH) {
    throw new MediaError(`a media key is ${MEDIA_KEY_LENGTH} bytes; got ${key.length}`);
  }
  return { bytes: await decryptMedia(key, body), mimeType };
}
