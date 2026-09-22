//. The media flows, offline. `fetch` is a stub, so nothing leaves the process.

import { describe, expect, test } from "vitest";
import { create, toBinary } from "@bufbuild/protobuf";
import {
  AuthHeaderSchema,
  MediaInfoSchema,
  UploadMediaResponseSchema,
} from "../src/measured/gen/measured_pb.js";
import { MediaError, downloadMedia, uploadMedia } from "../src/api/media.js";
import { decryptMedia, MEDIA_KEY_LENGTH } from "../src/crypto/media.js";

const MEDIA_URL = "https://instantmessaging-pa.googleapis.com/upload";
const UPLOAD_URL = `${MEDIA_URL}/session-xyz`;

function deps(fetchImpl: typeof fetch, withDevice = true) {
  return {
    mediaUrl: MEDIA_URL,
    auth: async () => create(AuthHeaderSchema, { requestId: "r", network: "GDitto" }),
    device: () => (withDevice ? { userId: "16", sourceId: "me", network: "GDitto" } : undefined),
    fetchImpl,
  };
}

/** A relay that behaves: hands back an upload URL, then a base64 UploadMediaResponse. */
function goodRelay(captured: { phase1?: RequestInit | undefined; phase2?: RequestInit | undefined; body?: Uint8Array } = {}) {
  return (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    if (url === MEDIA_URL && (init?.method ?? "GET") === "POST") {
      captured.phase1 = init;
      return new Response("", { status: 200, headers: { "X-Goog-Upload-URL": UPLOAD_URL } });
    }
    if (url === UPLOAD_URL) {
      captured.phase2 = init;
      captured.body = new Uint8Array(init?.body as ArrayBuffer);
      const res = create(UploadMediaResponseSchema, {
        media: create(MediaInfoSchema, { mediaId: "media-123", mediaType: 1 }),
      });
      return new Response(Buffer.from(toBinary(UploadMediaResponseSchema, res)).toString("base64"), { status: 200 });
    }
    throw new Error(`unexpected ${url}`);
  }) as typeof fetch;
}

describe("upload", () => {
  test("returns the media id, and a key the bytes were actually encrypted with", async () => {
    const cap: { body?: Uint8Array } = {};
    const plaintext = new Uint8Array([1, 2, 3, 4, 5]);
    const out = await uploadMedia(deps(goodRelay(cap)), plaintext, "image/jpeg");
    expect(out.mediaId).toBe("media-123");
    expect(out.key).toHaveLength(MEDIA_KEY_LENGTH);
    expect(out.sizeBytes).toBe(5n); // the PLAINTEXT size, which is what a send reports
    // The proof that the key belongs to the bytes: decrypting what was uploaded returns the input.
    expect(await decryptMedia(out.key, cap.body!)).toEqual(plaintext);
  });

  test("what goes on the wire is CIPHERTEXT, not the file", async () => {
    const cap: { body?: Uint8Array } = {};
    const plaintext = new Uint8Array(64).fill(0xab);
    await uploadMedia(deps(goodRelay(cap)), plaintext, "image/png");
    expect(cap.body).not.toEqual(plaintext);
    expect(cap.body!.length).toBeGreaterThan(plaintext.length); // nonce + tag overhead
  });

  test("phase 1 carries the documented headers and no credentials", async () => {
    const cap: { phase1?: RequestInit } = {};
    await uploadMedia(deps(goodRelay(cap)), new Uint8Array([9]), "image/JPEG");
    const h = cap.phase1!.headers as Record<string, string>;
    expect(h["X-Goog-Upload-Protocol"]).toBe("resumable");
    expect(h["X-Goog-Upload-Command"]).toBe("start");
    expect(h["X-Goog-Upload-Header-Content-Type"]).toBe("image/jpeg"); // lowercased
    expect(h["Authorization"]).toBeUndefined(); // auth rides inside the base64 body
    expect(typeof cap.phase1!.body).toBe("string"); // base64, not binary
  });

  test("phase 2 finalizes with the exact command string", async () => {
    const cap: { phase2?: RequestInit } = {};
    await uploadMedia(deps(goodRelay(cap)), new Uint8Array([9]), "image/jpeg");
    const h = cap.phase2!.headers as Record<string, string>;
    expect(h["X-Goog-Upload-Command"]).toBe("upload, finalize"); // comma + single space
    expect(h["X-Goog-Upload-Offset"]).toBe("0");
  });

  test("a start response without an upload URL fails instead of posting to the start endpoint", async () => {
    const noUrl = (async () => new Response("", { status: 200 })) as typeof fetch;
    await expect(uploadMedia(deps(noUrl), new Uint8Array([1]), "image/jpeg")).rejects.toBeInstanceOf(MediaError);
  });

  test("refuses an empty file, an empty mime type, and a session with no device", async () => {
    await expect(uploadMedia(deps(goodRelay()), new Uint8Array(), "image/jpeg")).rejects.toBeInstanceOf(MediaError);
    await expect(uploadMedia(deps(goodRelay()), new Uint8Array([1]), "")).rejects.toBeInstanceOf(MediaError);
    await expect(
      uploadMedia(deps(goodRelay(), false), new Uint8Array([1]), "image/jpeg"),
    ).rejects.toThrow(/device identity/);
  });

  test("a response with no media id is an error, not an empty id", async () => {
    const emptyId = (async (input: string | URL | Request, init?: RequestInit) => {
      if ((init?.method ?? "GET") === "POST" && String(input) === MEDIA_URL) {
        return new Response("", { status: 200, headers: { "X-Goog-Upload-URL": UPLOAD_URL } });
      }
      // A PRESENT media block with an empty id, not an empty message: an empty UploadMediaResponse
      // serialises to zero bytes and would trip the empty-body check instead, testing the wrong thing.
      const idless = create(UploadMediaResponseSchema, { media: create(MediaInfoSchema, { mediaType: 1 }) });
      return new Response(toBinary(UploadMediaResponseSchema, idless), { status: 200 });
    }) as typeof fetch;
    await expect(uploadMedia(deps(emptyId), new Uint8Array([1]), "image/jpeg")).rejects.toThrow(/no media id/);
  });

  test("the phase-1 response body is cancelled, not left to leak its connection", async () => {
    // Phase 1 is read for one header and nothing else. An unread body keeps its connection out of
    // undici's pool until GC, so an uncancelled one leaks a socket on EVERY upload.
    let cancelled = false;
    const tracked = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new TextEncoder().encode("ignored by the caller"));
      },
      cancel() {
        cancelled = true;
      },
    });
    const relay = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = String(input);
      if (url === MEDIA_URL && (init?.method ?? "GET") === "POST") {
        return new Response(tracked, { status: 200, headers: { "X-Goog-Upload-URL": UPLOAD_URL } });
      }
      const res = create(UploadMediaResponseSchema, {
        media: create(MediaInfoSchema, { mediaId: "media-123", mediaType: 1 }),
      });
      return new Response(Buffer.from(toBinary(UploadMediaResponseSchema, res)).toString("base64"), { status: 200 });
    }) as typeof fetch;

    await uploadMedia(deps(relay), new Uint8Array([1, 2, 3]), "image/jpeg");
    expect(cancelled).toBe(true);
  });

  test("an enormous error body is capped AND abandoned unread, not buffered then sliced", async () => {
    // The responder is not always Google. A proxy answering with a megabyte of HTML used to be read in
    // full so that 200 characters of it could be kept, which is the payload discovery the truncation
    // exists to avoid. The chunk counter is the real assertion: a slice-after-read pulls all 200.
    const CHUNKS = 200;
    let pulled = 0;
    const huge = new ReadableStream<Uint8Array>({
      pull(controller) {
        if (pulled >= CHUNKS) return controller.close();
        pulled += 1;
        controller.enqueue(new TextEncoder().encode("E".repeat(1000)));
      },
    });
    const flooding = (async () => new Response(huge, { status: 400 })) as typeof fetch;

    let error: MediaError | undefined;
    try {
      await uploadMedia(deps(flooding), new Uint8Array([1]), "image/jpeg");
    } catch (caught) {
      error = caught as MediaError;
    }
    expect(error).toBeInstanceOf(MediaError);
    expect(error!.status).toBe(400);
    // Bounded message: the label, the status, and at most the cap of body text.
    expect(error!.message.length).toBeLessThan(300);
    // And it stopped early rather than draining 200 KB to keep 200 bytes.
    expect(pulled).toBeLessThan(5);
  });
});

describe("download", () => {
  const encrypted = async (plaintext: Uint8Array, key: Uint8Array) => {
    const { encryptMedia } = await import("../src/crypto/media.js");
    return encryptMedia(key, plaintext);
  };

  test("round-trips: what upload encrypted, download decrypts", async () => {
    const cap: { body?: Uint8Array } = {};
    const plaintext = new Uint8Array([7, 7, 7, 42]);
    const up = await uploadMedia(deps(goodRelay(cap)), plaintext, "image/jpeg");
    const server = (async () =>
      new Response(cap.body!, { status: 200, headers: { "Content-Type": "image/jpeg" } })) as typeof fetch;
    const down = await downloadMedia(deps(server), up.mediaId, up.key);
    expect(down.bytes).toEqual(plaintext);
    expect(down.mimeType).toBe("image/jpeg");
  });

  test("the request rides in a header on a GET with no body", async () => {
    let seen: RequestInit | undefined;
    const server = (async (_i: string | URL | Request, init?: RequestInit) => {
      seen = init;
      return new Response(new Uint8Array([1]), { status: 200 });
    }) as typeof fetch;
    await downloadMedia(deps(server), "media-123");
    expect(seen!.method).toBe("GET");
    expect(seen!.body).toBeUndefined();
    expect((seen!.headers as Record<string, string>)["X-Goog-Download-Metadata"]).toMatch(/^[A-Za-z0-9+/=]+$/);
  });

  test("no key means the bytes come back as-is, which is a normal case", async () => {
    // Encryption is flag-gated in the client, and an unencrypted upload mints no key at all.
    const raw = new Uint8Array([1, 2, 3]);
    const server = (async () => new Response(raw, { status: 200 })) as typeof fetch;
    expect((await downloadMedia(deps(server), "m")).bytes).toEqual(raw);
  });

  test("a key of any length other than 32 passes the bytes through, as Google's download gate does", async () => {
    // Google decrypts only on a 32-byte key and returns anything else's bytes untouched. A 16-byte key
    // used to be refused here; it is now the same pass-through, so what Google's client would show,
    // this shows. (`decryptMedia` itself still takes 16 bytes when called directly — media-cipher.test.ts.)
    const raw = new Uint8Array([1, 2, 3]);
    const server = (async () => new Response(raw, { status: 200 })) as typeof fetch;
    expect((await downloadMedia(deps(server), "m", new Uint8Array(16))).bytes).toEqual(raw);
    expect((await downloadMedia(deps(server), "m", new Uint8Array(31))).bytes).toEqual(raw);
    expect((await downloadMedia(deps(server), "m", new Uint8Array(33))).bytes).toEqual(raw);
  });

  test("a 32-byte key is the one length that decrypts, so a wrong 32-byte key fails loudly", async () => {
    // The gate is exact: the same bytes with a 32-byte key go through the cipher and are not plaintext.
    const raw = new Uint8Array([1, 2, 3]);
    const server = (async () => new Response(raw, { status: 200 })) as typeof fetch;
    await expect(downloadMedia(deps(server), "m", new Uint8Array(MEDIA_KEY_LENGTH))).rejects.toThrow();
  });

  test("a zero-length key is treated as no key, not refused: an unencrypted attachment downloads", async () => {
    // #19: an empty key is how an unencrypted attachment arrives, the same normal case as `undefined`.
    // It used to throw the "32 bytes" error, making the download of an unencrypted file impossible.
    const raw = new Uint8Array([1, 2, 3]);
    const server = (async () => new Response(raw, { status: 200 })) as typeof fetch;
    expect((await downloadMedia(deps(server), "m", new Uint8Array(0))).bytes).toEqual(raw);
  });

  test("an empty body is an error, not an empty attachment", async () => {
    const server = (async () => new Response(new Uint8Array(), { status: 200 })) as typeof fetch;
    await expect(downloadMedia(deps(server), "m")).rejects.toThrow(/empty body/);
  });

  test("mime defaults when the server sends none", async () => {
    const server = (async () => new Response(new Uint8Array([1]), { status: 200 })) as typeof fetch;
    // Response adds a text default, so assert this client pass through whatever arrives rather than inventing.
    expect((await downloadMedia(deps(server), "m")).mimeType).toBeTruthy();
  });
});

