// The MIME to MediaFormats map, checked against the enum the wire carries.

import { describe, expect, test } from "vitest";
import { create, fromBinary } from "@bufbuild/protobuf";
import { M_QsSchema } from "../src/protocol/gen/bugle_pb.js";
import { buildMediaSendPlaintext } from "../src/api/send.js";
import {
  MEDIA_FORMATS,
  MEDIA_FORMAT_UNSPECIFIED,
  mediaFormatFor,
  mediaKindOf,
} from "../src/protocol/media-formats.js";

describe("mediaFormatFor", () => {
  test("the values a live send has already used", () => {
    expect(mediaFormatFor("image/jpeg")).toBe(1);
    expect(mediaFormatFor("image/png")).toBe(3);
  });

  test("case and surrounding space do not matter, because the client lowercases first", () => {
    expect(mediaFormatFor("IMAGE/PNG")).toBe(3);
    expect(mediaFormatFor("  image/png  ")).toBe(3);
  });

  test("an unknown MIME is 0, NOT a nearby guess", () => {
    // The bundle's map has no default arm, so an unrecognised type stores the field default. Inventing a
    // value here would put a number on the wire the real client would never send.
    expect(mediaFormatFor("image/tiff")).toBe(MEDIA_FORMAT_UNSPECIFIED);
    expect(mediaFormatFor("application/x-made-up")).toBe(0);
    expect(mediaFormatFor("")).toBe(0);
  });

  test("the deliberate collisions from the bundle are preserved", () => {
    expect(mediaFormatFor("image/bmp")).toBe(mediaFormatFor("image/x-ms-bmp"));
    for (const m of ["image/heic", "image/heif", "image/webp"]) expect(mediaFormatFor(m), m).toBe(7);
    expect(mediaFormatFor("text/vcard")).toBe(mediaFormatFor("text/x-vcard"));
  });

  test("the mixed-case calendar arm is absent, since lookup is lowercased", () => {
    // The bundle has `text/x-vCalendar` at 38, dead on the send path. Only the lowercase 39 arm is usable.
    expect(MEDIA_FORMATS.has("text/x-vcalendar")).toBe(true);
    expect(mediaFormatFor("text/x-vcalendar")).toBe(39);
    expect([...MEDIA_FORMATS.values()]).not.toContain(38);
  });

  test("covers video, audio and documents, not only images", () => {
    expect(mediaFormatFor("video/mp4")).toBe(8);
    expect(mediaFormatFor("audio/ogg")).toBe(22);
    expect(mediaFormatFor("application/pdf")).toBe(25);
    expect(mediaFormatFor("application/zip")).toBe(35);
  });

  test("no format value collides across families by accident", () => {
    // Every value is either unique or one of the three documented collisions.
    const counts = new Map<number, number>();
    for (const v of MEDIA_FORMATS.values()) counts.set(v, (counts.get(v) ?? 0) + 1);
    const shared = [...counts].filter(([, n]) => n > 1).map(([v]) => v).sort((a, b) => a - b);
    expect(shared).toEqual([6, 7, 24]);
  });
});

describe("mediaKindOf", () => {
  test("groups by the bundle's own part-kind ranges", () => {
    expect(mediaKindOf(1)).toBe("image");
    expect(mediaKindOf(7)).toBe("image");
    expect(mediaKindOf(8)).toBe("video");
    expect(mediaKindOf(14)).toBe("audio");
    expect(mediaKindOf(24)).toBe("vcard");
    expect(mediaKindOf(40)).toBe("calendar");
    expect(mediaKindOf(25)).toBe("attachment"); // a PDF is an attachment, not its own kind
    expect(mediaKindOf(0)).toBe("attachment");
  });

  test("format 5 (image/wbmp) is an attachment, the one exception inside 1-7", () => {
    // The 2026-09-18 part-kind map moved 5 out of the image group; its neighbours stayed.
    expect(mediaKindOf(5)).toBe("attachment");
    for (const format of [1, 2, 3, 4, 6, 7]) expect(mediaKindOf(format)).toBe("image");
  });
});

describe("the send uses the derived format", () => {
  const media = {
    mediaId: "m", fileName: "x.png", sizeBytes: 1n, mimeType: "image/png", key: new Uint8Array(32),
  };

  test("a PNG declares 3, not 1", () => {
    // The bug this fixes: the default was a hard-coded 1 (image/jpeg), so a PNG went out mislabelled and
    // the relay accepted it because field 14 carries the real MIME.
    const bytes = buildMediaSendPlaintext({ conversationId: "c", participantId: "2" }, media, "t");
    const part = fromBinary(M_QsSchema, bytes).content?.f10?.[0];
    expect((part?.value.value as { f1: number }).f1).toBe(3);
  });

  test("an explicit override still wins, for reproducing something observed", () => {
    const bytes = buildMediaSendPlaintext(
      { conversationId: "c", participantId: "2" },
      { ...media, mediaType: 7 },
      "t",
    );
    expect((fromBinary(M_QsSchema, bytes).content?.f10?.[0]?.value.value as { f1: number }).f1).toBe(7);
  });

  test("an unknown MIME sends 0 rather than refusing the send", () => {
    const bytes = buildMediaSendPlaintext(
      { conversationId: "c", participantId: "2" },
      { ...media, mimeType: "image/tiff" },
      "t",
    );
    expect((fromBinary(M_QsSchema, bytes).content?.f10?.[0]?.value.value as { f1: number }).f1).toBe(0);
  });
});
