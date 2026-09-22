// MIME type to the `MediaFormats` enum that rides at `M_oBa` field 1.

/**
 * The complete map. Keys are LOWERCASE because the client lowercases before lookup, which is also why the
 * bundle's mixed-case `text/x-vCalendar` arm at 38 is dead on the send path.
 *
 * Several MIMEs deliberately share a value: `image/bmp` and `image/x-ms-bmp` are both 6, and heic, heif and
 * webp are all 7. Those collisions are in the bundle, not a transcription slip.
 */
export const MEDIA_FORMATS: ReadonlyMap<string, number> = new Map([
  ["image/jpeg", 1],
  ["image/jpg", 2],
  ["image/png", 3],
  ["image/gif", 4],
  ["image/wbmp", 5],
  ["image/bmp", 6],
  ["image/x-ms-bmp", 6],
  ["image/heic", 7],
  ["image/heif", 7],
  ["image/webp", 7],
  ["video/mp4", 8],
  ["video/3gpp2", 9],
  ["video/3gpp", 10],
  ["video/webm", 11],
  ["video/x-matroska", 12],
  ["audio/aac", 14],
  ["audio/amr", 15],
  ["audio/mp3", 16],
  ["audio/mpeg", 17],
  ["audio/mpg", 18],
  ["audio/mp4", 19],
  ["audio/mp4-latm", 20],
  ["audio/3gpp", 21],
  ["audio/ogg", 22],
  ["text/vcard", 24],
  ["text/x-vcard", 24],
  ["application/pdf", 25],
  ["application/txt", 26],
  ["application/html", 27],
  ["application/msword", 28],
  ["application/vnd.openxmlformats-officedocument.wordprocessingml.document", 29],
  ["application/vnd.openxmlformats-officedocument.presentationml.presentation", 30],
  ["application/vnd.ms-powerpoint", 31],
  ["application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", 32],
  ["application/vnd.ms-excel", 33],
  ["application/vnd.android.package-archive", 34],
  ["application/zip", 35],
  ["application/java-archive", 36],
  ["text/x-vcalendar", 39],
  ["text/calendar", 40],
  ["application/vcs", 41],
  ["application/ics", 42],
  ["application/hbs-vcs", 43],
]);

/** `UNSPECIFIED_TYPE`. What an unrecognised MIME becomes, because the bundle's map has no default arm. */
export const MEDIA_FORMAT_UNSPECIFIED = 0;

/**
 * The format value for a MIME type, or 0 when the table does not know it.
 *
 * Zero is the CORRECT answer for an unknown type, not a failure to be papered over: the bundle's map has no
 * `default:` clause, so an unrecognised MIME reaches the setter as `undefined` and stores the field default.
 * Guessing a nearby value instead would put a number on the wire that the client would never send.
 *
 * The `*_UNSPECIFIED` members at 7, 13, 23 and 37 are NOT per-family fallbacks — 7 is reached only by the
 * three explicit image cases above.
 */
export function mediaFormatFor(mimeType: string): number {
  return MEDIA_FORMATS.get(mimeType.trim().toLowerCase()) ?? MEDIA_FORMAT_UNSPECIFIED;
}

/**
 * The enum's own grouping, from the bundle's part-kind map (`b5a`). Useful for deciding how to present
 * something without re-deriving ranges from the MIME string.
 */
export function mediaKindOf(format: number): "image" | "video" | "audio" | "vcard" | "calendar" | "attachment" {
  // Format 5 (`image/wbmp`) is an image by its MIME and an ATTACHMENT by Google's part-kind map: the
  // 2026-09-18 build's `b5a` (`the bundle, L56669`) returns "attachment" for 5 alone among 1-7, where
  // the 2026-07-30 build grouped all seven as images.
  if (format === 5) return "attachment";
  if (format >= 1 && format <= 7) return "image";
  if (format >= 8 && format <= 13) return "video";
  if (format >= 14 && format <= 23) return "audio";
  if (format === 24) return "vcard";
  if (format >= 38 && format <= 43) return "calendar";
  return "attachment";
}
