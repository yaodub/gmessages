/**
 * The message-reaction set: emoji → the numeric code the client keys it by. Transcribed from the
 * bundle's own Map (`_.iG`, the bundle). Keys are written as escapes because several glyphs are
 * near-identical at reading size; the glyph in the comment is for humans, the escape is the identifier.
 *
 * NOT verified by a test. An earlier version of this comment claimed a `test/reactions.test.ts` asserts
 * it entry-for-entry — that file does not exist, and the only coverage (`test/writes.test.ts`)
 * round-trips the table against itself, which cannot catch a wrong code. The first seven entries are
 * corroborated by independent captures; the entries at and past `CUSTOM` (code 8, which this client
 * does not offer) are the ones a clean-source re-check should settle, since a transcription that skipped
 * the `CUSTOM` gap would shift exactly those. Confirm against `_.iG` before trusting them.
 */
export const REACTIONS: ReadonlyMap<string, number> = new Map([
  ["\u{1F44D}", 1], // 👍
  ["\u{1F60D}", 2], // 😍
  ["\u{1F602}", 3], // 😂
  ["\u{1F62E}", 4], // 😮
  ["\u{1F625}", 5], // 😥
  ["\u{1F622}", 11], // 😢
  ["\u{1F620}", 6], // 😠
  ["\u{1F621}", 12], // 😡
  ["\u{1F44E}", 7], // 👎
  ["\u2764\uFE0F", 10], // ❤️ — U+2764 plus VS16; the selector is part of the identifier
]);

// The pairing-verification emoji are a different table entirely, and live in `pairing/emoji-table.ts`.
