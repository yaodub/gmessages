/**
 * The message-reaction set: emoji → the numeric code the client keys it by in its DISPLAY table.
 * Transcribed from the bundle's own Map (`_.XJ`, `the bundle, L55811-55821`). Keys are written as escapes
 * because several glyphs are near-identical at reading size; the glyph in the comment is for humans,
 * the escape is the identifier.
 *
 * This is NOT the wire code. Google remaps it through {@link reactionWireCode} before writing
 * `ReactionData` field 2, and three of the ten entries change under that remap. `test/writes.test.ts`
 * pins every wire code against the bimap read out of the bundle.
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
  ["❤️", 10], // ❤️ — U+2764 plus VS16; the selector is part of the identifier
]);

/**
 * Display code → wire code, the three entries of Google's `m4a` bimap that are not identity.
 *
 * `m4a = new _.cC([0,0],[1,1],[2,2],[12,10],[3,3],…,[10,11],[11,12],[13,13])` (`the bundle, L55809`). `_.cC`
 * builds two maps from its pairs (`the bundle, L35234-35239`): `j` forward (`first → second`) and `o` reverse
 * (`second → first`). The reaction write `vk` (`the bundle, L59078-59090`) looks the display code up with
 * `_.bC(m4a, code)`, and `_.bC = (a, b) => a.o.get(b)` (`the bundle, L35231`) — the REVERSE map. So a pair
 * `[wire, display]` is read display → wire: `[12,10]` sends ❤️ (display 10) as 12, `[10,11]` sends
 * 😢 (display 11) as 10, `[11,12]` sends 😡 (display 12) as 11. Every other pair is `[n,n]`.
 */
const WIRE_REMAP: ReadonlyMap<number, number> = new Map([
  [10, 12],
  [11, 10],
  [12, 11],
]);

/**
 * `vk`'s fallback: `_.XJ.get(emoji) && _.bC(m4a, code) || 8` (`the bundle, L59085`). A glyph outside the
 * table — or one whose remap yields 0 — goes out as 8, the `CUSTOM` slot this client does not offer.
 */
export const REACTION_WIRE_CODE_UNLISTED = 8;

/**
 * The code Google writes to `ReactionData` field 2 for an emoji: the display code mapped through the
 * `m4a` bimap, or {@link REACTION_WIRE_CODE_UNLISTED} for a glyph outside {@link REACTIONS}.
 */
export function reactionWireCode(emoji: string): number {
  const display = REACTIONS.get(emoji);
  if (display === undefined) return REACTION_WIRE_CODE_UNLISTED;
  const wire = WIRE_REMAP.get(display) ?? display;
  return wire === 0 ? REACTION_WIRE_CODE_UNLISTED : wire;
}

// The pairing-verification emoji are a different table entirely, and live in `pairing/emoji-table.ts`.
