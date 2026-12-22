// The short authentication string a human compares between this client and the phone.
//
// Both forms come from ONE number: the first four bytes of the handshake's auth key, big-endian. Neither
// side can choose it, which is what makes the comparison worth making.

import { GmessagesError } from "../errors.js";
import { PAIRING_EMOJI, PAIRING_EMOJI_REVISIONS } from "./emoji-table.js";

/** A verification code this client refuses to render — e.g. an emoji-table revision beyond the captured build. */
export class VerificationError extends GmessagesError {
  constructor(message: string) {
    super(message);
    this.name = "VerificationError";
  }
}

/** Bytes of the auth key the verification number is read from. */
const VERIFICATION_BYTES = 4;

/**
 * The auth key's leading four bytes as a big-endian uint32.
 *
 * Everything a human sees is a function of this one number, so it is exposed on its own — a caller
 * presenting verification some other way needs the number, not a pre-rendered string.
 */
export function verificationNumber(authKey: Uint8Array): number {
  if (authKey.length < VERIFICATION_BYTES) {
    throw new VerificationError(
      `the auth key is ${authKey.length} bytes; the verification number reads the first ${VERIFICATION_BYTES}`,
    );
  }
  return new DataView(authKey.buffer, authKey.byteOffset, authKey.byteLength).getUint32(0);
}

/**
 * The three-digit code, exactly as Google's client computes it.
 *
 * The expression is reproduced bit-for-bit and it is NOT a digit reversal, however much it looks like
 * one. Google divides and ROUNDS rather than truncating, so the second and third digits carry:
 * 999 renders as "900", 45 as "550", 950 as "050". Rounding disagrees with truncation on 750 of the
 * 1000 possible inputs — but the map is still a BIJECTION on 0..999 (verified by enumeration: 1000
 * distinct codes), so the quirk costs no verification strength.
 *
 * Reimplementing this "correctly" would be a real bug. The phone is comparing against whatever Google's
 * own client produces, so matching the quirk is the requirement and tidying it up guarantees a mismatch.
 */
export function numericVerificationCode(authKey: Uint8Array): string {
  const value = verificationNumber(authKey) % 1000;
  const first = value % 10;
  const second = Math.round(value / 10) % 10;
  const third = Math.round(value / 100) % 10;
  return `${first}${second}${third}`;
}

/**
 * The emoji table at `revision`, with each revision's additions and removals applied in order.
 *
 * A revision beyond what the captured build described is refused rather than approximated: showing the
 * wrong emoji makes a legitimate pairing look like an attack. `pairFromCookies` refuses such a revision
 * before any code is shown, as Google's own client does, so a pairing never reaches this with one; a
 * caller driving the table directly gets the same refusal. The numeric code is not the fallback — no
 * handset has been seen to show it — and a newer build carrying the revision is the fix.
 */
export function pairingEmojiTable(revision: number): readonly string[] {
  if (revision === 0) return PAIRING_EMOJI;
  if (!Number.isInteger(revision) || revision < 0 || revision > PAIRING_EMOJI_REVISIONS.length) {
    throw new VerificationError(
      `emoji table revision ${revision} is unknown (this build describes up to ` +
        `${PAIRING_EMOJI_REVISIONS.length}); a build carrying that revision is the fix, not a guess`,
    );
  }
  // A Set because Google uses one. Its revision path indexes `Array.from` over a Set built from the base
  // array, which drops the duplicate that array carries, so a revision table is 304 entries plus the
  // patches rather than 305. Reproducing that is the requirement: the phone compares against whatever
  // Google's client rendered, and an array here would shift every index past the duplicate.
  const table = new Set(PAIRING_EMOJI);
  // Each patch applies to the table the one before it left, in the order Google applies its two lists.
  for (const patch of PAIRING_EMOJI_REVISIONS.slice(0, revision)) {
    if (patch.first === "remove") for (const entry of patch.remove) table.delete(entry);
    for (const entry of patch.add) table.add(entry);
    if (patch.first === "add") for (const entry of patch.remove) table.delete(entry);
  }
  return [...table];
}

/**
 * The emoji to show, at a given table revision.
 *
 * Note that revision 0's table has one entry twice, so two different numbers can select the same
 * emoji. That is Google's table and not a transcription error; see `emoji-table.ts`.
 */
export function emojiVerificationCode(authKey: Uint8Array, revision = 0): string {
  const table = pairingEmojiTable(revision);
  const emoji = table[verificationNumber(authKey) % table.length];
  if (emoji === undefined) throw new VerificationError("the emoji table is empty");
  return emoji;
}
