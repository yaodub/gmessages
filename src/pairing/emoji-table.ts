// The pairing verification emoji, in Google's order.
//
// The order is load-bearing and so is the length: selection is `table[authNumber % table.length]`, so
// inserting, removing or reordering an entry changes which emoji a pairing shows. The entry appearing
// twice is Google's own and must stay, because revision 0 indexes this array with all 305 entries intact.
//
// At revision 1 and above Google indexes a Set built from this array instead, which collapses that
// duplicate to 304 before the patches apply. The revisions disagree on the table's length by design
// (305, 308, 307), and `pairingEmojiTable` reproduces each.
//
// The numeric verification code derives from the same number with no table, but no handset has been seen
// to show it: a pairing displays the emoji or nothing. So a revision this file does not carry is refused
// by `pairFromCookies` before any code is shown, as Google's own client refuses it, and the fix is to add
// the revision here — not to show a number the phone will not.

/** Google's base table, revision 0. 305 entries, 304 distinct. */
export const PAIRING_EMOJI: readonly string[] = [
  "😁", "😅", "🤣", "🫠", "🥰", "😇", "🤩", "😘", "😜", "🤗", "🤔", "🤐", "😴", "🥶", "🤯", "🤠", "🥳", "🥸", "😎", "🤓", "🧐",
  "🥹", "😭", "😱", "😖", "🥱", "😮‍💨", "🤡", "💩", "👻", "👽", "🤖", "😻", "💌", "💘", "💕", "❤", "💢", "💥", "💫", "💬", "🗯",
  "💤", "👋", "🙌", "🙏", "✍", "🦶", "👂", "🧠", "🦴", "👀", "🧑", "🧚", "🧍", "👣", "🐵", "🐶", "🐺", "🦊", "🦁", "🐯", "🦓",
  "🦄", "🐑", "🐮", "🐷", "🐿", "🐰", "🦇", "🐻", "🐨", "🐼", "🦥", "🐾", "🐔", "🐥", "🐦", "🕊", "🦆", "🦉", "🪶", "🦩", "🐸",
  "🐢", "🦎", "🐍", "🐳", "🐬", "🦭", "🐠", "🐡", "🦈", "🪸", "🐌", "🦋", "🐛", "🐝", "🐞", "🪱", "💐", "🌸", "🌹", "🌻", "🌱",
  "🌲", "🌴", "🌵", "🌾", "☘", "🍁", "🍂", "🍄", "🪺", "🍇", "🍈", "🍉", "🍋", "🍌", "🍍", "🍎", "🍐", "🍒", "🍓", "🥝", "🥥",
  "🥑", "🥕", "🌽", "🌶", "🫑", "🥦", "🥜", "🍞", "🥐", "🥨", "🧀", "🍗", "🍔", "🍟", "🍕", "🌭", "🌮", "🥗", "🥣", "🍿", "🦀",
  "🦑", "🍦", "🍩", "🍪", "🍫", "🍰", "🍬", "🍭", "☕", "🫖", "🍹", "🥤", "🧊", "🥢", "🍽", "🥄", "🧭", "🏔", "🌋", "🏕", "🏖",
  "🪵", "🏗", "🏡", "🏰", "🛝", "🚂", "🛵", "🛴", "🛼", "🚥", "⚓", "🛟", "⛵", "✈", "🚀", "🛸", "🧳", "⏰", "🌙", "🌡", "🌞",
  "🪐", "🌠", "🌧", "🌀", "🌈", "☂", "⚡", "❄", "⛄", "🔥", "🎇", "🧨", "✨", "🎈", "🎉", "🎁", "🏆", "🏅", "⚽", "⚾", "🏀",
  "🏐", "🏈", "🎾", "🎳", "🏓", "🥊", "⛳", "⛸", "🎯", "🪁", "🔮", "🎮", "🧩", "🧸", "🪩", "🖼", "🎨", "🧵", "🧶", "🦺", "🧣",
  "🧤", "🧦", "🎒", "🩴", "👟", "👑", "👒", "🎩", "🧢", "💎", "🔔", "🎤", "📻", "🎷", "🪗", "🎸", "🎺", "🎻", "🥁", "📺", "🔋",
  "💻", "💿", "☎", "🕯", "💡", "📖", "📚", "📬", "✏", "✒", "🖌", "🖍", "📝", "💼", "📋", "📌", "📎", "🔑", "🔧", "🧲", "🪜",
  "🧬", "🔭", "🩹", "🩺", "🪞", "🛋", "🪑", "🛁", "🧹", "🧺", "🔱", "🏁", "🐪", "🐘", "🦃", "🍞", "🍜", "🍠", "🚘", "🤿", "🃏",
  "👕", "📸", "🏷", "✂", "🧪", "🚪", "🧴", "🧻", "🪣", "🧽", "🚸",
];

/**
 * Per-revision patches. The table at revision N is the Set of the base table with patches 1..N applied
 * in turn, each to the result of the one before, read back in insertion order. `first` is which list
 * Google applies first within a patch: revision 1 adds and then deletes, revision 2 deletes and then
 * adds (the MqwFTd module, L97477-97484). No entry sits in both lists of either patch, so the order
 * does not change either table today; it is carried so the next revision cannot be mis-transcribed.
 *
 * Revisions 1 and 2 are the ones the captured build carries, 308 and 307 entries; it looks a revision up
 * in a map of exactly those two and throws on any other (the MqwFTd module, L97485-97488 and L97585-97586).
 * A revision this table does not know is refused before any code is shown, never approximated and never
 * swapped for the numeric code.
 */
export const PAIRING_EMOJI_REVISIONS: readonly {
  readonly add: readonly string[];
  readonly remove: readonly string[];
  readonly first: "add" | "remove";
}[] = [
  // Revision 1: add 14, then delete 10.
  {
    first: "add",
    add: ["\u{1F34B}\u{200D}\u{1F7E9}", "\u{1F426}\u{200D}\u{1F525}", "\u{1F432}", "\u{1FA85}", "\u{1F99C}", "\u{1F3FA}", "\u{1F5FF}", "\u{1FAD0}", "\u26FD", "\u{1F371}", "\u{1F961}", "\u{1F9CB}", "\u{1F37C}", "\u{1F4D0}"],
    remove: ["\u{1F4BB}", "\u{1F917}", "\u{1F4AC}", "\u{1F44B}", "\u{1F601}", "\u{1F60E}", "\u{1F607}", "\u{1F970}", "\u{1F913}", "\u{1F929}"],
  },
  // Revision 2: delete 44 from revision 1's table, then add 43.
  {
    first: "remove",
    remove: [
      "\u{1F618}", "\u{1F605}", "\u{1F979}", "\u{1F61C}", "\u{1F973}", "\u{1F63B}", "\u{1F923}", "\u{1FAE0}", "\u{1F978}", "\u{1F914}", "\u{1F971}",
      "\u{1F62E}\u{200D}\u{1F4A8}", "\u{1F9D0}", "\u{1F92F}", "\u{1F634}", "\u{1F910}", "\u{1F62D}", "\u{1F631}", "\u{1F616}", "\u{1F48C}", "\u{1F495}", "\u{1F64F}",
      "\u{1F9D1}", "\u{1F9CD}", "\u{1F4EC}", "\u{1F4DD}", "\u{1F4CB}", "\u{1F3AF}", "\u260E", "\u{1F3E1}", "\u{1F4FA}", "\u{1F3D0}", "\u{1F4BF}",
      "\u{1F43B}", "\u{1F981}", "\u{1F428}", "\u{1F36A}", "\u{1F964}", "\u{1F379}", "\u{1FAB5}", "\u{1F42C}", "\u{1F988}", "\u{1F9EA}", "\u{1F319}",
    ],
    add: [
      "\u{1FA89}", "\u{1FA8E}", "\u{1FAC8}", "\u{1FAEF}", "\u{1F6D9}", "\u{1FABC}", "\u{1FAAD}", "\u{1FA87}", "\u{1F9A8}", "\u231B", "\u{1F9EE}",
      "\u265F", "\u{1FA86}", "\u{1F30A}", "\u{1F6D2}", "\u{1F52C}", "\u2696", "\u26E9", "\u{1F5FD}", "\u{1F3B0}", "\u{1F3AD}", "\u{1FA82}",
      "\u{1FA83}", "\u{1F3F9}", "\u{1F4E1}", "\u{1F3A0}", "\u{1FA70}", "\u{1F4E2}", "\u{1F579}", "\u{1FA7B}", "\u{1F6BF}", "\u{1F9F7}", "\u26F2",
      "\u{1F97B}", "\u{1F484}", "\u{1F3EE}", "\u{1F4DC}", "\u{1FA9A}", "\u2699", "\u{1FA9D}", "\u{1F9F0}", "\u2697", "\u{1F9FC}",
    ],
  },
];
