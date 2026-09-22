// The pairing verification emoji, in Google's order.
//
// The order is load-bearing and so is the length: selection is `table[authNumber % table.length]`, so
// inserting, removing or reordering an entry changes which emoji a pairing shows. The entry appearing
// twice is Google's own and must stay, because revision 0 indexes this array with all 305 entries intact.
//
// At revision 1 and above Google indexes a Set built from this array instead, which collapses that
// duplicate to 304 before the patches apply. The two revisions disagree on the table's length by design,
// and `pairingEmojiTable` reproduces both.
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
 * Per-revision patches, applied in order for a revision N: add every entry of `add`, then delete
 * every entry of `remove`, for each revision up to and including N.
 *
 * Only revision 1 is present in the captured build. A revision this table does not know is refused
 * before any code is shown, never approximated and never swapped for the numeric code.
 */
export const PAIRING_EMOJI_REVISIONS: readonly { readonly add: readonly string[]; readonly remove: readonly string[] }[] = [
  {
    add: ["\u{1F34B}\u{200D}\u{1F7E9}", "\u{1F426}\u{200D}\u{1F525}", "\u{1F432}", "\u{1FA85}", "\u{1F99C}", "\u{1F3FA}", "\u{1F5FF}", "\u{1FAD0}", "\u26FD", "\u{1F371}", "\u{1F961}", "\u{1F9CB}", "\u{1F37C}", "\u{1F4D0}"],
    remove: ["\u{1F4BB}", "\u{1F917}", "\u{1F4AC}", "\u{1F44B}", "\u{1F601}", "\u{1F60E}", "\u{1F607}", "\u{1F970}", "\u{1F913}", "\u{1F929}"],
  },
];
