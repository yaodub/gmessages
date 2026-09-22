// The internal markers no published artifact may carry, shared by check-dist-provenance.mjs (the npm
// tarball) and check-docs-provenance.mjs (the docs site). One list, so the two channels cannot drift.
//
// Two kinds. Development bookkeeping: build-stale byte-offset coordinates into Google's bundle and
// internal-process vocabulary, meaningful to a maintainer and noise to a consumer. And citations into
// the maintainer's private working notes, which no reader of this package can follow: design documents
// cited by section or claim id, research ledgers, dated log entries, agent instruction files. A shipped
// comment cites `the bundle, LNNNN` or says "measured live"; it never points somewhere a reader cannot go.
//
// Patterns match the CLASS where one exists (`mw_…:NNNN`, an ALL-CAPS document stem followed by a
// section or claim id) rather than a fixed string, which a denylist would miss. Kept narrow on purpose:
// broad words (e.g. "reference") would false-positive on legitimate hand-written prose that ships.

export const FORBIDDEN = [
  /\bZone [ABC]\b/,
  /@measured\b/,
  /\bmw_[a-z_]+:\d{3,}/,
  /\bcharter\b/i,
  /\blibgm\b/i,
  /\bmautrix\b/i,
  /\bAGPL\b/,
  /NOT derived from Google/i,
  /zero reference content/i,
  // A document cited by section or claim id: `SESSION-STREAM §4.2`, `BEHAVIOURAL-DIFF A30`, `MEDIA §6.2`.
  /\b[A-Z]{3,}(?:-[A-Z]{3,})*\s+(?:§|[A-Z]\d{1,3}\b)/,
  // The same documents by name, however they are cited.
  /\b(?:SESSION-STREAM|SEND-OPERATIONS|RELAY-VERIFIED|BEHAVIOURAL-DIFF|CRYPTO-PAIRING|WIRE-PROTOCOL-RECON|BUNDLE-UPDATE|JS-SYMBOL-INDEX|MESSAGESTORE-API|COOKIE-LIFECYCLE|ROTATION-DECODED|PROVENANCE-TAGS|VALIDATION-CHECKLIST|TYPESCRIPT-STYLE)\b/,
  /\bspec\/[A-Z]/,
  /\bledger\b/i,
  /\bgm2\b/,
  /\blog\s+\d{4}-\d{2}-\d{2}\b/,
  /\bCLAUDE\.md\b/,
];
