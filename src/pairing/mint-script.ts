// The browser-side half of the sign-in attestation: a script a PERSON runs in their own browser.
//
// This library cannot produce an attestation, because Google's program inspects the browser it runs in.
// What it ships instead is this: the same steps Google's web client takes, written out so they can be
// read before they are run, to be pasted into the console of a tab that is signed in to the account
// being paired. It asks Google's attestation service for its challenge, starts the program that
// challenge names, and takes one snapshot bound to that account and a fresh nonce. The JSON it prints
// is what `parseBrowserAttestation` reads.
//
// The script is written as a typed function in `mint-script.source.ts` and shipped as fixed text,
// generated from that file when this package is built (`mint-script.gen.ts`). It is deliberately not
// derived at run time, so no bundler downstream can rewrite it.
//
// Each step, where Google's client does it:
//   challenge request        `Waa/Create` with the page's request key    the bundle, L21220-21226, L61657-61690
//   challenge fallback form  bytes, each plus 97, then JSON              the bundle, L21227-21243
//   program start            `window[name].a(program, onReady, true, …)` the bundle, L20714-20725
//   snapshot                 `snapshot(callback, [bindings, …])`         the bundle, L20731-20746
//   bindings                 SHA-256 hex of value + nonce; a `salt`      the bundle, L61762-61779, L62257-62259
//   self id                  the account email, config field 5.2        the bundle, L45502, L65139-65142

import { GOOGLE_ATTESTATION_API_KEY, GOOGLE_ATTESTATION_CREATE_URL } from "../client/endpoints.js";
import { MINT_FUNCTION_SOURCE } from "./mint-script.gen.js";
import type { MintConfig } from "./mint-script.source.js";

/** The page the script must run on: same origin as Google's client, and it answers with the page config. */
export const BROWSER_ATTESTATION_PAGE_URL = "https://messages.google.com/web/config";

const MINT_CONFIG: MintConfig = {
  createUrl: GOOGLE_ATTESTATION_CREATE_URL,
  apiKey: GOOGLE_ATTESTATION_API_KEY,
  requestKeyConstant: "E7HgEf",
};

/**
 * The script a person pastes into their browser console, on {@link BROWSER_ATTESTATION_PAGE_URL}, in a
 * window signed in to the account being paired. It prints one line of JSON (and copies it to the
 * clipboard where the console allows): the attestation `onAttestationRequired` resolves with, after
 * `parseBrowserAttestation`. On failure it prints `{"error": "…"}` instead.
 *
 * It makes two requests of its own: to `messages.google.com` for the page config, with the browser's own
 * session as the page makes it, and to Google's attestation service, without cookies. It then loads and
 * runs the program that service names, from a Google host only. It reads no cookie itself and sends
 * nothing to this library or to anyone else.
 */
export const BROWSER_ATTESTATION_SCRIPT: string = `(${MINT_FUNCTION_SOURCE})(${JSON.stringify(MINT_CONFIG)});`;
