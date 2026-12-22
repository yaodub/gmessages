# The sign-in attestation

Since December 2026, Google's relay refuses the sign-in of some accounts unless it carries a BotGuard
attestation. BotGuard is Google's in-browser anti-abuse program: Google's web client runs it and attaches
the result to sign-in. A client that sends none is answered `HTTP 403` with `TachyonError 49`.

This page says what the library does about that, what it asks of you, and what it will not do.

## What happens

```ts
import { pairFromCookies, parseBrowserAttestation, BROWSER_ATTESTATION_SCRIPT, BROWSER_ATTESTATION_PAGE_URL } from "gmessages";

await pairFromCookies({
  endpoints, apiKey, cookies, fetchImpl, onVerification,
  onAttestationRequired: async () => {
    // Show the person BROWSER_ATTESTATION_PAGE_URL and BROWSER_ATTESTATION_SCRIPT, wait for their paste.
    const pasted = await askThePerson();
    return parseBrowserAttestation(pasted);
  },
});
```

1. `pairFromCookies` signs in on the cookies alone, as before. An account the relay does not challenge
   never reaches the rest of this page.
2. If the relay answers 49, `onAttestationRequired` is called. Without that callback, or if it resolves
   with `null`, pairing ends with `AttestationRequiredError`.
3. The person opens `BROWSER_ATTESTATION_PAGE_URL` in a browser window that is signed in to the account
   being paired, opens the console, and pastes `BROWSER_ATTESTATION_SCRIPT`. It prints one line of JSON.
4. The callback resolves with that JSON, parsed. Sign-in is retried **once**, with the attestation at
   field 39 of the request's inner message, marked as answering a challenge, and with the user agent and
   client hints of the browser that minted it. That is what Google's own client sends on its retry.
5. A second 49 ends pairing with `AttestationRequiredError`. There is no further retry.

To read the script before running it, print it, or read its source in `src/pairing/mint-script.ts`:

```sh
node -e "import('gmessages').then((m) => console.log(m.BROWSER_ATTESTATION_SCRIPT))"
```

## What the script does

It takes the steps Google's web client takes, in the person's browser, with the person's own session:

- reads the page config from `messages.google.com` for the account email and a request key,
- asks Google's attestation service (`waa-pa.googleapis.com`) for a challenge, without cookies,
- loads the program that challenge names and starts it,
- asks it for one snapshot, bound to a SHA-256 of the account email and a fresh random nonce,
- prints `{ snapshot, nonce, userAgent, clientHints }` and copies it to the clipboard where the console
  allows. On failure it prints `{ "error": "…" }`.

It makes two requests of its own: the page-config request, with the browser's own session as the page
makes it, and the challenge request, without cookies. It then loads and runs the program the attestation
service names, and refuses to load it from anywhere but a Google host. That program is Google's code and
does what Google's code does in that tab. The script itself reads no cookie, and it sends nothing to
this library or to anyone else: the JSON reaches the library only when the person pastes it.

## What this is, plainly

BotGuard exists to tell a browser a person is using from software acting on its own. This flow obtains
the attestation from a real browser with a real person present, then presents it from a client that is
not that browser. The library says so here rather than leave it to be inferred. Whether that is
acceptable is the account holder's decision, the same way the pairing notice is (see
[PAIRING.md](PAIRING.md)).

What the library will not do:

- **Mint without a person.** There is no headless or background path, and nothing here automates a
  browser.
- **Retry past one refusal.**
- **Answer a challenge on a running session.** Google's client also attests its token refresh. The relay
  has not required that of this library. If it does, the session ends with the `attestation-required`
  death reason, and the fix is not in this package.
- **Store or reuse an attestation.** One sign-in, one attestation.

## What it rests on

Four sign-ins on one account in December 2026, each minted in one Chromium-based browser, in the window
the cookies were exported from. No other browser has been tried, and that includes the Firefox and
Safari that [QUICKSTART.md](QUICKSTART.md) recommends for their cookies: whether an attestation minted
there is accepted is not known. A browser without client hints sends the user agent alone. On this
build, one of those sign-ins went on to a complete pairing that held: it connected, refreshed its token
and read conversations. The request key,
the challenge layout and the program's entry point are read from Google's bundle of the pinned build and
can move with any build: a script that starts printing `{"error": …}` is the first sign, and
[REVERIFY.md](REVERIFY.md) says where to look.
