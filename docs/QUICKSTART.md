# Quickstart: zero to first message

From a signed-in browser to a received text, in three steps. Every command here runs on Node 20+ with
`gmessages` installed. Pairing may also ask you for one paste from that browser's console: see step 2.

Before starting, read [SECURITY.md](SECURITY.md) once. Two of the files this walkthrough involves — your
cookie export and `session.json` — hold account-wide Google credentials, and knowing what that means is
part of using this library.

## What you need

- A Google account, signed in to a desktop browser.
- The phone that account's Messages runs on, in your hand — pairing shows a code that a person must
  confirm on the handset. That is Google's design, and this library does not (and cannot) skip it.

## 1. Export cookies

The Google cookies that matter (`__Secure-3PSID`, `__Secure-3PSIDTS`, …) are `HttpOnly`, so
`document.cookie` cannot read them — use a method that can:

- **A cookie-export extension** (easiest — reads HttpOnly cookies across every `google.com` subdomain in
  one go). Note the trust: such an extension can read *all* your cookies, the same exposure as the
  session file — prefer an open-source, auditable one.
- **Or DevTools → Application → Cookies**, no install — copy the `.google.com` cookies by hand.

Save whatever it gives you (Netscape `cookies.txt`, the extension's JSON, or a `{name: value}` map) and
pass it through `parseCookieJar` at pairing time; the client narrows to the handful it needs.

### Not from Chrome, if you can avoid it

One hard limit: a **device-bound (DBSC) session cannot be used.** Device Bound Session Credentials tie a
login to a hardware key on the machine that created it, so its cookies cannot be rotated by anything
else — including this client, which then authenticates once and dies when the jar goes stale. If the jar
contains `__Secure-1PSIDRTS`, `pairFromCookies` refuses it up front rather than letting you discover
this hours later.

DBSC went GA in **Chrome 146**, so Chrome is where you will meet it. Firefox and Safari do not create
device-bound sessions.

### Export from an incognito window, then close it

The difference between a session that dies in hours and one that lasts weeks, and nothing enforces it.

`__Secure-1PSIDTS` is a rotating freshness token on a single `__Secure-1PSID` login, and every consumer
that rotates it invalidates the value the others hold — two consumers is a race whose loser is refused
with `SESSION_COOKIE_INVALID`. Export from the browser you keep using and that browser goes on rotating
the login underneath this client.

An incognito window is a separate cookie space: sign in there, export, and **close the window once
pairing has finished**. Keep it open until then: if Google asks for a browser attestation (step 2), that
window is where you produce it. After that the login is left with one consumer. It is the one-writer rule from [AGENTS.md](AGENTS.md), applied a
level up to the login itself.

## 2. Pair with the phone

```ts
import { readFile, writeFile } from "node:fs/promises";
import { createInterface } from "node:readline/promises";
import {
  pairFromCookies, sessionFromPairing, serializeSessionFile, parseCookieJar,
  parseBrowserAttestation, BROWSER_ATTESTATION_SCRIPT, BROWSER_ATTESTATION_PAGE_URL,
  GOOGLE_ENDPOINTS, GOOGLE_WEB_API_KEY,
} from "gmessages";

const cookies = parseCookieJar(await readFile("./cookies.txt", "utf8")); // or the extension's JSON
const rl = createInterface({ input: process.stdin, output: process.stdout });

const result = await pairFromCookies({
  endpoints: GOOGLE_ENDPOINTS,
  apiKey: GOOGLE_WEB_API_KEY,
  cookies,
  fetchImpl: fetch,
  // Google refuses some accounts' sign-in without a browser attestation. When it does, this runs once:
  // open BROWSER_ATTESTATION_PAGE_URL in the signed-in window, paste BROWSER_ATTESTATION_SCRIPT into its
  // console, and paste the one line it prints back here. Read docs/ATTESTATION.md before you do.
  onAttestationRequired: async () => {
    console.log(`\nOpen ${BROWSER_ATTESTATION_PAGE_URL}, paste this into the console, press enter:\n`);
    console.log(BROWSER_ATTESTATION_SCRIPT);
    return parseBrowserAttestation(await rl.question("\nPaste the JSON it printed: "));
  },
  onVerification: async ({ emoji, numeric }) => {
    // This is your code. Press enter to continue — your phone then shows a pairing request with the
    // same code, which you approve there. (The phone can only display it after this step, by design.)
    // A table revision this build does not know is refused before this callback runs
    // (`UnsupportedVerificationRevisionError`), as Google's own client does; `emoji` is null only if
    // the table lookup itself fails, and `numeric` has never been shown to a handset.
    await rl.question(`Your code is ${emoji ?? numeric}. Press enter, then approve on the phone: `);
  },
});
rl.close();

await writeFile("./session.json", serializeSessionFile(sessionFromPairing(result)));
```

The phone shows the prompt inside Google Messages; the relay holds the attempt for about five minutes,
which is enough for a person and the point of the design. When this completes, `session.json` is a full
session and the cookies file has served its purpose. See [PAIRING.md](PAIRING.md) for what each step of
the sequence does and why.

## 3. Connect and receive

```ts
import { connect, messagesOf, describeMessage, GOOGLE_ENDPOINTS, GOOGLE_WEB_API_KEY, nodeFileStore } from "gmessages";

const client = await connect({
  endpoints: GOOGLE_ENDPOINTS,
  apiKey: GOOGLE_WEB_API_KEY,          // required: the relay 403s without it. Public web-client key, not a secret.
  ...(await nodeFileStore("./session.json")),  // reads the session blob; persists rotations atomically
  fetchImpl: fetch,
  onEvent: (event) => {
    if (event.kind !== "push") return;
    for (const message of messagesOf(event.update)) console.log(describeMessage(message));
  },
});

console.log("connected — text the phone's number from another phone to see a push arrive");
const reason = await client.finished(); // resolves when the stream dies, null on a clean stop()
console.log("stream ended:", reason);
```

Have someone text the account's number: the push arrives decoded, with text, sender and delivery state.
The session file is rewritten in place as cookies and tokens rotate, so the next `connect` resumes where
this one left off — **provided you reconnect before it goes stale.** A session stays alive only while
something keeps it rotating; left idle it dies within a couple of hours (the cookie jar) to a day (the
token), and you re-pair.

## Sending, when you are ready

List your conversations and pick the one to send to — by id, deliberately. (An earlier version of this
snippet sent to whichever thread happened to be most recent; a send is irreversible, so the target is
not a thing to let a sort order choose.)

```ts
import { sendMessage, listConversations } from "gmessages";

for (const c of await listConversations(client.operations, { count: 25 })) {
  console.log(c.conversationId, c.participants);
}

const conversationId = "..."; // paste the id you chose from the list above

await sendMessage(client.operations, {
  conversationId,
  text: "hello from gmessages",
  participantId: client.store.state.pairing!.device!.sourceId,
});
```

Two things to know first. **A send is real and irreversible** — SMS cannot be unsent, and this library
sends when called, with no confirmation step of its own; if your application needs one, that is your
layer's job, and [AGENTS.md](AGENTS.md) describes the seam built for it. And **the library never invents
a recipient**: a send goes to an existing conversation id, or through `getOrCreateConversation` with a
number you explicitly provide.

## Undoing everything

On the phone: Messages → Device pairing → unpair this device. The session dies instantly, whatever state
the files are in. Then delete your cookie export and `session.json`.
