# Pairing

Cookies in, payload keys out. Pairing is what lets this client bootstrap itself instead of borrowing a
session a browser already established, and it needs nothing but a signed-in account's cookies and a person
holding the phone.

```ts
import { pairFromCookies, GOOGLE_ENDPOINTS, GOOGLE_WEB_API_KEY } from "gmessages";

const result = await pairFromCookies({
  endpoints: GOOGLE_ENDPOINTS,
  apiKey: GOOGLE_WEB_API_KEY,
  cookies,                           // a signed-in account's cookies, name → value
  fetchImpl: fetch,
  onVerification: async ({ emoji }) => {
    console.log(`confirm this on your phone: ${emoji}`);
    await waitForTheUser();          // awaited: finish must follow the confirmation, not race it
  },
});
// result.keys, result.tachyonToken, result.phoneRegistrationId, result.sessionId, …
```

That is the whole thing. The rest of this page is what it does and why each step is shaped the way it is —
worth reading before driving the sequence by hand, because every constraint below was found by a live
request being refused rather than by reading a descriptor.

`pairFromCookies` deliberately does not go through `connect()`. Connecting requires a pairing and creating
one is the point, so it assembles the transport, stream, framer and correlation itself, minus what a paired
session needs and this does not: no token refresh (sign-in mints one), no rotation (pairing takes seconds),
no payload cipher (the keys are the output).

## The sequence

```
1.  sign in                 cookies      -> Tachyon token, own device, the phone's registration id
2.  open the receive stream  token        -> the channel replies arrive on
3.  action 44 (init)         ClientInit   -> ServerInit
4.  show a person a code     auth key     -> they compare it on the handset and confirm
5.  action 45 (finish)       ClientFinished
6.  derive the keys          nextKey      -> the session's AES and HMAC keys
```

## 1. Sign in

```ts
const body = buildSignInGaiaRequest({ deviceUuid, nonce: crypto.getRandomValues(new Uint8Array(32)) });
const result = parseSignInGaiaResponse(await postPblite(signInUrl, body));
```

Authenticates on **cookies alone**, which is the whole point: no token and no prior pairing. It returns the
Tachyon token everything afterwards uses, this client's own device identity, and the phone's registration
id.

Where those cookies came from decides how long the resulting session lives. `__Secure-1PSIDTS` is a
rotating freshness token on one `__Secure-1PSID` login, and each consumer that rotates it invalidates the
value the others hold — two consumers on one login is a race whose loser is refused with
`SESSION_COOKIE_INVALID`. Export from an incognito window and close it and the paired client is the only
consumer left, which is what keeps a session coherent for weeks rather than hours. See
[QUICKSTART.md](QUICKSTART.md#export-from-an-incognito-window-then-close-it).

**The relay may refuse this call until it carries a browser attestation.** Since December 2026 some
accounts are answered `HTTP 403` with `TachyonError 49`. `pairFromCookies` then calls
`onAttestationRequired`, and retries sign-in once with what that returns: an attestation a person minted
in their own browser. Without the callback, pairing ends with `AttestationRequiredError`. What the
attestation is, the script that mints it, and what the library will not do are in
[ATTESTATION.md](ATTESTATION.md). Decide whether you are comfortable with it before you pair.

**Which phone.** The response lists the account's registrations, and an account can have more than one
phone among them: a second handset or tablet signed in to Messages is enough. The pairing is addressed
to the one Google's own client would choose, the enabled phone registration with the newest status
time. Pairing to any other completes, code and all, and is withdrawn by the phone a moment later. It
also means a session can end `unpaired` through nothing it did: when another device on the account
signs in to Messages and becomes the primary, the phone drops its web pairings, and the fix is to pair
again.

Three things about the request:

- **The device uuid must equal the session id** you use for every later request. Google's client derives one
  from the other, and they are the same value.
- **The auth header carries a config version.** Google's own builder omits it and the live relay answers
  `HTTP 400 TachyonError 1` without it. A differential against the builder argues for leaving it out; the
  wire disagrees, and the wire wins.
- **The token mode is 0**, which means the mode field is *absent* — a zero is a proto3 default and Google's
  serializer drops it. Mode 1 returns a device list and no token at all.

## 2. Open the receive stream — before step 3

This is an ordering constraint, not a convenience. The ServerInit arrives **on the stream**, correlated by
request id, not in the response to the POST. Send first and listen afterwards and the reply is simply gone,
which looks exactly like a request the relay ignored — the POST still answers `200`.

`pairFromCookies` opens it before sending anything. A caller driving the sequence by hand has to do the
same, and cannot use `connect()` for it, because connecting requires the pairing this is creating.

## 3. Action 44

```ts
const handshake = await beginHandshake();
const payload = buildPairingRequest({
  attemptId, ukey2Message: handshake.clientInit, startedAtMs: Date.now(), proposeVersions: true,
});
```

Sent **unencrypted** — the payload keys do not exist yet; establishing them is what this is for. That means
the payload rides at `OutgoingRPCData` **field 3**, not field 5: those are `unencryptedProtoData` and
`encryptedProtoData`, two different slots. Plaintext written to field 5 is read as ciphertext, so the POST
answers 200, the payload decodes to nothing, and the request never arrives.

Three more envelope requirements, each of which produces a confusing failure when missed:

| Requirement | What happens without it |
|---|---|
| `PAIRING_INIT_CHANNEL` (not the message channel) | accepted, never reaches the handset |
| mobile identity populated via `mobileIdentity(ownDevice)` | `HTTP 403` "The caller does not have permission" |
| destination = the phone's registration id | `HTTP 404` "Requested entity was not found" |

The mobile identity is the own device with its source id **lowercased**. That looks like a transcription
slip and is not.

## 4. The code a person compares

```ts
const secrets = await acceptServerInit(handshake, response.serverInit);
showToUser(emojiVerificationCode(secrets.authKey, response.verificationCodeVersion));
```

Both forms come from the first four bytes of the handshake's auth key. Neither side can choose that number,
which is the property the human comparison rests on: an interposed party cannot make both ends agree.

Init proposes verification-code revision 2, as Google's client does, and the init reply confirms 0, 1 or 2.
Each revision has its own emoji table (305, 308 and 307 entries), and the confirmed one selects the table.
`checkNegotiatedVersions` refuses a revision above 2 before any code is shown.

`numericVerificationCode` exists and has never been shown to a handset — every live pairing so far
displayed an emoji. Its rendering reproduces a rounding quirk in Google's own expression, deliberately.

Wait for the confirmation. The relay holds the message for five minutes (`PAIRING_TTL_MICROS`), which is
about how long a person takes.

## 5. Action 45

Same container, `proposeVersions: false` — the versions were settled on the init reply and re-proposing
argues with a closed negotiation. It travels on `PAIRING_FINISH_CHANNEL`, which differs from init.

```ts
buildPairingRequest({ attemptId, ukey2Message: secrets.clientFinished, startedAtMs,
  proposeVersions: false, attestationRevision: response.attestationRevision });
```

**The finish carries Google's attestation, at field 8.** It isn't a credential. It is a fixed sentence,
`PAIRING_ATTESTATION_NOTICE`, the same one Google's own web client sends:

> This is an undocumented API. Use or access of undocumented Google APIs without express authorization is
> prohibited per the Google API Terms of Service (https://developers.google.com/terms).

Since late August 2026 the relay refuses a finish without it: status 3, detail 32, reported as
`attestation-required`. That refusal arrives after the person has confirmed on the handset. By sending it,
the client states what Google's client states. Decide whether you are comfortable doing that before you pair.
The revision comes from the init reply (field 9). This build knows only revision 0, and
`checkNegotiatedVersions` refuses a higher one before any code is shown.

**Do not require the acknowledged flag here.** `checkPairingResponse(…, "finish")` deliberately ignores it:
Google's finish handler validates the attempt id and a zero status and never reads field 3. Requiring it
rejects a pairing the phone has already accepted, which is the worst moment to fail — the user has
confirmed and the keys are derivable.

## 6. Derive the keys

```ts
const keys = await derivePayloadKeys(secrets.nextKey, response.keyDerivationVersion);
```

Version 1 applies the rev-1 tail. Persist the keys with the token, the session id, the phone's registration
id and the cookie jar, and the session is live.

## What this rests on

One account, a handful of evenings. The channel per action and the mobile identity requirement were each
established by a single live pairing, and a second account could contradict either. The attestation has
been accepted four times, each minted in one Chromium-based browser. The primary-phone rule is Google's
own, read from its client. It was found on an account with two phones and has not yet paired one. `PROVENANCE.md`
collects the limits.
