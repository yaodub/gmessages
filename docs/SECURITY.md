# Security

What this library holds on your behalf, what a leak of it means, and the one control that always works.

## The session file is an account credential, not a message credential

`session.json` (and any `cookies.json` you created while pairing) contains:

- **Master Google session cookies.** These are NOT scoped to Messages. They are the same cookies your
  browser holds for the whole account — the set that authenticates Gmail, Drive, and everything else on
  that login.
- **The Tachyon token and payload keys** (AES, HMAC, and the ECDSA refresh key). These are what let a
  holder be this paired device: read every conversation, and send as you.

A leak of the session file is therefore **full account compromise**, not "someone can see my texts."
Treat it exactly like a password file:

- Keep it out of version control. Add `session.json` and `cookies.json` to `.gitignore` before pairing,
  not after.
- Keep it out of logs, error reports, and pasted debug output. `RotationEvent` and `DeathReason` are safe
  to log — events are redacted at the boundary and carry cookie *names* at most, never values — but the
  store's contents are not.
- Restrict it on disk (`chmod 600`), and prefer a disk that is encrypted at rest.

## Where the credentials go

Wherever you point the client — which is the caveat inside "only to Google". The library sends the jar
and token exclusively to the endpoints you pass to `connect`; there is no telemetry, no third-party
call, and nothing in the package phones anywhere else. But **the `Endpoints` object and `fetchImpl` you
supply are the trust boundary, and the library does not police them**: it performs no host validation,
so an `Endpoints` value pointing anywhere other than `GOOGLE_ENDPOINTS` receives the full credential,
and a wrapped `fetchImpl` sees every request in the clear. That is by design — the seam is what makes
the library testable and auditable — and it means those two values deserve the same care as the session
file itself: construct them from constants, never from configuration an untrusted party can influence.

This is checkable rather than promised: every request the client makes passes through the single
`fetchImpl` function you supply, so wrapping it gives you a complete audit log of every URL touched.

`GOOGLE_WEB_API_KEY` is not a secret: it is the public web-client identifier every browser receives from
messages.google.com, carries no account, and grants nothing alone.

## The kill switch

On the phone: **Messages → Device pairing → unpair this device.** This revokes the pairing at Google's
end instantly and unconditionally — it works even if the session file is stolen, even if the machine
holding it is gone. If anything ever looks wrong, unpair first and investigate second. Deleting the local
files afterwards is cleanup, not revocation.

Cookies also rotate as the session runs, so an old copy of the file decays on its own — but decay is not
revocation. Unpair.

## What the library will do without asking

Everything it is told to. `sendMessage` sends when called; there is no built-in confirmation, allowlist,
or rate limit, because whether a send should happen is the calling application's decision — see
[AGENTS.md](AGENTS.md) for the seam built for that layer. If you are building anything autonomous, put a
human in that seam before the first real send, not after.

## Reporting

Vulnerabilities in this library: open a GitHub security advisory on the repository. Behaviour of Google's
service itself is Google's to fix, via their own programs.
