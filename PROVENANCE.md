# Provenance

Every protocol shape here comes from one of two places: descriptors recovered from Google's own web
bundle, or the observed behaviour of a live account. Which one is recorded per shape, by directory —
`proto/` is generated from the descriptors and `proto-measured/` holds the handful of shapes the
descriptors do not describe, so a measured shape never sits in the descriptor-derived tree and blurs
which is which.

## What is mechanically verified

Google's client ships a descriptor-driven binary serializer. The suite loads it, plants one
type-appropriate value in one field at a time, asks Google's own code to serialize, and reads back the tag
Google emits. Two directions are asserted: a field the descriptor supplies must return the recorded wire
type, and a field number the descriptor never mentions must produce nothing, which is what catches a shape
that invented a slot.

```
descriptor oracle     193 messages,  769 fields, 0 mismatched, 0 unchecked
codec differential     904 slots,  0 failed
```

Verified against Google's client build 20260918 (`capture/MANIFEST.json`). Against the previous pin,
20260730, the counts were 298 messages / 1269 fields and 30,218 slots; they fell because Google deleted
whole client subsystems between the two builds (the message-store, Fi and people-list services, and their
request types), not because any shape this library uses moved — the structural diff of the two builds
found only additive fields.

These two counts are stable — they move only when a protocol shape does. The suite total is deliberately
not quoted: it changes on every test added, and a hand-copied number in a seldom-published doc is stale
more often than not. `pnpm test` reports it, and reports which suites are skipped when Google's bundle is
absent.

The differential is a codec check rather than a schema check, and the distinction is worth keeping.
Google's `toJSON` rewrites booleans identically regardless of declared type, so a wrong field number is
invisible to it. Those 904 agreeing slots say the codec is right, not that the shapes are. The oracle is
what says the shapes are.

## Reproducing it

Google's bundle is not redistributed — it is Google's code, not ours to ship. What is committed is
`capture/MANIFEST.json`: the URL, the client and server versions, and a SHA-256 and byte count for every
file the suites read.

To reproduce, fetch the bundle from the pinned URL and populate `capture/` as the manifest describes:

- the modules in `modules`, as fetched, alongside a `bundle_url.txt` holding the `bundleUrlFile` value
- a beautified copy of the four modules in `pretty`, under `capture/pretty/`

The oracle navigates the beautified copies for four modules and the raw bytes for the rest, which is why
both are pinned. A mismatch on a `pretty` hash means your beautifier differs from the one used here rather
than that the bundle differs, and the raw hashes are what pin Google's actual bytes.

Without those files the oracle suites are excluded from collection, so a fresh clone reports them skipped
rather than passing vacuously.

The URL embeds a content hash and changes on every Google build, which cuts both ways. The pinned URL keeps
serving the exact bytes that were verified, and the minified symbol names the oracle navigates by will move
on a rebuild. That asymmetry is worth internalising: **wire field numbers are stable**, because protobuf
compatibility is why field numbers exist, while **minified symbols churn every release**. The shapes
outlive the oracle that checks them. On a Google rebuild, expect the oracle to need its coordinates
re-pointed and expect the client to keep working. A symbol that fails to resolve means re-point the name,
not that the protocol changed.

## The limits

- Everything established by observation rests on **one account**, at one time. A second could contradict
  any of it.
- Roughly twenty protocol actions are unimplemented, deliberately. Each would be an unverified shape.
- Pairing has completed against a live account, emoji confirmed on the handset, keys derived at key
  derivation version 1. The role marker that identifies a phone, the channel each action travels on, and
  the requirement that the mobile identity be populated were each found by a request being refused rather
  than by reading a descriptor, on that one account.
- The numeric verification code is implemented and has never been shown to a phone. Every live pairing so
  far displayed an emoji, so whether a handset accepts the numeric form is untested.
- Nothing here has run unattended for long. Reconnect and cookie rotation work and are unproven over days.
