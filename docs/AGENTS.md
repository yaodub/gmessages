# Using this from an agent

This library is a protocol client. It will send wherever it is told, to whoever it is told, as often as it
is told. That is the right behaviour for a protocol layer and the wrong behaviour for anything autonomous,
so this page is about the gap between the two — what an agent needs that is not on the wire, and how the
API is shaped to make that layer thin.

## What the wire does not give you

Four things, none of them a protocol concern:

**Permission.** Who may this agent message? A protocol client cannot answer that, and should not try. The
earlier research version of this library carried a hard-coded destination allowlist because it was being
developed against a real phone; that is dev safety, not library behaviour, and it was removed rather than
shipped. Something above has to decide.

**Identity.** Which account does the agent speak as, and who is the human behind it? A session file has one
identity baked in. An agent serving several people needs to know whose conversation it is in and answer as
the right party.

**Authorisation of an act.** Sending is irreversible; deleting more so. An agent needs a way to ask a human
before it does something that cannot be undone, and a record of having asked.

**Durability.** Cookies rotate, tokens expire, streams die. A long-running agent needs the session to
survive days, and needs somewhere to put it that outlives a process.

## How the API is shaped for that

Three deliberate choices, each of which makes the layer above thinner.

### Capabilities are free functions, not methods

```ts
await sendMessage(client.operations, { conversationId, text, participantId });
await sendReaction(client.operations, { messageId, emoji });
await updateConversation(client.operations, { conversationId, target, action });
```

Every capability takes a dispatcher and a flat argument object. That is already the shape of a tool
declaration, so exposing them to an agent is a table rather than thirty hand-written wrappers. A class with
thirty methods would need a wrapper each; this needs a loop.

One return-type convention to know: a mutation resolves with a small result object — `{ raw, ... }` —
where `raw` is the correlated response bytes and the named fields are what Google's own descriptors say
the reply carries (a send's server-assigned message id and status, a delete's success flag, an update's
success/error and its undo context). Fire-and-forget actions (mark read, typing, activity) resolve with
`void` once the relay has accepted the POST, because Google's client waits for nothing there. Still
confirm a write's effect by reading: a send by listing the thread, an archive by listing the folder. A
send that times out is NOT a send that failed — the relay accepted it and the phone may still act — so
never retry one blindly.

### `onEvent` is the push, decoded

An agent has to be woken by an inbound message rather than polling for one. `onEvent` delivers every decoded
event; `messagesOf` and `describeMessage` turn a push into an `InboundMessage` carrying text, attachments,
reactions, sender and delivery state. The consumer's job is to forward that into wherever the agent lives.

```ts
onEvent: (event) => {
  if (event.kind !== "push") return;
  // `messagesOf` has already decoded each one — it maps `describeMessage` internally.
  for (const message of messagesOf(event.update)) {
    if (isOwnMessage(message, myParticipantId)) continue;   // do not answer yourself
    deliver(message.text);
  }
}
```

### The gating seam is description, not enforcement

The library sends when called. `sendMessage(client.operations, params)` reaches the wire — there is no
approval parameter, no send mode, no environment variable. That is deliberate: a library that refuses to
send until it is configured not to is broken, and whether a particular send *should* happen is not a
question answerable at this layer. If a send needs gating, gate it above this library. Nothing inside
will do it for you.

What the library supplies instead is everything a policy layer needs to *describe* an act before a human
authorises it:

- **`NamedOperation.direction`** says whether an operation reads or mutates, straight from Google's own
  table, and `nameEvidence` states how each name was earned.
- **`OUTBOUND_DESPITE_READ_LABEL`** corrects the one place that table misleads: actions labelled READ
  whose effect another person can see. A typing indicator (action 12) is the observed case — direction
  alone would classify an outward-visible notification as a harmless query. Exported as data with its
  evidence stated, because a policy layer classifying calls by outward visibility needs the fact, not an
  enforcement opinion.
- **The plaintext builders** — `buildSendPlaintext`, `buildMediaSendPlaintext`, `buildDeletePlaintext`,
  `buildActivityPlaintext` and their siblings — construct an operation's request bytes without issuing
  anything, so a policy layer can build a call, inspect it and decide without touching the wire.

  Use them for **machine** checks: assert in a test that a call encodes the way you expect, or refuse to
  proceed when a builder throws on an empty id. Do not put their output in front of a person. Someone
  approving a send is answering "should this happen?", and that is answered by the recipient, the thread,
  whether this is a first message to that number, the attachment name, and **the entire message text** —
  never by the encoding of any of it.

  This paragraph used to say a preview should show what is going out "byte-for-byte". A consumer read that
  literally and shipped an approval prompt carrying 181 bytes of hex while truncating the message itself at
  80 characters, so the one thing the approver needed to read was the one thing they could not. Show the
  act, not the encoding, and never abbreviate the act.

In Cast this shows up as tool-level approval — an approver distinct from the requester, `expiresIn`,
`preview`, `filter`, `wasApproved` — sitting entirely outside this package.

## Where Cast fits

[Cast](https://github.com/yaodub/cast) is a self-hosted harness for multi-user Claude Code agents that run
as isolated container processes. It supplies exactly the four things above: per-channel identity, an
access-control layer over who may reach an agent and who an agent may reach, human-in-the-loop approval, and
per-agent state that outlives a process.

This client is Cast's protocol layer, published separately because the protocol work stands on its own. The
division is real rather than cosmetic: nothing in this package imports Cast, and nothing in it consults a
destination allowlist, a send gate, or an environment variable.

If you are building an agent that sends messages, the interesting problems are mostly in that upper layer,
not in this one. Sending an SMS is a solved problem after this library; deciding whether an autonomous
process *should* send one, to whom, and with what record, is not.

## A practical checklist

- Give each agent its own session store — `nodeFileStore(path)` per agent, or your own `onSessionUpdate`
  sink (KV, a row per agent). One writer per session: two agents sharing a store clobber each other's
  rotation, and the loser dies at a 401.
- A rejecting `onSessionUpdate` is non-fatal — the client keeps running on in-memory state (watch
  `onSessionError`), but the session then won't survive a restart, so a silently unwritable store loses
  your rotated cookies.
- Use `finished()` to learn why a stream died, and reconnect deliberately rather than looping blindly.
- Check `reportsDelivery(conversation.type)` before waiting for a delivery receipt. On an SMS thread none is
  coming, and an agent that waits will wait forever.
- Resolve a thread through `getOrCreateConversation` rather than searching a listing: the listing shows a
  saved contact's display name where you would look for a number.
