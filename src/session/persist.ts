import { z } from "zod";
import { narrowJar, type CookieJar } from "./cookies.js";

/**
 * The device this pairing speaks as. Field numbers are `authentication.Device`'s: userID 1,
 * sourceID 2, network 3.
 *
 * The relay wants this at the SendMessage body's field 1 for
 * data-plane actions; SUBSCRIBE is special-cased and does not need it, which is why a subscribe
 * works without it and an active read returns HTTP 400 "invalid argument".
 */
export interface DeviceIdentity {
  /** Decimal string, never a number: the id may exceed 2^53, same hazard as `pairingId`. */
  readonly userId: string;
  readonly sourceId: string;
  readonly network: string;
}

/**
 * The durable half of a session: the token and keys pairing established, plus the device ids. Secret.
 * Replaced as a unit; a jar swap leaves it untouched.
 */
export interface PairingState {
  readonly tachyonToken: string;
  readonly ecdsaRefreshKey: string;
  readonly aesKey: string;
  readonly hmacKey: string;
  /** Decimal string, never a number: may exceed 2^53. */
  readonly pairingId: string;
  /** Absent on a session that predates it; the reads that need it say so rather than guessing. */
  readonly device?: DeviceIdentity;
  /** Destination registration id, the SendMessage body's field 9. Optional for the same reason. */
  readonly destRegistrationId?: string;
  /**
   * The device id this client signed in as, whole: `messages-web-<uuid>`. Google's client keeps the same
   * value beside its token and sends it on every token refresh since its 2026-12-18 build. Absent on a
   * session written before it was kept; the refresh then goes out without one, as it always did.
   */
  readonly signInDeviceId?: string;
}

/** The whole of what a session file holds: the cookie jar, the pairing, and the resume cursor. */
export interface SessionState {
  readonly jar: CookieJar;
  readonly pairing: PairingState | null;
  /**
   * Stream-resumption cursor: the outer envelope's field 3 (int64 MICROseconds) of the most recent block
   * received. Decimal string, never a number: may exceed 2^53. The next long poll asks to resume from
   * `lastSeen - 1`.
   */
  readonly lastSeen: string | null;
}

/**
 * The filesystem an import/migration helper reads and writes through, injected so a caller supplies its
 * own. This is NOT the runtime persistence path — a live session persists through {@link SessionStore}'s
 * `onUpdate` blob callback, which touches no filesystem. This interface exists only for the one-shot
 * legacy-file migration (`importSession`).
 */
export interface SessionFs {
  /** Resolves null when the file does not exist. Any other failure throws — a permission error is not an empty session. */
  readFile(path: string): Promise<string | null>;
  /** Must be durable on resolve (fsync or equivalent): the store renames over the live file right after. */
  writeFile(path: string, data: string): Promise<void>;
  /** Must be an atomic rename: the temp-then-rename dance is what keeps a crash from truncating the only copy. */
  rename(from: string, to: string): Promise<void>;
}

export interface SessionClock {
  setTimeout(fn: () => void, ms: number): unknown;
  clearTimeout(timer: unknown): void;
}

export interface SessionStoreOptions {
  /**
   * The session as an opaque serialized blob — a `serializeSessionFile(...)` string, from wherever the
   * caller stored it. Absent means a fresh, unpaired session (pairing fills it in).
   */
  readonly initial?: string;
  /**
   * Called with the new serialized blob every time durable state changes (cookie rotation, token
   * refresh, cursor advance), debounced and coalesced to the latest. The caller persists it however it
   * likes — a file, a KV store, memory. The store performs NO I/O of its own; this is the whole sink.
   * The single-writer rule lives here: whatever consumes this blob must be the only writer of that slot,
   * or two sessions clobber each other.
   */
  readonly onUpdate: (session: string) => void | Promise<void>;
  readonly clock: SessionClock;
  /** Debounced updates happen off every call stack; a throwing/rejecting `onUpdate` surfaces here. */
  readonly onError?: (error: unknown) => void;
  readonly debounceMs?: number;
}

export const DEFAULT_DEBOUNCE_MS = 1000;

const DEVICE_SCHEMA = z.strictObject({
  userId: z.string().min(1),
  sourceId: z.string().min(1),
  network: z.string().min(1),
});

/** A parsed pairing with its optional keys absent rather than explicitly undefined. */
function toPairing(parsed: {
  tachyonToken: string;
  ecdsaRefreshKey: string;
  aesKey: string;
  hmacKey: string;
  pairingId: string;
  device?: { userId: string; sourceId: string; network: string } | undefined;
  destRegistrationId?: string | undefined;
  signInDeviceId?: string | undefined;
}): PairingState {
  return {
    tachyonToken: parsed.tachyonToken,
    ecdsaRefreshKey: parsed.ecdsaRefreshKey,
    aesKey: parsed.aesKey,
    hmacKey: parsed.hmacKey,
    pairingId: parsed.pairingId,
    ...(parsed.device ? { device: parsed.device } : {}),
    ...(parsed.destRegistrationId !== undefined
      ? { destRegistrationId: parsed.destRegistrationId }
      : {}),
    ...(parsed.signInDeviceId !== undefined ? { signInDeviceId: parsed.signInDeviceId } : {}),
  };
}

const PAIRING_SCHEMA = z.strictObject({
  tachyonToken: z.string().min(1),
  ecdsaRefreshKey: z.string().min(1),
  aesKey: z.string().min(1),
  hmacKey: z.string().min(1),
  pairingId: z.string().min(1),
  // Optional so an older file still loads: a session that predates the device identity
  // is not corrupt, it just cannot issue active reads, and the read path names that rather than
  // failing at the wire.
  device: DEVICE_SCHEMA.optional(),
  destRegistrationId: z.string().min(1).optional(),
  // Optional for the same reason as the two above: a file written before the id was kept still loads.
  signInDeviceId: z.string().min(1).optional(),
});

const FILE_SCHEMA = z.strictObject({
  version: z.literal(1),
  jar: z.record(z.string(), z.string()),
  pairing: PAIRING_SCHEMA.nullable(),
  lastSeen: z.string().min(1).nullable(),
});

/**
 * Parse a serialized session blob into {@link SessionState}, throwing on bad JSON or a shape this
 * library would refuse. Secret-safe: neither the JSON parse cause (V8 embeds a snippet of the input)
 * nor the schema's received values reach the message — issue paths and codes only.
 */
export function parseSessionFile(text: string): SessionState {
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    throw new Error("session blob: not valid JSON");
  }

  const result = FILE_SCHEMA.safeParse(data);
  if (!result.success) {
    const issues = result.error.issues.map((i) => `${i.path.join(".") || "$"} ${i.code}`).join(", ");
    throw new Error(`session blob: does not match the session schema (${issues})`);
  }

  return {
    jar: narrowJar(result.data.jar),
    // Rebuilt rather than passed through: zod types an optional key as `T | undefined`, and under
    // `exactOptionalPropertyTypes` an explicit `undefined` is not the same as an absent key. Spreading
    // conditionally keeps "this session has no device" as a MISSING field, which every reader tests for.
    pairing: result.data.pairing === null ? null : toPairing(result.data.pairing),
    lastSeen: result.data.lastSeen,
  };
}

/**
 * Holds session state in memory and emits the serialized blob as cookies and tokens rotate. `client.store`.
 *
 * It performs no I/O: persistence is the `onUpdate` callback the caller supplies (a file, a KV store,
 * memory), so the store is runtime-agnostic and never rewrites a file behind the caller's back. Whatever
 * consumes `onUpdate` must be the sole writer of that slot.
 */
export class SessionStore {
  private readonly onUpdate: (session: string) => void | Promise<void>;
  private readonly clock: SessionClock;
  private readonly onError: (error: unknown) => void;
  private readonly debounceMs: number;

  private current: SessionState;
  private dirty = false;
  private timer: unknown = null;
  private writeChain: Promise<void> = Promise.resolve();
  private closed = false;

  private constructor(options: SessionStoreOptions, state: SessionState) {
    this.onUpdate = options.onUpdate;
    this.clock = options.clock;
    this.onError = options.onError ?? (() => {});
    this.debounceMs = options.debounceMs ?? DEFAULT_DEBOUNCE_MS;
    this.current = state;
  }

  /** Build a store from an optional serialized blob. No I/O — the blob is already in hand. */
  static create(options: SessionStoreOptions): SessionStore {
    const state =
      options.initial === undefined ? { jar: {}, pairing: null, lastSeen: null } : parseSessionFile(options.initial);
    return new SessionStore(options, state);
  }

  get state(): SessionState {
    return this.current;
  }

  /** Swap the jar; token, keys, pairing id and lastSeen survive. Re-auth does not cost a re-pair. */
  setJar(jar: CookieJar): void {
    this.current = { ...this.current, jar: narrowJar(jar) };
    this.markDirty();
  }

  /** Replace the pairing (token and keys). The session's own refresh is the usual writer; this is for imports. */
  setPairing(pairing: PairingState): void {
    this.current = { ...this.current, pairing: { ...pairing } };
    this.markDirty();
  }

  /**
   * Advance the stream-resumption cursor, so a reconnect resumes rather than replays. `lastSeen` is the
   * decimal string of the envelope's field-3 microseconds; the caller passes every block's value and the
   * debounce coalesces them, so the blob trails the stream by at most `debounceMs`.
   */
  setLastSeen(lastSeen: string): void {
    this.current = { ...this.current, lastSeen };
    this.markDirty();
  }

  /** Write now if anything is unwritten, cancelling the pending debounce. Rejects on failure. */
  async flush(): Promise<void> {
    if (this.timer !== null) {
      this.clock.clearTimeout(this.timer);
      this.timer = null;
    }
    if (this.dirty) return this.queueWrite();
    // `writeChain` can never reject — it is `run.then(noop, noop)` so a failed debounced write does
    // not break the chain. Awaiting it alone would let flush report SUCCESS for a write that failed,
    // and `stop()` would then believe the newest cookies and token were persisted when they were lost.
    // A failed write sets `dirty` back to true, so re-checking after the chain settles both honours the
    // "rejects on failure" contract and re-attempts the write, propagating its real outcome.
    await this.writeChain;
    if (this.dirty) return this.queueWrite();
  }

  /**
   * Final write done; ignore every later mutation.
   *
   * A store has no other way to say "that was the last word". Work still in flight when `stop()` flushes
   * — a rotation response absorbing cookies, a refresh resolving with a new token — lands afterwards and
   * calls a setter, which re-dirties the store and arms a debounce timer nothing can cancel: the process
   * is held open past its own shutdown and the file is rewritten after the final flush.
   *
   * A chokepoint rather than a status check at each writer. The callers that mutate this store are
   * several and grow; the store's own closed flag cannot be forgotten by a new one.
   */
  close(): void {
    this.closed = true;
    if (this.timer !== null) {
      this.clock.clearTimeout(this.timer);
      this.timer = null;
    }
  }

  private markDirty(): void {
    // Silently ignored, not thrown: a late absorb is normal shutdown timing, not a caller error, and
    // the value it carries is one the next run re-fetches anyway.
    if (this.closed) return;
    this.dirty = true;
    if (this.timer !== null) return;
    // The window is fixed, not reset per mutation: a steady drip of rotations must not starve
    // the write, so the disk trails memory by at most debounceMs.
    this.timer = this.clock.setTimeout(() => {
      this.timer = null;
      if (!this.dirty) return;
      this.queueWrite().catch((error) => this.onError(error));
    }, this.debounceMs);
  }

  private queueWrite(): Promise<void> {
    const run = this.writeChain.then(() => this.performWrite());
    this.writeChain = run.then(noop, noop);
    return run;
  }

  private async performWrite(): Promise<void> {
    this.dirty = false;
    try {
      await this.onUpdate(serialize(this.current));
    } catch (error) {
      // Re-dirty so the next rotation re-emits; the session keeps running on in-memory state. A caller
      // that wants to observe persistence failures does so inside its own `onUpdate` (or via `onError`).
      this.dirty = true;
      throw error;
    }
  }
}

function serialize(state: SessionState): string {
  const file = {
    version: 1 as const,
    jar: state.jar,
    pairing: state.pairing,
    lastSeen: state.lastSeen,
  };
  // A file the loader would refuse must never reach disk.
  FILE_SCHEMA.parse(file);
  return `${JSON.stringify(file, null, 2)}\n`;
}

function noop(): void {}
