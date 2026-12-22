// Verified offline: an injected blob sink and clock, so nothing here performs real I/O or real waiting.
// Every credential-shaped value is obviously fake. The pairing id is 2^53 + 1 on purpose: a store that
// lets it pass through JSON as a number rounds it silently.
//
// The store performs no I/O — persistence is the `onUpdate` callback. So the sink here captures the
// emitted blobs, and a "reload" is `SessionStore.create` over the last blob the sink received.

import { describe, expect, test } from "vitest";
import {
  DEFAULT_DEBOUNCE_MS,
  SessionStore,
  type PairingState,
  type SessionClock,
  type SessionStoreOptions,
} from "../src/session/persist.js";

class FakeClock implements SessionClock {
  now = 0;
  private nextId = 1;
  private timers = new Map<number, { at: number; fn: () => void }>();

  setTimeout(fn: () => void, ms: number): unknown {
    const id = this.nextId++;
    this.timers.set(id, { at: this.now + ms, fn });
    return id;
  }

  clearTimeout(timer: unknown): void {
    this.timers.delete(timer as number);
  }

  async advance(ms: number): Promise<void> {
    this.now += ms;
    const due = [...this.timers.entries()]
      .filter(([, t]) => t.at <= this.now)
      .sort((a, b) => a[1].at - b[1].at);
    for (const [id, t] of due) {
      this.timers.delete(id);
      t.fn();
    }
    await drain();
  }
}

function drain(): Promise<void> {
  return new Promise((resolve) => setImmediate(resolve));
}

/** Captures every emitted blob; can be made to reject to model a failing caller-side persist. */
class Sink {
  blobs: string[] = [];
  emits = 0;
  fail = false;
  readonly onUpdate = async (blob: string): Promise<void> => {
    this.emits += 1;
    if (this.fail) throw new Error("injected persist failure");
    this.blobs.push(blob);
  };
  get last(): string | undefined {
    return this.blobs.at(-1);
  }
}

function makeStore(initial?: string, debounceMs?: number) {
  const clock = new FakeClock();
  const sink = new Sink();
  const errors: unknown[] = [];
  const opts: SessionStoreOptions = {
    ...(initial === undefined ? {} : { initial }),
    onUpdate: sink.onUpdate,
    onError: (error) => errors.push(error),
    clock,
    ...(debounceMs === undefined ? {} : { debounceMs }),
  };
  return { sink, clock, errors, store: SessionStore.create(opts) };
}

const FAKE_PAIRING: PairingState = {
  tachyonToken: "FAKE-TACHYON-TOKEN",
  ecdsaRefreshKey: "FAKE-ECDSA-REFRESH-KEY",
  aesKey: "FAKE-AES-KEY",
  hmacKey: "FAKE-HMAC-KEY",
  pairingId: "9007199254740993", // 2^53 + 1
};

const FAKE_LAST_SEEN = "18446744073709551615"; // 2^64 - 1

// Presented cookies only: narrowJar drops anything else, so a fixture built from dropped cookies would
// narrow to {} and assert nothing.
const FAKE_JAR = {
  SAPISID: "FAKE-SAPISID",
  "__Secure-3PSID": "FAKE-3PSID",
  "__Secure-1PSIDTS": "FAKE-SIDTS-1",
};

const blobOf = (jar: object, pairing: unknown, lastSeen: unknown) =>
  JSON.stringify({ version: 1, jar, pairing, lastSeen });

describe("create / parse", () => {
  test("starts empty when no blob is given", () => {
    const { store, sink } = makeStore();
    expect(store.state).toEqual({ jar: {}, pairing: null, lastSeen: null });
    expect(sink.emits).toBe(0);
  });

  test("refuses corrupt JSON without echoing the contents", () => {
    let error: unknown;
    try {
      makeStore('{"jar": {"SID": "FAKE-LEAKABLE-VALUE"');
    } catch (e) {
      error = e;
    }
    expect(error).toBeInstanceOf(Error);
    expect(String(error)).toContain("not valid JSON");
    expect(String(error)).not.toContain("FAKE-LEAKABLE-VALUE");
  });

  test("refuses a 64-bit slot holding a bare JSON number instead of rounding it", () => {
    // By the time JSON.parse has run, 9007199254740993 is already 9007199254740992. The only honest
    // response is refusal; acceptance would persist a corrupted pairing identity.
    const bad = blobOf({}, { ...FAKE_PAIRING, pairingId: 9007199254740993 }, null);
    let error: unknown;
    try {
      makeStore(bad);
    } catch (e) {
      error = e;
    }
    expect(String(error)).toContain("does not match the session schema");
    expect(String(error)).toContain("pairing.pairingId");
    expect(String(error)).not.toContain("9007199254740992");
  });

  test("refuses an unknown version", () => {
    expect(() => makeStore(blobOf({}, null, null).replace('"version":1', '"version":2'))).toThrow(
      "does not match the session schema",
    );
  });

  test("narrows the jar on load: persistence is a boundary", () => {
    const { store } = makeStore(blobOf({ ...FAKE_JAR, SIDCC: "FAKE-COUNTER", NID: "FAKE-TRACKING" }, null, null));
    expect(store.state.jar).toEqual(FAKE_JAR);
  });
});

describe("the sign-in device id", () => {
  const DEVICE_ID = "messages-web-0f9c1b2a-3d4e-5f60-7182-93a4b5c6d7e8";

  test("a blob written before the id was kept loads, and reads as having none", () => {
    const { store } = makeStore(blobOf(FAKE_JAR, FAKE_PAIRING, null));
    expect(store.state.pairing).toEqual(FAKE_PAIRING);
    // Absent, not present-and-undefined: every reader tests for the key.
    expect(Object.hasOwn(store.state.pairing ?? {}, "signInDeviceId")).toBe(false);
  });

  test("survives a reload, and a token refresh's whole-pairing replacement", async () => {
    const { store, sink } = makeStore(blobOf(FAKE_JAR, { ...FAKE_PAIRING, signInDeviceId: DEVICE_ID }, null));
    expect(store.state.pairing?.signInDeviceId).toBe(DEVICE_ID);
    // What the session does on every refresh: spread the pairing, replace the token.
    store.setPairing({ ...store.state.pairing!, tachyonToken: "FAKE-TACHYON-TOKEN-2" });
    await store.flush();
    const reloaded = makeStore(sink.last);
    expect(reloaded.store.state.pairing).toEqual({
      ...FAKE_PAIRING,
      tachyonToken: "FAKE-TACHYON-TOKEN-2",
      signInDeviceId: DEVICE_ID,
    });
  });

  test("an empty or non-string id is refused, like every other pairing slot", () => {
    for (const bad of ["", 3, null]) {
      expect(() => makeStore(blobOf(FAKE_JAR, { ...FAKE_PAIRING, signInDeviceId: bad }, null))).toThrow(
        "does not match the session schema",
      );
    }
  });
});

describe("mutation and separability", () => {
  test("setJar narrows at the boundary", () => {
    const { store } = makeStore();
    store.setJar({ ...FAKE_JAR, SIDCC: "FAKE-COUNTER" });
    expect(store.state.jar).toEqual(FAKE_JAR);
  });

  test("swapping the jar preserves token, keys, pairing id and lastSeen across a reload", async () => {
    const { store, sink } = makeStore();
    store.setPairing(FAKE_PAIRING);
    store.setLastSeen(FAKE_LAST_SEEN);
    store.setJar(FAKE_JAR);
    await store.flush();

    const freshJar = {
      SAPISID: "FAKE-SAPISID-B",
      "__Secure-3PSID": "FAKE-3PSID-B",
      "__Secure-1PSIDTS": "FAKE-SIDTS-B",
    };
    store.setJar(freshJar);
    await store.flush();

    const reloaded = makeStore(sink.last);
    expect(reloaded.store.state.jar).toEqual(freshJar);
    expect(reloaded.store.state.pairing).toEqual(FAKE_PAIRING);
    expect(reloaded.store.state.lastSeen).toBe(FAKE_LAST_SEEN);
  });
});

describe("debounce", () => {
  test("a mutation produces exactly one emit, only after the interval", async () => {
    const { store, sink, clock } = makeStore();
    store.setJar(FAKE_JAR);
    await clock.advance(DEFAULT_DEBOUNCE_MS - 1);
    expect(sink.emits).toBe(0);
    await clock.advance(1);
    expect(sink.emits).toBe(1);
  });

  test("a burst produces one emit, not N", async () => {
    const { store, sink, clock } = makeStore();
    store.setJar(FAKE_JAR);
    store.setPairing(FAKE_PAIRING);
    store.setLastSeen("1");
    store.setLastSeen("2");
    store.setLastSeen(FAKE_LAST_SEEN);
    await clock.advance(DEFAULT_DEBOUNCE_MS);
    expect(sink.emits).toBe(1);
    expect((JSON.parse(sink.last ?? "{}") as { lastSeen?: string }).lastSeen).toBe(FAKE_LAST_SEEN);
  });

  test("the window is fixed: a late mutation does not extend it, and is included", async () => {
    const { store, sink, clock } = makeStore();
    store.setJar(FAKE_JAR);
    await clock.advance(DEFAULT_DEBOUNCE_MS - 100);
    store.setLastSeen(FAKE_LAST_SEEN);
    await clock.advance(100);
    expect(sink.emits).toBe(1);
    expect((JSON.parse(sink.last ?? "{}") as { lastSeen?: string }).lastSeen).toBe(FAKE_LAST_SEEN);
  });

  test("a mutation after an emit opens a new window", async () => {
    const { store, sink, clock } = makeStore();
    store.setJar(FAKE_JAR);
    await clock.advance(DEFAULT_DEBOUNCE_MS);
    expect(sink.emits).toBe(1);
    store.setLastSeen(FAKE_LAST_SEEN);
    await clock.advance(DEFAULT_DEBOUNCE_MS - 1);
    expect(sink.emits).toBe(1);
    await clock.advance(1);
    expect(sink.emits).toBe(2);
  });

  test("flush emits immediately and cancels the pending debounce", async () => {
    const { store, sink, clock } = makeStore();
    store.setJar(FAKE_JAR);
    await store.flush();
    expect(sink.emits).toBe(1);
    await clock.advance(DEFAULT_DEBOUNCE_MS);
    expect(sink.emits).toBe(1);
  });

  test("flush with nothing unwritten emits nothing", async () => {
    const { store, sink } = makeStore();
    await store.flush();
    expect(sink.emits).toBe(0);
  });

  test("the interval is injectable", async () => {
    const { store, sink, clock } = makeStore(undefined, 50);
    store.setJar(FAKE_JAR);
    await clock.advance(50);
    expect(sink.emits).toBe(1);
  });
});

describe("the emitted blob", () => {
  test("is a valid session blob that reloads to the same state", async () => {
    const { store, sink } = makeStore();
    store.setJar(FAKE_JAR);
    store.setPairing(FAKE_PAIRING);
    store.setLastSeen(FAKE_LAST_SEEN);
    await store.flush();

    const reloaded = makeStore(sink.last);
    expect(reloaded.store.state).toEqual(store.state);
    expect(reloaded.store.state.pairing?.pairingId).toBe("9007199254740993");
    expect(reloaded.store.state.lastSeen).toBe("18446744073709551615");
  });

  test("a state the loader would refuse is refused at emit time, not emitted", async () => {
    const { store, sink } = makeStore();
    store.setPairing({ ...FAKE_PAIRING, tachyonToken: "" });
    await expect(store.flush()).rejects.toThrow();
    expect(sink.emits).toBe(0);
  });
});

describe("persist failure", () => {
  test("a rejecting debounced onUpdate surfaces through onError", async () => {
    const { store, sink, clock, errors } = makeStore();
    sink.fail = true;
    store.setJar(FAKE_JAR);
    await clock.advance(DEFAULT_DEBOUNCE_MS);
    expect(errors).toHaveLength(1);
    expect(String(errors[0])).toContain("injected persist failure");
  });

  test("state stays dirty after a failure, so a later flush retries and succeeds", async () => {
    const { store, sink, clock, errors } = makeStore();
    sink.fail = true;
    store.setJar(FAKE_JAR);
    await clock.advance(DEFAULT_DEBOUNCE_MS);
    expect(errors).toHaveLength(1);
    expect(sink.blobs).toHaveLength(0);

    sink.fail = false;
    await store.flush();
    expect((JSON.parse(sink.last ?? "{}") as { jar?: Record<string, string> }).jar).toEqual(FAKE_JAR);
  });

  test("flush rejects when the emit fails", async () => {
    const { store, sink } = makeStore();
    sink.fail = true;
    store.setJar(FAKE_JAR);
    await expect(store.flush()).rejects.toThrow("injected persist failure");
  });
});
