// The one piece of the persistence path that does real side-effecting I/O: reading the blob and writing
// it back atomically at 0600. Verified against real temp files (no network, no account), because the
// store's own logic is covered in persist.test.ts against a blob sink.

import { afterEach, describe, expect, test } from "vitest";
import { mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { nodeFileStore } from "../src/session/node-file-store.js";

const madeDirs: string[] = [];

async function tmpDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), "gm-store-"));
  madeDirs.push(dir);
  return dir;
}

async function tmpPath(): Promise<string> {
  return join(await tmpDir(), "session.json");
}

afterEach(async () => {
  for (const dir of madeDirs.splice(0)) await rm(dir, { recursive: true, force: true });
});

describe("nodeFileStore", () => {
  test("session is undefined when the file does not exist", async () => {
    const { session } = await nodeFileStore(await tmpPath());
    expect(session).toBeUndefined();
  });

  test("session is the file contents when it exists", async () => {
    const path = await tmpPath();
    await writeFile(path, "BLOB-ONE");
    expect((await nodeFileStore(path)).session).toBe("BLOB-ONE");
  });

  test("onSessionUpdate writes the blob, readable back and by a reopened store", async () => {
    const path = await tmpPath();
    const { onSessionUpdate } = await nodeFileStore(path);
    await onSessionUpdate("BLOB-TWO");
    expect(await readFile(path, "utf8")).toBe("BLOB-TWO");
    expect((await nodeFileStore(path)).session).toBe("BLOB-TWO");
  });

  test("the written file is 0600 regardless of umask", async () => {
    const path = await tmpPath();
    await (await nodeFileStore(path)).onSessionUpdate("SECRET");
    expect((await stat(path)).mode & 0o777).toBe(0o600);
  });

  test("a later update overwrites atomically and leaves no temp behind", async () => {
    const path = await tmpPath();
    const { onSessionUpdate } = await nodeFileStore(path);
    await onSessionUpdate("FIRST");
    await onSessionUpdate("SECOND");
    expect(await readFile(path, "utf8")).toBe("SECOND");
    await expect(stat(`${path}.tmp`)).rejects.toMatchObject({ code: "ENOENT" });
  });

  test("re-seeding an existing 0600 temp still ends at 0600 (mode not inherited from a stale temp)", async () => {
    const path = await tmpPath();
    // Strand a world-readable temp, as a crashed write would.
    await writeFile(`${path}.tmp`, "stale", { mode: 0o644 });
    await (await nodeFileStore(path)).onSessionUpdate("FRESH");
    expect((await stat(path)).mode & 0o777).toBe(0o600);
  });

  test("a non-ENOENT read error propagates: a directory is not an empty session", async () => {
    // readFile on a directory throws EISDIR, which is not "no file" — it must reject, not read as undefined.
    await expect(nodeFileStore(await tmpDir())).rejects.toThrow();
  });
});
