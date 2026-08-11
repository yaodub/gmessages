// The Node adapter for the runtime session store: read the blob once, write updates back atomically 0600.
//
// This is the batteries-included persistence for the common "session on local disk" case. The library
// core takes an opaque blob and an `onSessionUpdate` callback and touches no filesystem of its own; this
// wires both to a file. Lambda/edge/browser callers skip this and wire `session`/`onSessionUpdate` to
// their own store (KV, IndexedDB, memory).

import { open, readFile, rename } from "node:fs/promises";

function isMissingFile(error: unknown): boolean {
  return typeof error === "object" && error !== null && "code" in error && error.code === "ENOENT";
}

/**
 * Read a session blob from `path` (or `undefined` when the file does not exist) and return it beside an
 * `onSessionUpdate` that writes new blobs back atomically at mode 0600. Spread both into {@link connect}:
 *
 * ```ts
 * const client = await connect({ ...(await nodeFileStore("./session.json")), endpoints, apiKey, fetchImpl });
 * ```
 *
 * The file holds account-wide credentials, so it is written 0600 and through a temp-then-rename, so a
 * crash cannot truncate the only copy. Run ONE writer per path — two live sessions on one file clobber
 * each other (the store's single-writer rule, now yours to honour).
 */
export async function nodeFileStore(path: string): Promise<{
  /** The stored blob, or `undefined` when the file does not exist. Spread as `connect`'s `session`. */
  readonly session: string | undefined;
  /** Writes a new blob back atomically at 0600. Spread as `connect`'s `onSessionUpdate`. */
  readonly onSessionUpdate: (blob: string) => Promise<void>;
}> {
  let session: string | undefined;
  try {
    session = await readFile(path, "utf8");
  } catch (error) {
    if (!isMissingFile(error)) throw error; // a permission error is not an empty session
    session = undefined;
  }

  const temp = `${path}.tmp`;
  const onSessionUpdate = async (blob: string): Promise<void> => {
    // 0600 on the temp is what `rename` carries onto the live file; the `chmod` covers a pre-existing temp
    // that "w" truncates without re-setting the mode. `sync` before `rename` so a power loss cannot leave
    // the renamed file present but empty.
    const handle = await open(temp, "w", 0o600);
    try {
      await handle.chmod(0o600);
      await handle.writeFile(blob, "utf8");
      await handle.sync();
    } finally {
      await handle.close().catch(() => {});
    }
    await rename(temp, path);
  };

  return { session, onSessionUpdate };
}
