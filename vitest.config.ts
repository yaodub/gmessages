import { existsSync, readdirSync, readFileSync } from "node:fs";
import { defineConfig } from "vitest/config";

/**
 * Google's bundle is not redistributed, and the suites that check shapes against Google's own serializer
 * cannot run without it. That is the strongest evidence here and it cannot ship.
 *
 * The decision is made at COLLECTION time rather than inside the tests, because those files load the oracle
 * at module scope: a missing bundle throws during import, which FAILS the file instead of skipping it.
 * Excluding them from collection is the only way a fresh clone gets a clean run.
 *
 * The list is DERIVED by reading the test directory rather than maintained by hand. A hand-written list had
 * drifted both ways at once: it named a file that no longer existed, and it omitted three suites that do
 * load the oracle, so a fresh clone would have failed on exactly the promise this makes.
 */
const TEST_DIR = new URL("./test/", import.meta.url).pathname;
const BUNDLE = new URL("./capture/messagesweb-mw_b.js", import.meta.url).pathname;
const hasBundle = existsSync(BUNDLE);

const ORACLE_SUITES = readdirSync(TEST_DIR)
  .filter((name) => name.endsWith(".test.ts"))
  .filter((name) => /js-oracle|loadOracle|["'`][^"'`]*capture\//.test(readFileSync(TEST_DIR + name, "utf8")))
  .map((name) => `test/${name}`)
  .sort();

if (!hasBundle) {
  console.warn(
    `\n[oracle] capture/messagesweb-mw_b.js is absent, so ${ORACLE_SUITES.length} suites that check shapes ` +
      `against Google's own serializer are EXCLUDED:\n` +
      ORACLE_SUITES.map((s) => `[oracle]   ${s}`).join("\n") +
      `\n[oracle] PROVENANCE.md says which files to place under capture/ and how they are pinned.\n`,
  );
}

export default defineConfig({
  test: {
    include: ["test/**/*.test.ts"],
    exclude: hasBundle ? [] : ORACLE_SUITES,
    // The no-network guard is not optional equipment; see the file's header for why.
    setupFiles: ["test/no-network.setup.ts"],
  },
});
