// The two properties that make this a library rather than a harness, enforced rather than described.
//
// README and docs/AGENTS.md both claim this package holds no policy: it sends where it is told, and it
// reads no configuration of its own. A claim a reviewer can only verify by reading prose is worth less
// than one a grep settles, so both are checks that can fail.
//
// Deliberately short. An earlier version of this file asserted that directories deleted before the package
// existed were still absent, and two of its checks had been mangled into regexes matching the literal
// string "the environment" — they passed on every possible input. A check that cannot fail is worse than
// no check, because its green tick gets quoted as evidence.

import { describe, expect, test } from "vitest";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

const SRC = new URL("../src/", import.meta.url).pathname;

function sourceFiles(dir: string, acc: string[] = []): string[] {
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) sourceFiles(full, acc);
    else if (entry.endsWith(".ts") && !entry.endsWith(".d.ts")) acc.push(full);
  }
  return acc;
}

const FILES = sourceFiles(SRC).map((path) => ({
  rel: path.slice(SRC.length),
  text: readFileSync(path, "utf8"),
}));

describe("the library holds no policy", () => {
  test("nothing in src reads the environment", () => {
    // Configuration arrives as arguments. A library that behaves differently because a variable is set is
    // one a caller cannot reason about, and gating a send on one would put an operator decision into a
    // build. Code lines only, so prose about the rule does not trip it.
    const readers = FILES.filter((f) =>
      f.text
        .split("\n")
        .filter((l) => !l.trimStart().startsWith("//") && !l.trimStart().startsWith("*"))
        .some((l) => l.includes("process.env")),
    );
    expect(readers.map((f) => f.rel)).toEqual([]);
  });

  test("no destination allowlist exists anywhere", () => {
    // The concept rather than a particular file. Deciding who may be messaged belongs to the layer above,
    // and reintroducing it here would make the same mistake under a new name.
    const holders = FILES.filter((f) =>
      /ALLOWLIST|ALLOWED_DESTINATIONS|assertAllowedDestination/i.test(f.text),
    );
    expect(holders.map((f) => f.rel)).toEqual([]);
  });
});
