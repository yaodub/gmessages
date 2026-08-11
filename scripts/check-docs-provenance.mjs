// Publish guard for the generated docs site, the exact analogue of check-dist-provenance.mjs.
//
// TypeDoc renders every `/** */` comment verbatim into HTML, so a comment carrying an internal marker
// reaches a browsable public page just as surely as one that leaks into the tarball. This scans the
// generated `docs-api/` tree for the same patterns the dist guard forbids, so a leak becomes a failed
// docs build rather than a shipped page nobody re-audits. Kept as its own file because the dist guard
// walks `.js`/`.d.ts` under `dist/` and this walks `.html` under `docs-api/`; the FORBIDDEN list is
// intentionally identical between the two.

import { readdirSync, readFileSync, statSync, existsSync } from "node:fs";
import { join } from "node:path";

const DOCS = new URL("../docs-api/", import.meta.url).pathname;

if (!existsSync(DOCS)) {
  console.error(`check-docs-provenance: ${DOCS} does not exist. Run \`pnpm run docs\` first.`);
  process.exit(1);
}

// Identical to check-dist-provenance.mjs. If one changes, change both — they guard the same secret
// against two different publish channels (the npm tarball and the docs site).
const FORBIDDEN = [
  /\bZone [ABC]\b/,
  /@measured\b/,
  /\bmw_[a-z_]+:\d{3,}/,
  /\bcharter\b/i,
  /\blibgm\b/i,
  /\bAGPL\b/,
  /NOT derived from Google/i,
  /zero reference content/i,
];

function walk(dir) {
  const out = [];
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) out.push(...walk(path));
    else if (path.endsWith(".html")) out.push(path);
  }
  return out;
}

const hits = [];
for (const file of walk(DOCS)) {
  const lines = readFileSync(file, "utf8").split("\n");
  lines.forEach((line, i) => {
    for (const pattern of FORBIDDEN) {
      if (pattern.test(line)) hits.push(`${file.slice(DOCS.length)}:${i + 1}  ${line.trim().slice(0, 160)}`);
    }
  });
}

if (hits.length > 0) {
  console.error(
    `\ncheck-docs-provenance: ${hits.length} internal-marker line(s) in the generated docs.\n` +
      `These would leak development bookkeeping onto the public docs site. The comment they came from is a\n` +
      `source comment TypeDoc rendered — reword it at the source, the way check-dist-provenance directs\n` +
      `for the tarball.\n\n` +
      hits.map((h) => `  ${h}`).join("\n") +
      "\n",
  );
  process.exit(1);
}
console.log(`check-docs-provenance: clean (${walk(DOCS).length} HTML files scanned).`);
