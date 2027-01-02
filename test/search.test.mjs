import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { initDrive, searchDrive, writeDriveFile } from "../src/drive-engine.mjs";
import { parseMarkdownFrontmatter, searchDriveDirectory } from "../src/search.mjs";

function makeTempEnv() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "hivra-drive-search-"));
  const homeDir = path.join(root, "home");
  const configRoot = path.join(homeDir, ".config", "hivra", "drives");
  fs.mkdirSync(homeDir, { recursive: true });
  return { root, homeDir, configRoot, cleanup: () => fs.rmSync(root, { recursive: true, force: true }) };
}

test("BM25 + frontmatter search matches non-contiguous multi-word queries and boosts YAML frontmatter", () => {
  const ctx = makeTempEnv();
  try {
    initDrive({ name: "search-bm25", homeDir: ctx.homeDir, configRoot: ctx.configRoot });
    const opts = { drive: "search-bm25", homeDir: ctx.homeDir, configRoot: ctx.configRoot };

    writeDriveFile({
      ...opts,
      path: "docs/auth-architecture.md",
      content: [
        "---",
        "title: OAuth Authentication Architecture",
        "tags: [security, token, oauth]",
        "summary: Bearer token rotation and authentication verification",
        "---",
        "",
        "# Flow",
        "Clients authenticate via PKCE and refresh their bearer token every hour.",
        "",
      ].join("\n"),
    });
    writeDriveFile({
      ...opts,
      path: "docs/notes.md",
      content: "General notes about authentication systems and a short mention of token format at the end.\n",
    });
    writeDriveFile({
      ...opts,
      path: "docs/unrelated.md",
      content: "Completely unrelated gardening checklist.\n",
    });

    // Multi-word non-contiguous query works in default keyword (BM25) mode
    const bm25 = searchDrive({ ...opts, query: "authentication token" });
    assert.ok(bm25.matches.length >= 2);
    assert.equal(bm25.matches[0].path, "docs/auth-architecture.md", "Frontmatter title+tags doc should rank first");
    assert.ok(typeof bm25.matches[0].score === "number" && bm25.matches[0].score > bm25.matches[1].score);
    assert.equal(bm25.matches[0].frontmatter?.title, "OAuth Authentication Architecture");
    assert.deepEqual(bm25.matches[0].frontmatter?.tags, ["security", "token", "oauth"]);

    // Exact mode requires contiguous substring
    const exactMiss = searchDrive({ ...opts, query: "authentication token", mode: "exact" });
    assert.equal(exactMiss.matches.length, 0);
    const exactHit = searchDrive({ ...opts, query: "bearer token every hour", mode: "exact" });
    assert.equal(exactHit.matches.length, 1);
    assert.equal(exactHit.matches[0].path, "docs/auth-architecture.md");

    // Regex mode still works cleanly
    const regexHit = searchDrive({ ...opts, query: "PKCE.*refresh", mode: "regex" });
    assert.equal(regexHit.matches.length, 1);
    assert.equal(regexHit.matches[0].path, "docs/auth-architecture.md");
  } finally {
    ctx.cleanup();
  }
});

test("parseMarkdownFrontmatter parses inline and multi-line YAML lists safely and excludes secrets/binary files", () => {
  const parsed = parseMarkdownFrontmatter([
    "---",
    'title: "Release Checklist"',
    "tags:",
    "- ops",
    "  - release",
    "---",
    "Body content",
  ].join("\n"));
  assert.deepEqual(parsed.frontmatter, {
    title: "Release Checklist",
    tags: ["ops", "release"],
  });
  assert.equal(parsed.bodyStartLine, 6);

  // Horizontal rules without valid frontmatter keys must NOT drop body lines between --- delimiters
  const hrOnly = parseMarkdownFrontmatter("---\nImportant section text\n---\nFooter\n");
  assert.equal(hrOnly.frontmatter, null);
  assert.equal(hrOnly.bodyStartLine, 0);

  const ctx = makeTempEnv();
  try {
    const info = initDrive({ name: "search-guard", homeDir: ctx.homeDir, configRoot: ctx.configRoot });
    fs.writeFileSync(path.join(info.mountPath, ".env"), "AUTH_TOKEN=supersecret\n");
    fs.writeFileSync(path.join(info.mountPath, "docs", "bin.dat"), Buffer.from([0, 1, 2, 65, 66, 0]));
    const res = searchDriveDirectory({ mountPath: info.mountPath, query: "supersecret" });
    assert.equal(res.matches.length, 0);

    // Token match on path ("auth") must outrank pure substring match ("author")
    writeDriveFile({ drive: "search-guard", path: "docs/auth/index.md", content: "# Index\nOverview\n", homeDir: ctx.homeDir, configRoot: ctx.configRoot });
    writeDriveFile({ drive: "search-guard", path: "docs/bio.md", content: "The author wrote a book.\n", homeDir: ctx.homeDir, configRoot: ctx.configRoot });
    const rankRes = searchDrive({ drive: "search-guard", query: "auth", homeDir: ctx.homeDir, configRoot: ctx.configRoot });
    assert.equal(rankRes.matches[0].path, "docs/auth/index.md");
  } finally {
    ctx.cleanup();
  }
});
