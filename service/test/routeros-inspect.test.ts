import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { loadGitCatalog, loadInstalledCards, type PageReader, type ToolResult } from "../src/core/routeros-inspect.js";
import type { Snapshot, GitFile } from "../src/core/github.js";

const url = "https://example.com/store.yaml";
const output = (value: unknown): ToolResult => ({ content: [{ type: "text", text: JSON.stringify(value) }] });
const entry = (id: string) => ({ ".id": id, name: "A-test", yaml: "name: A-test\nservices: {}", "app-store-url": url });

test("reads pinned Git catalog blob and verifies its hash", async () => {
  const bytes = Buffer.from("- name: A-test\n  services:\n    main:\n      image: ghcr.io/example/app:1\n");
  const sha = createHash("sha1").update(`blob ${bytes.length}\0`).update(bytes).digest("hex");
  const file: GitFile = { sha, mode: "100644" };
  const snapshot: Snapshot = { head: "a".repeat(40), tree: "b".repeat(40), files: new Map([["store.yaml", file]]) };
  const catalog = await loadGitCatalog({ snapshot: async () => snapshot, read: async () => bytes });
  assert.equal(catalog.commit, snapshot.head);
  assert.equal(catalog.cards[0].name, "A-test");
  await assert.rejects(loadGitCatalog({ snapshot: async () => snapshot, read: async () => Buffer.from("tampered") }), /Контрольная сумма/);
});

test("reads all pages when size truncation continues and filters by store URL", async () => {
  const calls: number[] = [];
  const pages = [
    { offset: 0, items: [entry("*1"), { ...entry("*2"), "app-store-url": "https://another.example/store.yaml" }], has_more: true, next_offset: 2, truncated_for_size: true },
    { offset: 2, items: [entry("*3")], has_more: false, next_offset: null, truncated_for_size: false },
  ];
  const read: PageReader = async offset => { calls.push(offset); return output(offset === 0 ? pages[0] : pages[1]); };
  const cards = await loadInstalledCards(read, url);
  assert.deepEqual(calls, [0, 2]);
  assert.deepEqual(cards.map(item => item.id), ["*1", "*3"]);
});

test("fails closed on incomplete pages, missing YAML, duplicate IDs, and remote errors without leaking responses", async () => {
  await assert.rejects(loadInstalledCards(async () => output({ items: [entry("*1")], has_more: false, truncated_for_size: true }), url), /неполный/);
  await assert.rejects(loadInstalledCards(async () => output({ items: [entry("*1")], has_more: true, next_offset: 5 }), url), /пагинация/);
  const missing = { ".id": "*1", name: "A-test", "app-store-url": url };
  await assert.rejects(loadInstalledCards(async () => output({ items: [missing], has_more: false }), url), /отсутствует/);
  await assert.rejects(loadInstalledCards(async () => output({ items: [entry("*1"), entry("*1")], has_more: false }), url), /изменился/);
  await assert.rejects(loadInstalledCards(async () => ({ isError: true, content: [{ type: "text", text: "private-fixture-password" }] }), url), error => {
    assert.ok(error instanceof Error);
    assert.ok(!error.message.includes("private-fixture-password"));
    return true;
  });
});
