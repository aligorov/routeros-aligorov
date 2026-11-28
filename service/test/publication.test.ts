import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync, existsSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import YAML from "yaml";
import { z } from "zod";
import { appEntry, buildStoreFiles } from "../src/core/build-store.js";
import { ChangedHead, type GitFile, type GitWrite, type Snapshot, type StoreRepository } from "../src/core/github.js";
import { localPublish, manualOperation } from "../src/core/publisher-local.js";
import { blobSha, publishOperation, type Operation } from "../src/core/publisher.js";

const url = "https://example.invalid";
const manifest = (name: string) => `name: ${name}\nservices:\n  main:\n    image: fixture/demo:1\n`;
const add = (name: string): Operation => ({ kind: "add", name, files: { "app.yaml": manifest(name) } });
function git(cwd: string, ...args: string[]) {
  return execFileSync("git", args, { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
}
function file(root: string, rel: string, data: string) {
  mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
  writeFileSync(path.join(root, rel), data);
}

test("isolated local staging, failed push receipt, retries, manual update and rejected delete", async () => {
  const root = mkdtempSync(path.join(os.tmpdir(), "store-publish-test-"));
  try {
    const work = path.join(root, "work");
    const remote = path.join(root, "remote.git");
    git(root, "init", "--bare", "-b", "main", remote);
    git(root, "init", "-b", "main", work);
    git(work, "config", "user.name", "Fixture");
    git(work, "config", "user.email", "fixture@example.invalid");
    git(work, "config", "commit.gpgsign", "false");
    git(work, "config", "core.hooksPath", "/dev/null");
    file(work, "apps/one/app.yaml", manifest("one"));
    file(work, "apps/one/README.md", "baseline");
    git(work, "add", "apps");
    git(work, "commit", "-m", "seed");
    git(work, "remote", "add", "origin", remote);
    git(work, "push", "-u", "origin", "main");

    file(work, "apps/one/README.md", "local edit");
    file(work, "other.txt", "staged edit");
    git(work, "add", "other.txt");
    const before = git(work, "status", "--porcelain");
    const sole = { kind: "remove", name: "one" } as const;
    await assert.rejects(localPublish(work, url, sole, "delete"), /нет ни одного/);
    assert.equal(git(work, "status", "--porcelain"), before);
    assert.equal(readFileSync(path.join(work, "apps/one/README.md"), "utf8"), "local edit");
    const op = add("A-demo");
    git(remote, "config", "receive.denyNonFastForwards", "true");
    // An offline bare remote can reject the incoming objects without network or credentials.
    git(remote, "config", "receive.maxInputSize", "1");
    await assert.rejects(localPublish(work, url, op, "add"), /ожидает отправки/);
    const pending = git(work, "for-each-ref", "--format=%(objectname)", "refs/store-combine/pending/");
    assert.match(pending, /^[0-9a-f]{40}$/);
    git(remote, "config", "--unset", "receive.maxInputSize");
    const delivered = await localPublish(work, url, op, "add");
    assert.equal(delivered.commit, pending.slice(0, 7));
    assert.equal(git(remote, "rev-parse", "main"), pending);
    assert.equal(git(work, "status", "--porcelain"), before);
    assert.equal(git(remote, "show", "main:apps/one/README.md"), "baseline");
    assert.equal(git(remote, "ls-tree", "--name-only", "main", "other.txt"), "");
    assert.equal((await localPublish(work, url, op, "add")).commit, "");
    assert.equal(git(remote, "rev-list", "--count", "main"), "2");
    assert.deepEqual(YAML.parse(git(remote, "show", "main:store.yaml")).map((a: {name: string}) => a.name), ["A-demo", "one"]);
    const edits = await manualOperation(work, "one");
    await localPublish(work, url, edits, "manual");
    assert.equal(git(remote, "show", "main:apps/one/README.md"), "local edit");
    assert.equal((await localPublish(work, url, edits, "manual")).commit, "");
    assert.equal(existsSync(path.join(work, "other.txt")), true);
  } finally { rmSync(root, { recursive: true, force: true }); }
});

test("rebuild uses pinned manifests and retries a branch conflict; a repeated update is a no-op", async () => {
  let head = "first";
  const paths = new Map<string, Buffer>([["apps/one/app.yaml", Buffer.from(manifest("one"))]]);
  const objects = new Map<string, Buffer>();
  let attempts = 0;
  const repo: StoreRepository = {
    async snapshot() {
      const files = new Map<string, GitFile>();
      for (const [p, data] of paths) {
        const sha = blobSha(data);
        objects.set(sha, data);
        files.set(p, { sha, mode: "100644" });
      }
      return { head, tree: head, files };
    },
    async read(_p, f) { return objects.get(f.sha)!; },
    async commit(base: Snapshot, writes: GitWrite[], removes: string[]) {
      attempts++;
      if (attempts === 1) {
        head = "concurrent";
        paths.set("apps/two/app.yaml", Buffer.from(manifest("two")));
        throw new ChangedHead();
      }
      assert.equal(base.head, head);
      for (const w of writes) paths.set(w.path, w.data);
      for (const p of removes) paths.delete(p);
      head = "delivered";
      return head;
    },
  };
  await publishOperation(repo, add("A-demo"), "add", url);
  const again = await publishOperation(repo, add("A-demo"), "add", url);
  assert.equal(attempts, 2);
  assert.equal(again.commit, "");
  assert.deepEqual(YAML.parse(paths.get("store.yaml")!.toString()).map((a: {name: string}) => a.name), ["A-demo", "one", "two"]);
});

test("canonical output preserves YAML scalar types and rejects port conflicts and missing icons", () => {
  const app = { dir: "one", files: ["app.yaml", "icon.png"], yaml: manifest("one") + '    environment:\n      SWITCH: "on"\n    ports:\n      - 7000:80:udp\n' };
  const rendered = buildStoreFiles([app], url);
  assert.ok(rendered["store.yaml"].includes("SWITCH: 'on'"));
  assert.equal(rendered["store.yaml"], rendered["default.yaml"]);
  assert.equal(appEntry("one", app.yaml).manifest.name, "one");
  assert.doesNotThrow(() => buildStoreFiles([app, { dir: "two", files: [], yaml: manifest("two") + '    ports: ["7000:80/tcp"]' }], url));
  assert.throws(() => buildStoreFiles([app, { dir: "two", files: [], yaml: manifest("two") + '    ports: ["127.0.0.1:7000:80/udp:dns"]' }], url), /конфликт порта/);
  assert.throws(() => buildStoreFiles([{ ...app, yaml: app.yaml + '      - 7000:9000:label:udp\n' }], url), /конфликт порта/);
  assert.throws(() => buildStoreFiles([{ ...app, yaml: app.yaml + "icon: absent.png\n" }], url), /не найден файл/);
});

test("GitHub transport reads a pinned blob and advances the matching ref without force", async () => {
  const { GitHub } = await import("../src/core/github.js");
  const content = Buffer.from(manifest("seed"));
  const id = blobSha(content);
  const realFetch = globalThis.fetch;
  let baseHead = "base";
  let createdBlobs = 0;
  globalThis.fetch = async (input, options) => {
    const path = new URL(String(input)).pathname.replace("/repos/fixture/catalog", "");
    const body: unknown = options?.body ? JSON.parse(String(options.body)) : null;
    switch (path) {
      case "/git/ref/heads/main": return Response.json({ object: { sha: baseHead } });
      case "/git/commits/base": return Response.json({ tree: { sha: "base-tree" } });
      case "/git/trees/base-tree": return Response.json({
        tree: [{ path: "apps/seed/app.yaml", sha: id, mode: "100644", type: "blob" }], truncated: false,
      });
      case "/git/blobs/" + id: return Response.json({ content: content.toString("base64"), encoding: "base64" });
      case "/git/blobs": {
        assert.equal(options?.method, "POST");
        ++createdBlobs;
        return Response.json({ sha: blobSha(Buffer.from(z.object({ content: z.string() }).parse(body).content, "base64")) });
      }
      case "/git/trees": {
        const update = z.object({ base_tree: z.string(), tree: z.array(z.object({ path: z.string() })) }).parse(body);
        assert.equal(update.base_tree, "base-tree");
        assert.deepEqual(update.tree.map(r => r.path).sort(), ["apps/a-demo/app.yaml", "default.yaml", "index.html", "store.yaml"]);
        return Response.json({ sha: "next-tree" });
      }
      case "/git/commits": {
        const next = z.object({ parents: z.array(z.string()), tree: z.string() }).parse(body);
        assert.deepEqual(next.parents, ["base"]);
        assert.equal(next.tree, "next-tree");
        return Response.json({ sha: "delivered" });
      }
      case "/git/refs/heads/main":
        assert.equal(options?.method, "PATCH");
        assert.deepEqual(body, { sha: "delivered", force: false });
        baseHead = "delivered";
        return Response.json({});
      default: throw new Error(`Unexpected fixture request: ${path}`);
    }
  };
  try {
    await publishOperation(new GitHub("synthetic", "fixture/catalog"), add("A-demo"), "add", url);
    assert.equal(baseHead, "delivered");
    assert.equal(createdBlobs, 4);
  } finally { globalThis.fetch = realFetch; }
});

test("validates each release overlay independently and keeps only active data in the store", () => {
  const active = { dir: "one", files: ["app.yaml", "icon.png"], yaml: manifest("one") };
  const second = { dir: "two", files: ["app.yaml"], yaml: manifest("two") + '    ports: ["7000:80/udp"]\n' };
  const firstRelease = manifest("one") + '    ports: ["8000:80/udp"]\nicon: icon.png\n';
  const nextRelease = manifest("one") + '    ports: ["8000:90/udp"]\n';
  const releases = { "release-1.1.yaml": firstRelease, "release-1.2.yaml": nextRelease };
  const rendered = buildStoreFiles([{ ...active, releases }, second], url);
  assert.equal(rendered["store.yaml"], buildStoreFiles([active, second], url)["store.yaml"]);
  const badRelease = (content: string) => buildStoreFiles([{ ...active, releases: { ...releases, "release-1.3.yaml": content } }, second], url);
  assert.throws(() => badRelease(manifest("one") + '    ports: ["7000:90:udp"]\n'), /release-1\.3.yaml.*конфликт порта/s);
  assert.throws(() => badRelease(manifest("two")), /release-1\.3.yaml.*дублирующееся имя/s);
  assert.throws(() => badRelease(manifest("one") + 'icon: missing.png\n'), /release-1\.3.yaml.*иконки/s);
  assert.throws(() => badRelease(manifest("one") + '    environment:\n      MODE: legacy\n'), /release-1\.3.yaml.*environment/s);
});

test("catches collisions introduced only by the group of unambiguous release candidates", () => {
  const apps = ["one", "two"].map(name => ({
    dir: name, files: ["app.yaml"], yaml: manifest(name),
    releases: { "release-2.yaml": manifest(name) + '    ports: ["7100:80:udp"]\n' },
  }));
  assert.throws(() => buildStoreFiles(apps, url), /Несовместимый набор релизов.*конфликт порта/s);
});

test("a private SQLite profile beside manual edits is rejected before staging, including a renamed database", async () => {
  const root = mkdtempSync(path.join(os.tmpdir(), "store-sqlite-test-"));
  try {
    git(root, "init", "-b", "main");
    git(root, "config", "user.name", "Fixture");
    git(root, "config", "user.email", "fixture@example.invalid");
    git(root, "config", "core.hooksPath", "/dev/null");
    git(root, "config", "commit.gpgsign", "false");
    file(root, "apps/one/app.yaml", manifest("one"));
    git(root, "add", "apps");
    git(root, "commit", "-m", "seed");
    file(root, "apps/one/README.md", "independent edits");
    const profile = path.join(root, "apps/one/profile.data");
    execFileSync("python3", ["-c", "import sqlite3,sys; sqlite3.connect(sys.argv[1]).execute('CREATE TABLE settings (key TEXT, value TEXT)')", profile]);
    const original = readFileSync(profile);
    const before = git(root, "status", "--porcelain");
    await assert.rejects(manualOperation(root, "one"), /SQLite.*profile\.data/);
    assert.equal(git(root, "status", "--porcelain"), before);
    assert.deepEqual(readFileSync(profile), original);
    git(root, "add", "--force", "--", "apps/one/profile.data");
    // CI validates files that a direct Git commit force-added as well.
    const checkScript = new URL("../src/check-catalog-assets.ts", import.meta.url);
    assert.throws(() => execFileSync(process.execPath, ["--import", "tsx", fileURLToPath(checkScript), root], {
      cwd: new URL("..", import.meta.url), stdio: ["ignore", "pipe", "pipe"],
    }), /SQLite.*profile\.data/);
  } finally { rmSync(root, { recursive: true, force: true }); }
});

test("add and manual operations reject SQLite sidecars before contacting the publishing backend", async () => {
  const noBackend = async (): Promise<never> => { throw new Error("Unexpected backend call"); };
  const repo: StoreRepository = { snapshot: noBackend, read: noBackend, commit: noBackend };
  const wal = Buffer.alloc(32);
  wal.writeUInt32BE(0x377f0682);
  const fixtures: Array<[string, Buffer]> = [
    ["state/settings.DB", Buffer.alloc(0)], ["state/private-wal", Buffer.alloc(32)],
    ["state/private-shm", Buffer.alloc(0)], ["state/private-journal", Buffer.alloc(0)],
    ["state/archive.bin", wal], ["state/rollback.bin", Buffer.from([0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7])],
  ];
  for (const [rel, data] of fixtures) {
    const target = "apps/one/" + rel;
    await assert.rejects(publishOperation(repo, { kind: "add", name: "one", files: { "app.yaml": manifest("one"), [rel]: data } }, "add", url), /SQLite/);
    await assert.rejects(publishOperation(repo, { kind: "manual", name: "one",
      changes: [{ path: target, write: { path: target, data, mode: "100644" } }] }, "manual", url), /SQLite/);
  }
});
