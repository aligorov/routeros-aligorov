import assert from "node:assert/strict";
import test from "node:test";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, statSync, writeFileSync } from "node:fs";
import path from "node:path";
import { tmpdir } from "node:os";
import { Confirmations } from "../src/confirmations.js";
import { buildAppFiles } from "../src/core/converter.js";
import { importCompose, loadCompose } from "../src/core/compose.js";
import { checkImage, parseImage } from "../src/core/registry.js";

test("a confirmation identifies its user, chat, message and latest action", async () => {
  const queue = new Confirmations();
  const callbacks: string[] = [];
  async function offer(name: string, message: number) {
    await queue.offer(42, -10, { kind: "remove", name }, async (id) => {
      callbacks.push(id);
      return { message_id: message };
    });
  }
  await offer("old", 1);
  await offer("new", 2);
  assert.equal(queue.take(42, -10, 1, callbacks[0]), undefined);
  assert.equal(queue.take(43, -10, 2, callbacks[1]), undefined);
  assert.equal(queue.take(42, -11, 2, callbacks[1]), undefined);
  assert.equal(queue.take(42, -10, 1, callbacks[1]), undefined);
  assert.deepEqual(queue.take(42, -10, 2, callbacks[1]), { kind: "remove", name: "new" });
  assert.equal(queue.take(42, -10, 2, callbacks[1]), undefined);
});

test("download errors do not include the source URL", async (t) => {
  t.mock.method(globalThis, "fetch", async () => new Response(null, { status: 404 }));
  await assert.rejects(loadCompose("https://example.invalid/private-fixture/compose.yml"), {
    message: "Не удалось скачать Compose (HTTP 404)",
  });
});

test("image conversion preserves a pinned manifest digest and an explicit interface", async (t) => {
  const digest = (body: string) => "sha256:" + createHash("sha256").update(body).digest("hex");
  const blob = JSON.stringify({ os: "linux", architecture: "arm64", config: { Env: ["MODE=default"] } });
  const manifest = JSON.stringify({ config: { digest: digest(blob) }, layers: [] });
  const ref = "ghcr.io/example/app@" + digest(manifest);
  t.mock.method(globalThis, "fetch", async (url: string) => {
    const pathname = new URL(url).pathname;
    if (pathname === "/token") return Response.json({ token: "fixture" });
    if (pathname === "/v2/example/app/manifests/" + digest(manifest)) {
      return new Response(manifest, { headers: { "Docker-Content-Digest": digest(manifest) } });
    }
    assert.equal(pathname, "/v2/example/app/blobs/" + digest(blob));
    return new Response(blob);
  });
  assert.equal(parseImage(ref).name, "example/app");
  assert.equal((await checkImage(ref)).digest, digest(manifest));
  const { manifest: app } = await buildAppFiles(ref, { ports: ["127.0.0.1:8123:80"] });
  const [service] = Object.values(app.services);
  assert.equal(service.image, ref);
  assert.deepEqual(service.ports, ["127.0.0.1:8123:80/tcp"]);
  assert.equal("environment" in service, false);
});

test("long Compose port retains its bind, unsupported binds are rejected", async () => {
  const source = (bind: string) => JSON.stringify({ services: {
    demo: { image: "fixture:1", ports: [{ target: 80, published: "8123", host_ip: bind }] },
  } });
  const { manifest } = await importCompose(source("127.0.0.1"), { checkArm64: false });
  assert.deepEqual(manifest.services.demo.ports, ["127.0.0.1:8123:80/tcp:web"]);
  await assert.rejects(importCompose(source("::1"), { checkArm64: false }));
});

test("legacy Compose profiles migrate privately with explicit values last and never replace a database", async () => {
  const root = mkdtempSync(path.join(tmpdir(), "store-settings-"));
  try {
    const compose = path.join(root, "compose.yml");
    const db = path.join(root, "profile.db");
    const input = { services: { demo: { image: "fixture:1", env_file: ["first.env", "second.env"],
      environment: { MODE: "explicit" } } } };
    writeFileSync(compose, JSON.stringify(input));
    writeFileSync(path.join(root, "first.env"), "MODE=first\nOTHER=first\n");
    writeFileSync(path.join(root, "second.env"), "MODE=second\nOTHER=second\n");
    await assert.rejects(importCompose(JSON.stringify(input), { checkArm64: false }), /БД/);
    const args = ["--import", "tsx", "src/migrate-compose.ts", compose, "demo", db];
    execFileSync(process.execPath, args);
    const read = () => execFileSync("python3", ["-c",
      "import sqlite3,sys,json;print(json.dumps(dict(sqlite3.connect(sys.argv[1]).execute('select key,value from settings'))))", db], { encoding: "utf8" });
    assert.deepEqual(JSON.parse(read()), { MODE: "explicit", OTHER: "second" });
    assert.equal(statSync(db).mode & 0o777, 0o600);
    assert.throws(() => execFileSync(process.execPath, args, { stdio: "pipe" }));
    assert.deepEqual(JSON.parse(read()), { MODE: "explicit", OTHER: "second" });
  } finally { rmSync(root, { recursive: true, force: true }); }
});

test("private service settings survive restart and conflicting imports roll back the entire transaction", () => {
  const root = mkdtempSync(path.join(tmpdir(), "store-config-"));
  try {
    const db = path.join(root, "settings.sqlite");
    const run = (args: string[], input = "") => execFileSync("python3", ["src/settings.py", "--db", db, ...args],
      { input, encoding: "utf8", stdio: ["pipe", "pipe", "pipe"] });
    run(["import-json"], JSON.stringify({ PORT: "8768", MCP_TOKEN: "first-fixture-value" }));
    assert.throws(() => run(["import-json"], JSON.stringify({ APP_NAME_PREFIX: "changed", MCP_TOKEN: "second-fixture-value" })));
    const first = JSON.parse(run(["read-service"]));
    assert.equal(first.PORT, "8768");
    assert.equal(first.APP_NAME_PREFIX, "A-");
    assert.equal(first.MCP_TOKEN, "first-fixture-value");
    assert.throws(() => run(["set", "PORT"], "65536"));
    run(["set", "PORT"], "8777");
    assert.equal(JSON.parse(run(["read-service"])).PORT, "8777");
    assert.equal(statSync(db).mode & 0o777, 0o600);
  } finally { rmSync(root, { recursive: true, force: true }); }
});
