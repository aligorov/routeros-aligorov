import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import path from "node:path";
import { config } from "../config.js";
import { assertPublicAsset } from "./private-assets.js";
import { appEntry, buildStoreFiles, type AppEntry, type SourceApp } from "./build-store.js";
import { ChangedHead, type GitWrite, type Snapshot, type StoreRepository } from "./github.js";

export interface PublishResult { apps: number; commit: string; pushed: boolean; storeUrl: string }
export type Files = Record<string, Buffer | string>;
export type Operation =
  | { kind: "add"; name: string; files: Files }
  | { kind: "remove"; name: string }
  | { kind: "rebuild" }
  | { kind: "manual"; name: string; changes: ManualChange[] };
export type ManualChange = { path: string; oldSha?: string; oldMode?: string; write?: GitWrite };

export function publisherMode(): "local" | "github-api" {
  if (config.publisher !== "auto") return config.publisher;
  return config.githubToken && !existsSync(path.join(config.repoDir, "store.yaml")) ? "github-api" : "local";
}

export function appKey(name: string): string {
  if (!/^[a-z0-9][a-z0-9-]*$/i.test(name)) throw new Error(`Недопустимое имя приложения: ${name}`);
  return name.toLowerCase();
}
export function blobSha(data: Buffer): string {
  return createHash("sha1").update(`blob ${data.length}\0`).update(data).digest("hex");
}
const sensitive = [
  /github_pat_[A-Za-z0-9_]+/, /gh[pousr]_[A-Za-z0-9]{20,}/, /sk-[A-Za-z0-9]{20,}/,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/, /(password|passwd|secret|token)\s*[:=]\s*"(?![*]|changeme|\$\{|\[secret:)[^"\s]{6,}"/i,
  /\b(10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+)\b/,
];
function checkFile(filename: string, data: Buffer) {
  if (filename.split("/").some((s) => !s || s === "." || s === ".." || s.toLowerCase() === ".git") || filename.includes("\\")) {
    throw new Error(`Недопустимый путь: ${filename}`);
  }
  assertPublicAsset(filename, data);
  if (sensitive.some((re) => re.test(data.toString("utf8")))) throw new Error(`Публикация заблокирована: проверьте содержимое ${filename}`);
}

export function checkOperationFiles(operation: Operation): void {
  if (operation.kind === "add") {
    for (const [path, content] of Object.entries(operation.files)) checkFile(path, Buffer.from(content));
  } else if (operation.kind === "manual") {
    for (const change of operation.changes) {
      if (!change.write) continue;
      if (change.write.path !== change.path) throw new Error("Путь файла не совпадает с выбранной правкой");
      checkFile(change.path, change.write.data);
    }
  }
}

const releaseManifest = /^release-[^/]+\.yaml$/;

export async function sources(repo: StoreRepository, base: Snapshot): Promise<SourceApp[]> {
  const groups = new Map<string, string[]>();
  for (const [p, file] of base.files) {
    const match = /^apps\/([^/]+)\/(.+)$/.exec(p);
    if (!match || /^[_.]/.test(match[1])) continue;
    const [, dir, rel] = match;
    const files = groups.get(dir) ?? [];
    if (file.mode === "100644" || file.mode === "100755") files.push(rel);
    else if (releaseManifest.test(rel)) throw new Error(`${p}: требуется обычный файл`);
    groups.set(dir, files);
  }
  const result: SourceApp[] = [];
  for (const [dir, files] of groups) {
    if (!files.includes("app.yaml")) throw new Error(`apps/${dir}/app.yaml: отсутствует манифест`);
    const p = `apps/${dir}/app.yaml`;
    const releases: Record<string, string> = {};
    for (const filename of files.filter(f => releaseManifest.test(f))) {
      const candidate = `apps/${dir}/${filename}`;
      releases[filename] = (await repo.read(candidate, base.files.get(candidate)!)).toString("utf8");
    }
    result.push({ dir, files, releases, yaml: (await repo.read(p, base.files.get(p)!)).toString("utf8") });
  }
  return result.sort((a, b) => a.dir.localeCompare(b.dir));
}

async function apply(repo: StoreRepository, base: Snapshot, operation: Operation, message: string, baseUrl: string): Promise<PublishResult> {
  const apps = await sources(repo, base);
  const writes = new Map<string, GitWrite>();
  const removes = new Set<string>();
  if (operation.kind !== "rebuild") {
    const key = appKey(operation.name);
    const existing = apps.find(a => a.dir.toLowerCase() === key || appEntry(a.dir, a.yaml).manifest.name?.toLowerCase() === key);
    const dir = existing?.dir ?? key;
    const prefix = `apps/${dir}/`;
    if (operation.kind === "remove") {
      if (!existing) return { apps: apps.length, commit: "", pushed: false, storeUrl: `${baseUrl}/store.yaml` };
      for (const p of base.files.keys()) if (p.startsWith(prefix)) removes.add(p);
    } else if (operation.kind === "add") {
      if (!Object.hasOwn(operation.files, "app.yaml")) throw new Error("Отсутствует app.yaml");
      for (const [rel, content] of Object.entries(operation.files)) {
        const data = Buffer.from(content);
        const p = prefix + rel;
        const mode = base.files.get(p)?.mode === "100755" ? "100755" : "100644";
        writes.set(p, { path: p, data, mode });
      }
    } else {
      for (const change of operation.changes) {
        if (!change.path.startsWith(prefix)) throw new Error("Файл вне выбранного приложения");
        const current = base.files.get(change.path);
        const desired = change.write;
        if ((!current && !desired) || (desired && current?.sha === blobSha(desired.data) && current.mode === desired.mode)) continue;
        if (current?.sha !== change.oldSha || current?.mode !== change.oldMode) throw new Error(`Конфликт ручных правок: ${change.path}`);
        if (desired) writes.set(change.path, desired);
        else removes.add(change.path);
      }
    }
    const appFiles = new Set(existing?.files ?? []);
    for (const p of removes) appFiles.delete(p.slice(prefix.length));
    for (const p of writes.keys()) appFiles.add(p.slice(prefix.length));
    if (!appFiles.size && [...base.files.keys()].some(p => p.startsWith(prefix) && !removes.has(p))) {
      throw new Error(`${prefix}app.yaml отсутствует; в папке остаются файлы`);
    }
    if (existing) apps.splice(apps.indexOf(existing), 1);
    if (appFiles.size) {
      const yaml = writes.get(prefix + "app.yaml")?.data.toString("utf8") ?? existing?.yaml;
      if (!yaml || !appFiles.has("app.yaml")) throw new Error(`${prefix}app.yaml отсутствует`);
      const releases: Record<string, string> = {};
      for (const filename of appFiles) {
        if (!releaseManifest.test(filename)) continue;
        const candidate = writes.get(prefix + filename)?.data.toString("utf8") ?? existing?.releases?.[filename];
        if (candidate === undefined) throw new Error(`${prefix}${filename}: отсутствуют данные`);
        releases[filename] = candidate;
      }
      apps.push({ dir, files: [...appFiles], yaml, releases });
    }
  }
  const schemaPath = "schemas/routeros-app-yaml.schema.json";
  const schema = base.files.get(schemaPath);
  const output = buildStoreFiles(apps, baseUrl, schema && (await repo.read(schemaPath, schema)).toString("utf8"));
  for (const [path, data] of Object.entries(output)) writes.set(path, { path, mode: "100644", data: Buffer.from(data) });
  const changed = [...writes.values()].filter(w => {
    const old = base.files.get(w.path);
    return old?.sha !== blobSha(w.data) || old.mode !== w.mode;
  });
  const sha = changed.length || removes.size ? await repo.commit(base, changed, [...removes], message) : "";
  return { apps: apps.length, commit: sha.slice(0, 7), pushed: Boolean(sha), storeUrl: `${baseUrl}/store.yaml` };
}

export async function publishOperation(repo: StoreRepository, operation: Operation, message: string, baseUrl: string): Promise<PublishResult> {
  checkOperationFiles(operation);
  for (let attempt = 0; ; attempt++) {
    try { return await apply(repo, await repo.snapshot(), operation, message, baseUrl); }
    catch (err) { if (!(err instanceof ChangedHead) || attempt === 2) throw err; }
  }
}

export async function publishApp(name: string, files: Files): Promise<PublishResult> {
  const op: Operation = { kind: "add", name, files };
  return dispatch(op, `combine: add ${name}`);
}
export function removeApp(name: string): Promise<PublishResult> {
  return dispatch({ kind: "remove", name }, `combine: remove ${name}`);
}
async function dispatch(op: Operation, message: string): Promise<PublishResult> {
  if (publisherMode() === "github-api") {
    const { remoteClient } = await import("./publisher-remote.js");
    return publishOperation(remoteClient(), op, message, config.storeBaseUrl);
  }
  const { localPublish } = await import("./publisher-local.js");
  return localPublish(config.repoDir, config.storeBaseUrl, op, message);
}
export async function finalize(message: string, name?: string): Promise<PublishResult> {
  if (name !== undefined) {
    appKey(name);
    if (publisherMode() === "github-api") {
      throw new Error("Ручные правки приложения доступны в локальном клоне. Для пересборки опубликованного каталога вызовите publish_app без имени.");
    }
    const { manualOperation } = await import("./publisher-local.js");
    return dispatch(await manualOperation(config.repoDir, name), message);
  }
  return dispatch({ kind: "rebuild" }, message);
}
export async function listApps(): Promise<AppEntry[]> {
  if (publisherMode() === "github-api") {
    const { remoteReadApps } = await import("./publisher-remote.js");
    return remoteReadApps();
  }
  const { listLocalApps } = await import("./publisher-local.js");
  return listLocalApps(config.repoDir);
}
