import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { chmod, lstat, mkdir, mkdtemp, open, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { assertPublicAsset } from "./private-assets.js";
import { appEntry, readApps } from "./build-store.js";
import { ChangedHead, type GitFile, type GitWrite, type Snapshot, type StoreRepository } from "./github.js";
import { appKey, blobSha, checkOperationFiles, publishOperation, sources, type ManualChange, type Operation, type PublishResult } from "./publisher.js";

const execute = promisify(execFile);
async function gitBuffer(cwd: string, ...args: string[]): Promise<Buffer> {
  try {
    const result = await execute("git", args, {
      cwd, encoding: "buffer", maxBuffer: 32 * 1024 * 1024,
    });
    return result.stdout;
  } catch (err) {
    // Git stderr can contain configured credential URLs. Keep it out of client responses.
    const code = err && typeof err === "object" && "code" in err ? String(err.code) : "?";
    throw new Error(`Git ${args[0]} завершился с кодом ${code}`);
  }
}
async function git(cwd: string, ...args: string[]): Promise<string> {
  return (await gitBuffer(cwd, ...args)).toString("utf8").trim();
}
function splitNames(data: Buffer): string[] {
  return data.toString("utf8").split("\0").filter(Boolean);
}
async function optionalGit(cwd: string, ...args: string[]): Promise<string> {
  try { return await git(cwd, ...args); } catch { return ""; }
}
async function tree(repo: string, head: string): Promise<Snapshot> {
  const files = new Map<string, GitFile>();
  for (const line of splitNames(await gitBuffer(repo, "ls-tree", "-rz", head))) {
    const tab = line.indexOf("\t");
    const [mode, type, sha] = line.slice(0, tab).split(" ");
    if (type === "blob") files.set(line.slice(tab + 1), { mode, sha });
  }
  return { head, tree: await git(repo, "rev-parse", head + "^{tree}"), files };
}
async function destination(repo: string) {
  const branch = await git(repo, "symbolic-ref", "--short", "HEAD");
  const remote = await optionalGit(repo, "config", "--get", `branch.${branch}.remote`) || "origin";
  const ref = await optionalGit(repo, "config", "--get", `branch.${branch}.merge`) || `refs/heads/${branch}`;
  if (remote === "." || !ref.startsWith("refs/heads/")) throw new Error("Для публикации нужна настроенная удалённая ветка");
  return { branch, remote, ref };
}
async function safePath(root: string, relative: string): Promise<string> {
  const parts = relative.split("/");
  if (parts.some(s => !s || s === "." || s === ".." || s.toLowerCase() === ".git")) throw new Error("Недопустимый путь");
  let dir = root;
  for (const part of parts.slice(0, -1)) {
    dir = path.join(dir, part);
    const info = await lstat(dir).catch((err: NodeJS.ErrnoException) => {
      if (err.code !== "ENOENT") throw err;
      return undefined;
    });
    if (info && !info.isDirectory()) throw new Error(`Не каталог: ${relative}`);
  }
  return path.join(root, relative);
}

class LocalRepository implements StoreRepository {
  constructor(readonly root: string, readonly target: Awaited<ReturnType<typeof destination>>, readonly pending: string) {}

  async remoteHead(): Promise<string> {
    const line = await git(this.root, "ls-remote", "--exit-code", "--refs", this.target.remote, this.target.ref);
    const head = line.split(/\s+/)[0];
    if (!/^[a-f\d]{40}$/.test(head)) throw new Error("Не удалось определить SHA удалённой ветки");
    return head;
  }
  async snapshot(): Promise<Snapshot> {
    const head = await this.remoteHead();
    await git(this.root, "fetch", "--no-tags", "--no-write-fetch-head", this.target.remote, head);
    return tree(this.root, head);
  }
  read(_path: string, file: GitFile): Promise<Buffer> {
    return gitBuffer(this.root, "cat-file", "blob", file.sha);
  }
  async deliver(sha: string, parent: string): Promise<void> {
    try { await git(this.root, "push", "--porcelain", this.target.remote, sha + ":" + this.target.ref); }
    catch {
      const head = await this.remoteHead().catch(() => undefined);
      if (head === sha) return;
      if (head && head !== parent) throw new ChangedHead("Ветка обновлена во время публикации");
      throw new Error(`Коммит ${sha.slice(0, 7)} ожидает отправки. Повторите ту же операцию.`);
    }
  }
  async commit(base: Snapshot, writes: GitWrite[], removes: string[], message: string): Promise<string> {
    const temp = await mkdtemp(path.join(os.tmpdir(), "store-combine-"));
    const checkout = path.join(temp, "checkout");
    try {
      await git(this.root, "worktree", "add", "--quiet", "--detach", checkout, base.head);
      for (const rel of removes) await rm(await safePath(checkout, rel));
      for (const w of writes) {
        const file = await safePath(checkout, w.path);
        await mkdir(path.dirname(file), { recursive: true });
        // Replace the entry itself, including an existing symlink.
        await rm(file, { force: true });
        await writeFile(file, w.data, { flag: "wx" });
        await chmod(file, w.mode === "100755" ? 0o755 : 0o644);
      }
      const allowed = new Set([...removes, ...writes.map(w => w.path)]);
      await git(checkout, "--literal-pathspecs", "add", "-f", "-A", "--", ...allowed);
      const staged = splitNames(await gitBuffer(checkout, "diff", "--cached", "--no-renames", "--name-only", "-z"));
      if (staged.some(p => !allowed.has(p)) || staged.length !== allowed.size) {
        throw new Error("Состав коммита не совпадает с проверенными изменениями");
      }
      await git(checkout, "commit", "--quiet", "-m", message);
      const sha = await git(checkout, "rev-parse", "HEAD");
      const changed = splitNames(await gitBuffer(checkout, "diff", "--no-renames", "--name-only", "-z", base.head, sha));
      const committed = await tree(checkout, sha);
      const parents = await git(checkout, "show", "-s", "--format=%P", sha);
      if (parents !== base.head || changed.length !== allowed.size || changed.some(p => !allowed.has(p))
        || removes.some(p => committed.files.has(p))
        || writes.some(w => committed.files.get(w.path)?.sha !== blobSha(w.data) || committed.files.get(w.path)?.mode !== w.mode)) {
        throw new Error("Коммит отличается от проверенных файлов; отправка отменена");
      }
      await git(this.root, "update-ref", this.pending, sha);
      await this.deliver(sha, base.head);
      return sha;
    } finally {
      await optionalGit(this.root, "worktree", "remove", "--force", checkout);
      await rm(temp, { recursive: true, force: true });
    }
  }
}

export async function listLocalApps(repo: string) {
  const head = await optionalGit(repo, "rev-parse", "--verify", "@{upstream}");
  if (!head) return readApps(repo);
  const target = await destination(repo);
  const adapter = new LocalRepository(repo, target, "");
  return (await sources(adapter, await tree(repo, head))).map(a => appEntry(a.dir, a.yaml));
}

function operationKey(op: Operation, destination: string, baseUrl: string): string {
  const hash = createHash("sha256");
  const fields: string[] = [destination, baseUrl, op.kind];
  if (op.kind !== "rebuild") fields.push(appKey(op.name));
  if (op.kind === "add") for (const key of Object.keys(op.files).sort()) fields.push(key, blobSha(Buffer.from(op.files[key])));
  if (op.kind === "manual") {
    for (const c of op.changes) fields.push(c.path, c.oldSha ?? "", c.oldMode ?? "", c.write ? blobSha(c.write.data) : "", c.write?.mode ?? "");
  }
  return hash.update(JSON.stringify(fields)).digest("hex");
}

export async function localPublish(root: string, baseUrl: string, op: Operation, message: string): Promise<PublishResult> {
  const target = await destination(root);
  const id = operationKey(op, target.remote + "/" + target.ref, baseUrl);
  const pending = "refs/store-combine/pending/" + id;
  const repo = new LocalRepository(root, target, pending);
  const receipt = await optionalGit(root, "rev-parse", "--verify", pending);
  let result: PublishResult | undefined;
  if (receipt) {
    checkOperationFiles(op);
    const base = await repo.snapshot();
    const parent = await git(root, "rev-parse", receipt + "^");
    const delivered = await git(root, "merge-base", "--is-ancestor", receipt, base.head).then(() => true, () => false);
    if (delivered || parent === base.head) {
      let complete = delivered;
      if (!delivered) {
        try { await repo.deliver(receipt, parent); complete = true; }
        catch (err) { if (!(err instanceof ChangedHead)) throw err; }
      }
      if (complete) result = { apps: (await sources(repo, await tree(root, delivered ? base.head : receipt))).length,
        commit: receipt.slice(0, 7), pushed: true, storeUrl: `${baseUrl}/store.yaml` };
    }
  }
  result ??= await publishOperation(repo, op, message, baseUrl);
  const saved = await optionalGit(root, "rev-parse", "--verify", pending);
  if (result.commit && saved.startsWith(result.commit)) await optionalGit(root, "update-ref", "-d", pending, saved);
  else if (!result.commit && receipt) await optionalGit(root, "update-ref", "-d", pending, receipt);
  // A successful delivery must not alter a developer's dirty checkout or its index.
  if (result.pushed && !await git(root, "status", "--porcelain") && await git(root, "symbolic-ref", "--short", "HEAD") === target.branch) {
    await optionalGit(root, "merge", "--ff-only", "--no-edit", result.commit);
  }
  return result;
}

export async function manualOperation(root: string, name: string): Promise<Operation> {
  const key = appKey(name);
  const localDir = await lstat(path.join(root, "apps", key)).catch((err: NodeJS.ErrnoException) => {
    if (err.code !== "ENOENT") throw err;
    return undefined;
  });
  const dir = localDir?.isDirectory() ? key :
    readApps(root).find(a => a.dir.toLowerCase() === key || a.manifest.name?.toLowerCase() === key)?.dir ?? key;
  const prefix = "apps/" + dir;
  const base = await tree(root, "HEAD");
  if (!localDir && !base.files.has(prefix + "/app.yaml") && !await lstat(path.join(root, prefix, "app.yaml")).catch(() => undefined)) {
    throw new Error(`Приложение не найдено: ${name}`);
  }
  const paths = new Set([
    ...splitNames(await gitBuffer(root, "diff", "--no-renames", "--name-only", "-z", "HEAD", "--", prefix)),
    ...splitNames(await gitBuffer(root, "ls-files", "--others", "--exclude-standard", "-z", "--", prefix)),
  ]);
  const changes: ManualChange[] = [];
  for (const p of [...paths].sort()) {
    const file = await safePath(root, p);
    const stat = await lstat(file).catch((err: NodeJS.ErrnoException) => { if (err.code !== "ENOENT") throw err; return undefined; });
    if (stat && !stat.isFile()) throw new Error(`Требуется обычный файл: ${p}`);
    const old = base.files.get(p);
    let write: GitWrite | undefined;
    if (stat) {
      const fd = await open(file, "r");
      try {
        const header = Buffer.alloc(32);
        const { bytesRead } = await fd.read(header, 0, header.length, 0);
        assertPublicAsset(p, header.subarray(0, bytesRead));
        write = { path: p, data: await fd.readFile(), mode: stat.mode & 0o111 ? "100755" : "100644" };
      } finally { await fd.close(); }
    }
    changes.push({ path: p, oldSha: old?.sha, oldMode: old?.mode, write });
  }
  return { kind: "manual", name: dir, changes };
}
