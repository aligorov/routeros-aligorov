import { z } from "zod";
import { config } from "../config.js";

export interface GitFile { sha: string; mode: string }
export interface Snapshot { head: string; tree: string; files: Map<string, GitFile> }
export interface GitWrite { path: string; data: Buffer; mode: "100644" | "100755" }
export interface StoreRepository {
  snapshot(): Promise<Snapshot>;
  read(path: string, file: GitFile): Promise<Buffer>;
  commit(snapshot: Snapshot, writes: GitWrite[], removes: string[], message: string): Promise<string>;
}
export class ChangedHead extends Error {}

const sha = z.object({ sha: z.string() });
const ref = z.object({ object: sha });
const commitObject = z.object({ tree: sha });
const tree = z.object({
  truncated: z.boolean(),
  tree: z.array(z.object({ path: z.string(), sha: z.string(), mode: z.string(), type: z.string() })),
});
const blob = z.object({ content: z.string(), encoding: z.literal("base64") });

export class GitHub implements StoreRepository {
  constructor(private readonly token: string, private readonly repo = config.githubRepo) {}

  private async request(path: string, method = "GET", body?: unknown): Promise<Response> {
    return fetch(`https://api.github.com/repos/${this.repo}${path}`, {
      method, headers: {
        ...(this.token ? { Authorization: `Bearer ${this.token}` } : {}), Accept: "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "store-combine",
        ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  }

  private async api(path: string, method = "GET", body?: unknown): Promise<unknown> {
    const r = await this.request(path, method, body);
    if (!r.ok) throw new Error(`GitHub ${method} ${path}: HTTP ${r.status}`);
    return r.json();
  }

  private async head(): Promise<string> {
    return ref.parse(await this.api("/git/ref/heads/main")).object.sha;
  }

  async snapshot(): Promise<Snapshot> {
    const head = await this.head();
    const treeSha = commitObject.parse(await this.api(`/git/commits/${head}`)).tree.sha;
    const listing = tree.parse(await this.api(`/git/trees/${treeSha}?recursive=1`));
    if (listing.truncated) throw new Error("GitHub вернул неполное дерево каталога");
    return { head, tree: treeSha, files: new Map(listing.tree.filter((e) => e.type === "blob").map((e) => [e.path, e])) };
  }

  async read(_path: string, file: GitFile): Promise<Buffer> {
    const result = blob.parse(await this.api(`/git/blobs/${file.sha}`));
    return Buffer.from(result.content, "base64");
  }

  async commit(base: Snapshot, writes: GitWrite[], removes: string[], message: string): Promise<string> {
    const changes: Array<{path: string; mode: string; type: "blob"; sha: string | null}> = [];
    for (const { path, data, mode } of writes) {
      const result = sha.parse(await this.api("/git/blobs", "POST", { encoding: "base64", content: data.toString("base64") }));
      changes.push({ path, mode, type: "blob", sha: result.sha });
    }
    for (const path of removes) changes.push({ path, mode: base.files.get(path)!.mode, type: "blob", sha: null });
    const newTree = sha.parse(await this.api("/git/trees", "POST", { base_tree: base.tree, tree: changes }));
    const commit = sha.parse(await this.api("/git/commits", "POST", { message, tree: newTree.sha, parents: [base.head] }));
    const response = await this.request("/git/refs/heads/main", "PATCH", { sha: commit.sha, force: false });
    if (!response.ok) {
      if ((response.status === 409 || response.status === 422) && await this.head() !== base.head) {
        throw new ChangedHead("Ветка обновлена во время публикации");
      }
      throw new Error(`GitHub: обновление main: HTTP ${response.status}`);
    }
    return commit.sha;
  }
}
