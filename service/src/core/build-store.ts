import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import YAML from "yaml";
import { z } from "zod";
import { config } from "../config.js";
import { assertValid, type AppManifest } from "./validate.js";

export interface SourceApp {
  dir: string;
  yaml: string;
  files: string[];
  releases?: Record<string, string>;
}
export interface AppEntry {
  dir: string;
  manifest: AppManifest;
}

export function appEntry(dir: string, yaml: string): AppEntry {
  let manifest: unknown;
  try { manifest = YAML.parse(yaml, { prettyErrors: false }); }
  catch { throw new Error(`apps/${dir}/app.yaml: ошибка синтаксиса YAML`); }
  assertValid(manifest, `apps/${dir}/app.yaml`);
  return { dir, manifest };
}

export function readApps(repoDir = config.repoDir): AppEntry[] {
  const root = path.join(repoDir, "apps");
  return readdirSync(root, { withFileTypes: true })
    .filter((dir) => dir.isDirectory() && !dir.name.startsWith("_") && !dir.name.startsWith("."))
    .sort((a, b) => a.name.localeCompare(b.name))
    .map((dir) => appEntry(dir.name, readFileSync(path.join(root, dir.name, "app.yaml"), "utf8")));
}

const generated = z.object({ "store.yaml": z.string(), "default.yaml": z.string(), "index.html": z.string() });
export function buildStoreFiles(entries: SourceApp[], baseUrl: string, schema?: string): z.infer<typeof generated> {
  const serviceDir = fileURLToPath(new URL("../../", import.meta.url));
  const python = path.join(serviceDir, "../.venv/bin/python3");
  const stdout = execFileSync(existsSync(python) ? python : "python3", [path.join(serviceDir, "catalog.py"), "render"], {
    input: JSON.stringify({ entries, baseUrl, schema }),
    encoding: "utf8",
    maxBuffer: 32 * 1024 * 1024,
    stdio: ["pipe", "pipe", "pipe"],
  });
  return generated.parse(JSON.parse(stdout));
}
