import { z } from "zod";
import { readFileSync, realpathSync } from "node:fs";
import { parseEnv } from "node:util";
import path from "node:path";

const scalar = z.union([z.string(), z.number(), z.boolean(), z.null()]);
const command = z.union([z.string(), z.array(z.string())]);
const port = z.union([z.string(), z.number(), z.object({
  host_ip: z.string().optional(), target: z.union([z.number(), z.string()]).optional(),
  published: z.union([z.number(), z.string()]).optional(), protocol: z.enum(["tcp", "udp"]).optional(),
})]);
const volume = z.union([z.string(), z.object({
  type: z.string().optional(), source: z.string().optional(), target: z.string().optional(),
  read_only: z.boolean().optional(),
})]);
const service = z.object({
  image: z.string().min(1).optional(), build: z.unknown(), ports: z.array(port).optional(),
  environment: z.union([z.array(z.string()), z.record(scalar)]).optional(),
  env_file: z.union([z.string(), z.array(z.string())]).optional(),
  volumes: z.array(volume).optional(), depends_on: z.union([z.array(z.string()), z.record(z.unknown())]).optional(),
  restart: z.string().optional(), command: command.optional(), entrypoint: command.optional(),
  hostname: z.string().optional(), healthcheck: z.record(z.unknown()).optional(),
  privileged: z.boolean().optional(), cap_add: z.array(z.string()).optional(), network_mode: z.string().optional(),
  networks: z.union([z.array(z.string()), z.record(z.unknown())]).optional(), pid: z.string().optional(),
  ipc: z.string().optional(), cgroup: z.string().optional(), extends: z.unknown(), secrets: z.unknown(),
  deploy: z.object({ resources: z.object({ limits: z.object({ memory: scalar.optional() }).optional() }).optional() }).optional(),
});
export const composeDocument = z.object({
  name: z.string().optional(), services: z.record(service), volumes: z.record(z.unknown()).optional(),
});

/** Read legacy inputs only for an explicit offline database migration. */
export function legacySettings(input: z.infer<typeof service>, directory: string): Record<string, string> {
  const root = realpathSync(directory);
  const values: Record<string, string> = Object.create(null);
  const files = input.env_file ?? [];
  for (const file of typeof files === "string" ? [files] : files) {
    const resolved = realpathSync(path.resolve(root, file));
    if (!resolved.startsWith(root + path.sep)) throw new Error("env_file должен находиться в каталоге Compose");
    Object.assign(values, parseEnv(readFileSync(resolved, "utf8")));
  }
  const explicit = input.environment ?? {};
  if (Array.isArray(explicit)) {
    for (const entry of explicit) {
      const i = entry.indexOf("=");
      if (i <= 0) throw new Error("Для миграции укажите явное значение каждой настройки");
      values[entry.slice(0, i)] = entry.slice(i + 1);
    }
  } else {
    for (const [key, value] of Object.entries(explicit)) {
      if (value === null) throw new Error("Для миграции укажите явное значение каждой настройки");
      values[key] = String(value);
    }
  }
  if (Object.values(values).some(value => /\$\{|\$[A-Za-z_]/.test(value))) {
    throw new Error("Разрешите ссылки на переменные в настройках перед миграцией");
  }
  return values;
}
