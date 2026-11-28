import fs from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { z } from "zod";
import type { GatewayRuntimeConfig } from "./schema.js";

const path = "/app/data/container-runtime.db";
const options = z.object({
  transport: z.enum(["http", "stdio"]),
  httpHost: z.string().min(1), httpPort: z.number().int().min(1).max(65535),
  httpPath: z.string().startsWith("/"),
  dbPath: z.string().min(1), auditLogPath: z.string().optional(),
  snapshotDir: z.string().optional(), persistPath: z.string().optional(),
  timezone: z.string().optional(),
  sessionMode: z.string().optional(), jsonResponse: z.string().optional(),
  privateWebhooks: z.string().optional(), upgradeFeed: z.string().optional(), changelogCdn: z.string().optional(),
}).strict();
type Options = z.infer<typeof options>;
let current: Options | undefined;

export function storedOptions(): Options {
  if (current) return current;
  const db = new DatabaseSync(path, { readOnly: true });
  try {
    const row = db.prepare("SELECT value FROM settings WHERE name='runtime'").get();
    if (typeof row?.value !== "string") throw new Error("Container configuration is missing");
    current = options.parse(JSON.parse(row.value));
    return current;
  } finally { db.close(); }
}

export function importOptions(runtime: GatewayRuntimeConfig, dbPath: string): void {
  const value = options.parse({
    transport: runtime.transport, httpHost: runtime.httpHost, httpPort: runtime.httpPort, httpPath: runtime.httpPath,
    dbPath, auditLogPath: runtime.auditLogPath, snapshotDir: runtime.snapshotDir, persistPath: runtime.persistPath,
    timezone: process.env.TZ, sessionMode: process.env.MCP_SESSION_MODE, jsonResponse: process.env.MCP_JSON_RESPONSE,
    privateWebhooks: process.env.MCP_ALLOW_PRIVATE_WEBHOOKS, upgradeFeed: process.env.MIKROTIK_UPGRADE_FEED_URL,
    changelogCdn: process.env.MIKROTIK_CHANGELOG_CDN_URL,
  });
  const db = new DatabaseSync(path);
  try {
    fs.chmodSync(path, 0o600);
    db.exec("PRAGMA busy_timeout=15000; BEGIN IMMEDIATE; CREATE TABLE IF NOT EXISTS settings(name TEXT PRIMARY KEY, value TEXT NOT NULL)");
    db.prepare("INSERT OR IGNORE INTO settings VALUES ('runtime',?)").run(JSON.stringify(value));
    if (fs.existsSync("/app/data/.bearer_token")) {
      db.prepare("INSERT OR IGNORE INTO settings VALUES ('bootstrap_token',?)").run(fs.readFileSync("/app/data/.bearer_token","utf8").trim());
    }
    db.exec("COMMIT");
  } finally { db.close(); }
}
