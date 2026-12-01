import path from "node:path";
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { z } from "zod";

const here = path.dirname(fileURLToPath(import.meta.url));
const snapshot: unknown = JSON.parse(execFileSync("python3", [path.join(here, "settings.py"), "read-service"], {
  encoding: "utf8", stdio: ["ignore", "pipe", "inherit"],
}));
const settings = z.object({
  REPO_DIR: z.string(), STORE_BASE_URL: z.string().url(), GITHUB_REPO: z.string(),
  GITHUB_TOKEN: z.string(), PUBLISHER: z.enum(["auto", "local", "github-api"]),
  TELEGRAM_BOT_TOKEN: z.string(), TELEGRAM_ALLOWED_IDS: z.string(),
  MCP_TOKEN: z.string(), ALLOW_UNAUTH_MCP: z.enum(["0", "1"]), PORT: z.coerce.number().int().min(1).max(65535),
  ROUTEROS_MCP_URL: z.string(), ROUTEROS_MCP_TOKEN: z.string(), ROUTEROS_MCP_ROUTER_ID: z.string(),
  APP_NAME_PREFIX: z.string(),
}).parse(snapshot);

export const config = {
  repoDir: settings.REPO_DIR || path.resolve(here, "../.."),
  storeBaseUrl: settings.STORE_BASE_URL,
  githubRepo: settings.GITHUB_REPO,
  githubToken: settings.GITHUB_TOKEN,
  publisher: settings.PUBLISHER,
  telegramBotToken: settings.TELEGRAM_BOT_TOKEN,
  telegramAllowedIds: settings.TELEGRAM_ALLOWED_IDS.split(",").filter(Boolean).map(Number),
  mcpToken: settings.MCP_TOKEN,
  allowUnauthMcp: settings.ALLOW_UNAUTH_MCP === "1",
  httpPort: settings.PORT,
  appNamePrefix: settings.APP_NAME_PREFIX,
  routerosMcpUrl: settings.ROUTEROS_MCP_URL,
  routerosMcpToken: settings.ROUTEROS_MCP_TOKEN,
  routerosMcpRouterId: settings.ROUTEROS_MCP_ROUTER_ID,
};

const repoSchema = path.join(config.repoDir, "schemas", "routeros-app-yaml.schema.json");
export const schemaPath = existsSync(repoSchema) ? repoSchema : path.resolve(here, "../schemas/routeros-app-yaml.schema.json");
