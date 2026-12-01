import { createHash } from "node:crypto";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import YAML from "yaml";
import { z } from "zod";
import { GitHub, type StoreRepository } from "./github.js";
import { reconcileRouterOS, type CatalogCard, type CatalogSnapshot, type InstalledCard, type ReconciliationPlan } from "./routeros-reconcile.js";

const maxStoreBytes = 16 * 1024 * 1024;
const pageLimit = 200;
const pageSchema = z.object({
  items: z.array(z.unknown()), has_more: z.boolean(), next_offset: z.number().int().nonnegative().nullable().optional(),
  truncated_for_size: z.boolean().optional(), offset: z.number().int().nonnegative().optional(),
});
const itemSchema = z.object({
  ".id": z.string(), name: z.string(), yaml: z.string(), "app-store-url": z.string(),
});
const toolResultSchema = z.object({
  isError: z.boolean().optional(), structuredContent: z.unknown().optional(),
  content: z.array(z.object({ type: z.string(), text: z.string().optional() })),
});
const MAX_PAGES = 1000;

/** Reads one tracked store.yaml from a GitHub main snapshot; it never uses a dirty checkout. */
export async function loadGitCatalog(repo: Pick<StoreRepository, "snapshot" | "read">): Promise<CatalogSnapshot> {
  const snapshot = await repo.snapshot();
  const file = snapshot.files.get("store.yaml");
  if (!file || file.mode !== "100644" || !/^[a-f0-9]{40}$/.test(file.sha)) throw new Error("В Git-снимке отсутствует корректный store.yaml");
  const bytes = await repo.read("store.yaml", file);
  if (bytes.length > maxStoreBytes) throw new Error("Слишком большой Git-каталог");
  const hash = createHash("sha1").update(`blob ${bytes.length}\0`).update(bytes).digest("hex");
  if (hash !== file.sha) throw new Error("Контрольная сумма Git-каталога не совпадает");
  let value: unknown;
  try {
    const document = YAML.parseDocument(bytes.toString("utf8"), { uniqueKeys: true, strict: true });
    if (document.errors.length || document.warnings.length) throw new Error();
    value = document.toJS({ maxAliasCount: 20 });
  } catch { throw new Error("Не удалось разобрать Git-каталог"); }
  if (!Array.isArray(value)) throw new Error("Git-каталог должен содержать список приложений");
  const cards: CatalogCard[] = [];
  try {
    for (const entry of value as unknown[]) {
      if (entry === null || typeof entry !== "object" || Array.isArray(entry) || !("name" in entry) || typeof entry.name !== "string") throw new Error();
      cards.push({ name: entry.name, yaml: YAML.stringify(entry) });
    }
  } catch { throw new Error("Git-каталог содержит некорректные карточки"); }
  return { commit: snapshot.head, cards };
}

export interface ToolResult {
  readonly isError?: boolean;
  readonly structuredContent?: unknown;
  readonly content: readonly { readonly type: string; readonly text?: string }[];
}
export type PageReader = (offset: number) => Promise<ToolResult>;

/** Returns only entries explicitly attributed to this store; fails on incomplete pages. */
export async function loadInstalledCards(readPage: PageReader, storeUrl: string): Promise<InstalledCard[]> {
  const cards: InstalledCard[] = [];
  const seen = new Set<string>();
  let offset = 0;
  for (let pageNumber = 0; pageNumber < MAX_PAGES; pageNumber++) {
    const result = await readPage(offset);
    if (result.isError) throw new Error("MCP не предоставил список карточек");
    let data: unknown = result.structuredContent;
    if (data === undefined) {
      const text = result.content.filter(item => item.type === "text");
      if (text.length !== 1 || typeof text[0].text !== "string") throw new Error("Некорректный ответ MCP");
      try { data = JSON.parse(text[0].text) as unknown; }
      catch { throw new Error("Некорректный JSON в ответе MCP"); }
    }
    const parsed = pageSchema.safeParse(data);
    if (!parsed.success) throw new Error("Некорректная страница списка RouterOS");
    const page = parsed.data;
    if (page.offset !== undefined && page.offset !== offset) throw new Error("Смещение страницы RouterOS не совпадает");
    for (const raw of page.items) {
      if (raw === null || typeof raw !== "object" || Array.isArray(raw)) throw new Error("Некорректная карточка RouterOS");
      if (!(".id" in raw) || typeof raw[".id"] !== "string") throw new Error("В карточке RouterOS отсутствует идентификатор");
      const id = raw[".id"].toUpperCase();
      if (seen.has(id)) throw new Error("Список RouterOS изменился при чтении; повторите проверку");
      seen.add(id);
      if (!("app-store-url" in raw) || raw["app-store-url"] !== storeUrl) continue;
      const item = itemSchema.safeParse(raw);
      if (!item.success) throw new Error("В карточке RouterOS отсутствует YAML или идентификатор");
      cards.push({ id, name: item.data.name, yaml: item.data.yaml });
    }
    if (!page.has_more) {
      if (page.truncated_for_size) throw new Error("Получен неполный список RouterOS");
      return cards;
    }
    if (page.next_offset == null || page.next_offset <= offset || page.next_offset !== offset + page.items.length) {
      throw new Error("Некорректная пагинация списка RouterOS");
    }
    offset = page.next_offset;
  }
  throw new Error("Превышен предел страниц RouterOS");
}

export interface RouterInspectionOptions {
  readonly url: string;
  readonly token: string;
  readonly routerId: string;
  readonly storeUrl: string;
  readonly githubRepo: string;
  readonly githubToken: string;
}

/** The only remote router operation performed here is an MCP app list. */
export async function inspectRouter(options: RouterInspectionOptions): Promise<ReconciliationPlan> {
  if (!options.url || !options.token) throw new Error("В БД не заданы ROUTEROS_MCP_URL и ROUTEROS_MCP_TOKEN");
  let endpoint: URL;
  try { endpoint = new URL(options.url); } catch { throw new Error("Недопустимый адрес RouterOS MCP"); }
  if (endpoint.protocol !== "https:" || endpoint.username || endpoint.password || endpoint.search || endpoint.hash) {
    throw new Error("Для RouterOS MCP требуется HTTPS URL без учётных данных и параметров");
  }
  const catalog = await loadGitCatalog(new GitHub(options.githubToken, options.githubRepo));
  const client = new Client({ name: "store-combine-routeros-inspect", version: "0.2.0" });
  try {
    const transport = new StreamableHTTPClientTransport(endpoint, {
      requestInit: { headers: { Authorization: `Bearer ${options.token}` }, redirect: "error" },
    });
    await client.connect(transport, { timeout: 20000 });
    const installed = await loadInstalledCards(async offset => {
      const raw = await client.callTool({
        name: "mikrotik_manage_containers_and_apps", arguments: {
          router: options.routerId, target: "app", action: "list", limit: pageLimit, offset,
          proplist: [".id", "name", "yaml", "app-store-url"], response_format: "json",
        },
      }, undefined, { timeout: 30000 });
      const result = toolResultSchema.safeParse(raw);
      if (!result.success) throw new Error("Некорректный ответ MCP");
      return result.data;
    }, options.storeUrl);
    return reconcileRouterOS(catalog, installed);
  } catch {
    // Never forward remote errors: a gateway can include URLs, auth, or YAML in an error.
    throw new Error("Не удалось прочитать карточки через RouterOS MCP; проверьте подключение и доступ к профилю");
  } finally {
    await client.close().catch(() => undefined);
  }
}
