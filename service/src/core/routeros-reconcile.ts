import YAML from "yaml";

/** `commit` identifies the snapshot supplied by the caller. It does not verify its origin. */
export interface CatalogSnapshot {
  readonly commit: string;
  readonly cards: readonly CatalogCard[];
}
export interface CatalogCard { readonly name: string; readonly yaml: string }
/** The caller must establish the association with a catalog name; a RouterOS ID identifies an instance. */
export interface InstalledCard extends CatalogCard { readonly id: string }
export type BlockReason =
  | "invalid_instance_id" | "duplicate_instance_id" | "unknown_application" | "duplicate_catalog_name"
  | "invalid_card" | "yaml_changed" | "data_preservation_unconfirmed" | "services_changed"
  | "image_changed" | "image_repository_changed" | "unsupported_image" | "ports_changed"
  | "mounts_changed" | "legacy_configuration";
export interface ReconciliationEntry {
  readonly instanceId: string | null;
  readonly name: string | null;
  /** yaml_unchanged is not a claim about the installed container digest. */
  readonly status: "yaml_unchanged" | "blocked";
  readonly reasons: readonly BlockReason[];
}
export interface ReconciliationPlan {
  readonly status: "yaml_unchanged" | "blocked";
  readonly commit: string | null;
  readonly reason: "invalid_snapshot" | "no_matching_cards" | null;
  readonly entries: readonly ReconciliationEntry[];
}

type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
type JsonObject = { [key: string]: Json };
const namePattern = /^[a-z0-9][a-z0-9-]{0,127}$/i;
const idPattern = /^\*[a-f0-9]{1,16}$/i;
const commitPattern = /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/i;
const imagePattern = /^(?:[a-z0-9]+(?:[._-][a-z0-9]+)*(?::[0-9]{1,5})?\/)*[a-z0-9]+(?:[._-][a-z0-9]+)*(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}|@sha256:[a-f0-9]{64})?$/;
const maxYamlBytes = 1024 * 1024;

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value) &&
    (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null);
}

// Sort mappings only. Sequence order can change the meaning of commands, ports and mounts.
function canonical(value: unknown, ancestors = new Set<object>()): Json {
  if (value === null || typeof value === "boolean" || typeof value === "string") return value;
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value !== "object" || value === null || ancestors.has(value)) throw new Error("invalid YAML value");
  ancestors.add(value);
  try {
    if (Array.isArray(value)) return value.map(item => canonical(item, ancestors));
    if (!isObject(value)) throw new Error("invalid YAML object");
    const result: JsonObject = Object.create(null) as JsonObject;
    for (const key of Object.keys(value).sort()) result[key] = canonical(value[key], ancestors);
    return result;
  } finally { ancestors.delete(value); }
}

function parseCard(input: CatalogCard): JsonObject | null {
  if (!namePattern.test(input.name) || Buffer.byteLength(input.yaml, "utf8") > maxYamlBytes) return null;
  try {
    const doc = YAML.parseDocument(input.yaml, { uniqueKeys: true, strict: true });
    if (doc.errors.length || doc.warnings.length) return null;
    const value: unknown = doc.toJS({ maxAliasCount: 20 });
    if (!isObject(value) || value.name !== input.name || !isObject(value.services) || !Object.keys(value.services).length) return null;
    for (const [name, service] of Object.entries(value.services)) {
      if (!namePattern.test(name) || !isObject(service) || typeof service.image !== "string") return null;
    }
    return canonical(value) as JsonObject;
  } catch { return null; }
}
function same(left: unknown, right: unknown): boolean { return JSON.stringify(left) === JSON.stringify(right); }
function asObject(value: Json | undefined): JsonObject { return value as JsonObject; }
function hasEnvironment(service: JsonObject): boolean {
  const value = service.environment;
  return Array.isArray(value) ? value.length > 0 : isObject(value) ? Object.keys(value).length > 0 : value != null;
}
function repository(image: string): string | null {
  if (!imagePattern.test(image)) return null;
  const digest = image.indexOf("@");
  if (digest !== -1) return image.slice(0, digest);
  const colon = image.lastIndexOf(":");
  return colon > image.lastIndexOf("/") ? image.slice(0, colon) : image;
}
function makeEntry(id: string | null, name: string | null, reasons: Set<BlockReason>): ReconciliationEntry {
  const sorted = [...reasons].sort();
  return { instanceId: id, name, status: sorted.length ? "blocked" : "yaml_unchanged", reasons: sorted };
}

/**
 * Read-only YAML comparison. Never returns YAML, image references or configuration values.
 * The caller verifies Git provenance and maps installed instances to catalog entries. This
 * function neither establishes safe-to-update status nor supplies a concurrency guard.
 */
export function reconcileRouterOS(catalog: CatalogSnapshot, installed: readonly InstalledCard[]): ReconciliationPlan {
  if (!commitPattern.test(catalog.commit)) return { status: "blocked", commit: null, reason: "invalid_snapshot", entries: [] };
  if (!installed.length) return { status: "blocked", commit: catalog.commit.toLowerCase(), reason: "no_matching_cards", entries: [] };
  const expected = new Map<string, CatalogCard[]>();
  for (const card of catalog.cards) {
    if (!namePattern.test(card.name)) continue;
    const key = card.name.toLowerCase();
    expected.set(key, [...(expected.get(key) ?? []), card]);
  }
  const ids = new Map<string, number>();
  for (const card of installed) {
    if (idPattern.test(card.id)) {
      const key = card.id.toUpperCase();
      ids.set(key, (ids.get(key) ?? 0) + 1);
    }
  }
  const entries: ReconciliationEntry[] = [];
  for (const source of installed) {
    const validId = idPattern.test(source.id);
    const id = validId ? source.id.toUpperCase() : null;
    const reasons = new Set<BlockReason>();
    if (!id) reasons.add("invalid_instance_id");
    else if ((ids.get(id) ?? 0) > 1) reasons.add("duplicate_instance_id");
    const candidates = namePattern.test(source.name) ? expected.get(source.name.toLowerCase()) : undefined;
    if (!candidates) { reasons.add("unknown_application"); entries.push(makeEntry(id, null, reasons)); continue; }
    const name = candidates[0].name;
    if (candidates.length !== 1) { reasons.add("duplicate_catalog_name"); entries.push(makeEntry(id, name, reasons)); continue; }
    const old = parseCard(source);
    const next = parseCard(candidates[0]);
    if (!old || !next) { reasons.add("invalid_card"); entries.push(makeEntry(id, name, reasons)); continue; }
    if (!same(old, next)) {
      reasons.add("yaml_changed");
      reasons.add("data_preservation_unconfirmed");
      if (!same(old.volumes ?? null, next.volumes ?? null)) reasons.add("mounts_changed");
      const oldServices = asObject(old.services);
      const nextServices = asObject(next.services);
      const oldNames = Object.keys(oldServices);
      const nextNames = Object.keys(nextServices);
      if (!same(oldNames, nextNames)) reasons.add("services_changed");
      for (const key of new Set([...oldNames, ...nextNames])) {
        const oldService = oldServices[key];
        const nextService = nextServices[key];
        if (!isObject(oldService) || !isObject(nextService)) continue;
        const oldImage = oldService.image;
        const nextImage = nextService.image;
        if (typeof oldImage !== "string" || typeof nextImage !== "string") { reasons.add("unsupported_image"); continue; }
        const oldRepository = repository(oldImage);
        const nextRepository = repository(nextImage);
        if (!oldRepository || !nextRepository) reasons.add("unsupported_image");
        else {
          if (oldRepository !== nextRepository) reasons.add("image_repository_changed");
          if (oldImage !== nextImage) reasons.add("image_changed");
        }
        if (!same(oldService.ports ?? null, nextService.ports ?? null)) reasons.add("ports_changed");
        if (!same(oldService.volumes ?? null, nextService.volumes ?? null)) reasons.add("mounts_changed");
        if (hasEnvironment(oldService as JsonObject) || hasEnvironment(nextService as JsonObject)) reasons.add("legacy_configuration");
      }
    }
    entries.push(makeEntry(id, name, reasons));
  }
  entries.sort((a, b) => (a.instanceId ?? "").localeCompare(b.instanceId ?? "") || (a.name ?? "").localeCompare(b.name ?? ""));
  return { status: entries.some(item => item.status === "blocked") ? "blocked" : "yaml_unchanged", commit: catalog.commit.toLowerCase(), reason: null, entries };
}
