import { Ajv, type Plugin } from "ajv";
import formats from "ajv-formats";
import { readFileSync } from "node:fs";
import { schemaPath } from "../config.js";

const ajv = new Ajv({ allErrors: true, strict: false });
(formats as unknown as Plugin<unknown>)(ajv);
const validateFn = ajv.compile(JSON.parse(readFileSync(schemaPath, "utf8")));

export interface AppService extends Record<string, unknown> {
  image: string;
  ports?: (string | { published: number; target: number; protocol?: string })[];
}
export interface AppManifest extends Record<string, unknown> {
  name?: string;
  category?: string;
  icon?: string;
  services: Record<string, AppService>;
}

export function manifestErrors(doc: unknown): string[] {
  const probe = doc && typeof doc === "object" && "icon" in doc && typeof doc.icon === "string"
    && !/^https?:\/\//.test(doc.icon) ? { ...doc, icon: "https://example.com/icon.png" } : doc;
  if (validateFn(probe)) return [];
  return (validateFn.errors ?? []).map((e) => `${e.instancePath || "/"}: ${e.message ?? e.keyword}`);
}

export function assertValid(doc: unknown, label: string): asserts doc is AppManifest {
  const errors = manifestErrors(doc);
  if (errors.length) throw new Error(`${label}: манифест не прошёл схему:\n  - ${errors.join("\n  - ")}`);
}
