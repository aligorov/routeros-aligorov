import { createHash } from "node:crypto";
import { z } from "zod";

const digestSchema = z.string().regex(/^sha256:[0-9a-f]{64}$/);
const descriptor = z.object({ digest: digestSchema, size: z.number().int().nonnegative().optional() });
const imageManifest = z.object({ config: descriptor, layers: z.array(descriptor) });
const imageIndex = z.object({ manifests: z.array(descriptor.extend({
  platform: z.object({ os: z.string(), architecture: z.string() }).optional(),
})) });
const configFields = z.object({
  Env: z.array(z.string()).nullish(), ExposedPorts: z.record(z.unknown()).nullish(),
  Cmd: z.array(z.string()).nullish(), Entrypoint: z.array(z.string()).nullish(),
  Labels: z.record(z.string()).nullish(),
});
const imageConfig = z.object({
  os: z.string(), architecture: z.string(), config: configFields.nullish(),
});

async function verifiedJson(response: Response, expected?: string) {
  const bytes = Buffer.from(await response.arrayBuffer());
  const digest = "sha256:" + createHash("sha256").update(bytes).digest("hex");
  const header = response.headers.get("docker-content-digest");
  if ((expected && digest !== expected) || (header && digest !== header)) {
    throw new Error("Содержимое registry не совпало с digest");
  }
  const data: unknown = JSON.parse(bytes.toString("utf8"));
  return { digest, data };
}

export interface ImageInfo {
  input: string;
  imageRef: string;
  registry: "docker.io" | "ghcr.io" | string;
  name: string; // library/nginx, owner/app
  tag: string;
  arm64: boolean;
  amd64: boolean; // MikroTik CHR (x86_64)
  platforms: string[];
  digest?: string; // arm64 или основной digest
  amd64Digest?: string;
  sizeCompressed: number; // байты, сумма слоёв
  env: string[]; // "KEY=value"
  exposedPorts: string[]; // "80/tcp", "53/udp"
  cmd?: string[];
  entrypoint?: string[];
  labels: Record<string, string>;
  warnings: string[];
}

export function parseImage(input: string): {
  registryHost: string;
  authHost: string;
  name: string;
  tag: string;
  displayName: string;
  requestedDigest?: string;
} {
  const [s, requestedDigest, ...extra] = input.trim().split("@");
  if (extra.length || (requestedDigest !== undefined && !digestSchema.safeParse(requestedDigest).success)) {
    throw new Error("Некорректный digest образа, ожидается sha256");
  }
  let host = "docker.io";
  let rest = s;
  const parts = s.split("/");
  if (
    parts.length > 1 &&
    (parts[0].includes(".") || parts[0].includes(":") || parts[0] === "localhost")
  ) {
    host = parts[0];
    rest = parts.slice(1).join("/");
  }
  let tag = "latest";
  const last = rest.split("/").pop() ?? "";
  if (last.includes(":")) {
    const i = rest.lastIndexOf(":");
    tag = rest.slice(i + 1);
    rest = rest.slice(0, i);
  }
  if (!/^[a-z0-9]+(?:[._-]+[a-z0-9]+)*(?:\/[a-z0-9]+(?:[._-]+[a-z0-9]+)*)*$/.test(rest) || !/^[\w][\w.-]{0,127}$/.test(tag)) throw new Error(`Не удалось разобрать ссылку образа: ${input}`);

  const isDocker = host === "docker.io" || host === "registry-1.docker.io";
  const name = isDocker && !rest.includes("/") ? `library/${rest}` : rest;
  return {
    registryHost: isDocker ? "registry-1.docker.io" : host,
    authHost: isDocker ? "auth.docker.io" : host,
    name,
    tag,
    requestedDigest,
    displayName: `${isDocker ? "docker.io" : host}/${name}${requestedDigest ? "@" + requestedDigest : ":" + tag}`,
  };
}

async function getToken(authHost: string, name: string): Promise<string> {
  let url: string;
  if (authHost === "auth.docker.io") {
    url = `https://auth.docker.io/token?service=registry.docker.io&scope=repository:${name}:pull`;
  } else {
    url = `https://${authHost}/token?scope=repository:${name}:pull&service=${authHost}`;
  }
  const r = await fetch(url);
  if (!r.ok) throw new Error(`Токен registry не получен (HTTP ${r.status}): ${url}`);
  return z.object({ token: z.string().min(1) }).parse(await r.json()).token;
}

const ACCEPT_INDEX =
  "application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.index.v1+json";
const ACCEPT_MANIFEST =
  "application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.manifest.v1+json";
const ACCEPT_ANY = `${ACCEPT_INDEX}, ${ACCEPT_MANIFEST}`;

async function regFetch(
  registryHost: string,
  token: string,
  path: string,
  accept: string,
): Promise<Response> {
  const r = await fetch(`https://${registryHost}${path}`, {
    headers: { Authorization: `Bearer ${token}`, Accept: accept },
    redirect: "follow", // блобы редиректят на CDN
  });
  if (!r.ok) {
    throw new Error(`Registry ${path}: HTTP ${r.status} ${await r.text().catch(() => "")}`.slice(0, 300));
  }
  return r;
}

export async function checkImage(input: string): Promise<ImageInfo> {
  const ref = parseImage(input);
  const token = await getToken(ref.authHost, ref.name);

  const mr = await regFetch(
    ref.registryHost,
    token,
    `/v2/${ref.name}/manifests/${ref.requestedDigest ?? ref.tag}`,
    ACCEPT_ANY,
  );
  const manifest = await verifiedJson(mr, ref.requestedDigest);
  const index = imageIndex.safeParse(manifest.data);
  let target: z.infer<typeof imageManifest> | undefined;
  let arm64 = false;
  let amd64 = false;
  let platforms: string[] = [];
  let digest: string | undefined;
  let amd64Digest: string | undefined;
  const warnings: string[] = [];

  if (index.success) {
    const entries = index.data.manifests.filter(({ platform }) =>
      platform && platform.os !== "unknown" && platform.architecture !== "unknown");
    platforms = [...new Set(entries.map(({ platform }) => `${platform!.os}/${platform!.architecture}`))];
    const linux = entries.filter(({ platform }) => platform?.os === "linux");
    const arm = linux.find(({ platform }) => platform?.architecture === "arm64");
    const amd = linux.find(({ platform }) => platform?.architecture === "amd64");
    arm64 = Boolean(arm);
    amd64 = Boolean(amd);
    digest = arm?.digest ?? amd?.digest;
    amd64Digest = amd?.digest;
    if (digest) {
      const child = await regFetch(ref.registryHost, token, `/v2/${ref.name}/manifests/${digest}`, ACCEPT_MANIFEST);
      target = imageManifest.parse((await verifiedJson(child, digest)).data);
    }
  } else {
    target = imageManifest.parse(manifest.data);
    digest = manifest.digest;
  }

  let sizeCompressed = 0;
  let config: z.infer<typeof configFields> | null | undefined;
  if (target) {
    sizeCompressed = target.layers.reduce((total, layer) => total + (layer.size ?? 0), 0);
    const refDigest = target.config.digest;
    const response = await regFetch(ref.registryHost, token, `/v2/${ref.name}/blobs/${refDigest}`,
      "application/vnd.docker.container.image.v1+json");
    const blob = imageConfig.parse((await verifiedJson(response, refDigest)).data);
    config = blob.config;
    if (!index.success) {
      platforms = [`${blob.os}/${blob.architecture}`];
      arm64 = blob.os === "linux" && blob.architecture === "arm64";
      amd64 = blob.os === "linux" && blob.architecture === "amd64";
      if (amd64) amd64Digest = digest;
    }
  }
  if (!arm64) warnings.push("нет linux/arm64");
  if (!amd64) warnings.push("нет linux/amd64 (MikroTik CHR)");
  if (ref.tag === "latest" && !ref.requestedDigest) {
    warnings.push("тег latest нестабилен — укажите конкретную версию");
  }
  if (sizeCompressed > 400 * 1024 * 1024) {
    warnings.push(
      `большой образ: ${(sizeCompressed / 1024 / 1024).toFixed(0)} МБ (сжато) — проверьте RAM/диск роутера`,
    );
  }

  return {
    input,
    imageRef: ref.displayName,
    registry: ref.registryHost === "registry-1.docker.io" ? "docker.io" : ref.registryHost,
    name: ref.name,
    tag: ref.tag,
    arm64,
    amd64,
    platforms,
    digest,
    amd64Digest,
    sizeCompressed,
    env: config?.Env ?? [],
    exposedPorts: Object.keys(config?.ExposedPorts ?? {}),
    cmd: config?.Cmd ?? undefined,
    entrypoint: config?.Entrypoint ?? undefined,
    labels: config?.Labels ?? {},
    warnings,
  };
}

export type TargetArch = "any" | "arm64" | "amd64" | "chr" | "both";

export function assertImageArch(
  image: string,
  info: Pick<ImageInfo, "arm64" | "amd64" | "platforms">,
  arch: TargetArch = "any",
  contextLabel = "",
): void {
  const ctx = contextLabel ? ` (${contextLabel})` : "";
  if (arch === "arm64" && !info.arm64) {
    throw new Error(
      `Образ ${image}${ctx} не имеет linux/arm64 — на ARM-роутерах MikroTik не запустится. Добавление прервано.`,
    );
  }
  if ((arch === "amd64" || arch === "chr") && !info.amd64) {
    throw new Error(
      `Образ ${image}${ctx} не имеет linux/amd64 — на MikroTik CHR не запустится. Добавление прервано.`,
    );
  }
  if (arch === "both" && (!info.arm64 || !info.amd64)) {
    throw new Error(
      `Образ ${image}${ctx} не поддерживает обе архитектуры (linux/arm64 и linux/amd64 для CHR). Доступны: ${info.platforms.join(", ") || "нет"}.`,
    );
  }
  if (!info.arm64 && !info.amd64) {
    throw new Error(
      `Образ ${image}${ctx} не имеет ни linux/arm64 (ARM), ни linux/amd64 (CHR) — на MikroTik не запустится. Добавление прервано.`,
    );
  }
}

export function formatArchList(info: Pick<ImageInfo, "arm64" | "amd64" | "digest" | "amd64Digest">): string {
  const parts: string[] = [];
  if (info.arm64) parts.push(`linux/arm64 (${info.digest?.slice(0, 19) ?? "n/a"}…)`);
  if (info.amd64) parts.push(`linux/amd64 CHR (${info.amd64Digest?.slice(0, 19) ?? "n/a"}…)`);
  return parts.join(", ") || "нет";
}

export function formatInfo(info: ImageInfo): string {
  const mb = (info.sizeCompressed / 1024 / 1024).toFixed(1);
  const lines = [
    `Образ: ${info.imageRef}`,
    `arm64 (ARM): ${info.arm64 ? "✅ да" : "❌ нет"} | amd64 (CHR): ${info.amd64 ? "✅ да" : "❌ нет"}`,
    `Размер (сжато): ${mb} МБ`,
  ];
  if (info.exposedPorts.length) lines.push(`Порты контейнера: ${info.exposedPorts.join(", ")}`);
  if (Object.keys(info.labels).length) {
    lines.push(`Labels: ${Object.keys(info.labels).slice(0, 10).join(", ")}`);
  }
  if (info.warnings.length) lines.push(`⚠️ ${info.warnings.join("\n⚠️ ")}`);
  return lines.join("\n");
}
