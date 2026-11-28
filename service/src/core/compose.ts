// M2: импорт docker-compose.yml -> одно приложение RouterOS (/app).
// Правила конвертации — docs/plan-store-combine.md §4.
import YAML from "yaml";
import { isIPv4 } from "node:net";
import { composeDocument } from "./compose-input.js";
import { readFileSync } from "node:fs";
import path from "node:path";
import { assertImageArch, checkImage, type ImageInfo, type TargetArch } from "./registry.js";
import { assertValid, type AppManifest, type AppService } from "./validate.js";
import { guessCategory } from "./converter.js";
import { placeholderIcon } from "./icons.js";

export interface ComposeImportOptions {
  name?: string;
  checkArm64?: boolean; // устаревшее имя флага; включает проверку архитектур
  arch?: TargetArch; // default: "any" (arm64 или amd64 CHR)

}

export interface ComposeResult {
  name: string;
  manifest: AppManifest;
  warnings: string[];
  files: Record<string, Buffer | string>;
}

function svcName(s: string): string {
  return s.replace(/[^a-zA-Z0-9_-]/g, "-");
}

function slug(p: string): string {
  return (
    p
      .replace(/^[.~/]+/, "")
      .replace(/[^a-zA-Z0-9-]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .toLowerCase()
      .slice(0, 30) || "vol"
  );
}

export async function importCompose(
  content: string,
  opts: ComposeImportOptions = {},
): Promise<ComposeResult> {
  const warnings: string[] = [];
  const doc = composeDocument.parse(YAML.parse(content, { prettyErrors: false }));

  const config = (await import("../config.js")).config;
  let name = opts.name ?? doc.name ?? "compose-app";
  name = name.toLowerCase().replace(/[^a-z0-9-]+/g, "-").replace(/^-+|-+$/g, "");
  if (config.appNamePrefix && !name.startsWith(config.appNamePrefix.toLowerCase())) {
    name = config.appNamePrefix + name;
  }
  if (!/^[A-Za-z0-9][A-Za-z0-9-]*$/.test(name)) {
    throw new Error(`Не получилось имя приложения: '${name}'`);
  }

  const services: Record<string, AppService> = Object.create(null);
  const volumes: Record<string, null> = {};
  let webAssigned = false;

  const total = Object.keys(doc.services).length;
  if (total > 8) warnings.push(`Сервисов много (${total}) — проверьте RAM роутера`);

  for (const [rawSvc, raw] of Object.entries(doc.services)) {
    const svc = svcName(rawSvc);
    if (Object.hasOwn(services, svc)) throw new Error(`Повтор имени сервиса: ${svc}`);
    if (Object.keys(raw.environment ?? {}).length || (raw.env_file && raw.env_file.length > 0)) {
      throw new Error(`Сервис '${rawSvc}' задаёт настройки через окружение. Перенесите их в БД приложения (механизм migrate-compose в README), затем импортируйте манифест с подключённой БД.`);
    }

    // build-only сервисы не переносим
    if (!raw?.image) {
      if (raw?.build) {
        warnings.push(
          `Сервис '${rawSvc}': только build: (без image) — пропущен; соберите образ (ghcr-push) и добавьте позже`,
        );
      } else {
        warnings.push(`Сервис '${rawSvc}': нет image — пропущен`);
      }
      continue;
    }
    if (raw.build) warnings.push(`Сервис '${rawSvc}': build: проигнорирован, использую image`);

    // проверка архитектур (arm64 и/или amd64 CHR)
    if (opts.checkArm64 !== false) {
      let info: ImageInfo | undefined;
      try {
        info = await checkImage(raw.image);
      } catch (e) {
        const firstSeg = String(raw.image).split("/")[0];
        const noRegistry = !firstSeg.includes(".");
        warnings.push(
          `Сервис '${rawSvc}': не удалось проверить образ (${e instanceof Error ? e.message : "ошибка реестра"})` +
            (noRegistry ? "; похоже на ЛОКАЛЬНЫЙ образ без registry — RouterOS не сможет его скачать" : "") +
            " — продолжаю",
        );

      }
      if (info) {
        assertImageArch(raw.image, info, opts.arch ?? "any", `сервис '${rawSvc}'`);
        if (!info.arm64) {
          warnings.push(`Сервис '${rawSvc}': нет linux/arm64 (образ только для MikroTik CHR x86_64)`);
        } else if (!info.amd64) {
          warnings.push(`Сервис '${rawSvc}': нет linux/amd64 (на MikroTik CHR x86_64 не запустится)`);
        }
      }
    }

    // порты
    const ports: string[] = [];
    for (const p of raw.ports ?? []) {
      if (typeof p === "object") {
        // long syntax
        const { target, published, protocol = "tcp", host_ip: bind } = p;
        if (bind !== undefined && !isIPv4(bind)) throw new Error(`Сервис '${rawSvc}': RouterOS не поддерживает этот адрес привязки`);
        if (!target || !published) {
          warnings.push(`Сервис '${rawSvc}': порт ${JSON.stringify(p)} без target/published — пропущен`);
          continue;
        }
        if (typeof published === "string" && published.includes("-")) {
          warnings.push(`Сервис '${rawSvc}': диапазон портов не поддерживается — пропущен`);
          continue;
        }
        const label = protocol === "tcp" && !webAssigned ? ((webAssigned = true), "web") : "";
        ports.push(`${bind ? bind + ":" : ""}${published}:${target}/${protocol}${label ? ":" + label : ""}`);
      } else {
        const s = String(p);
        if (s.includes("-")) {
          warnings.push(`Сервис '${rawSvc}': диапазон портов '${s}' не поддерживается — пропущен`);
          continue;
        }
        // [ip:]host:container[/proto]
        const m = s.match(/^(?:([\d.]+):)?(\d+):(\d+)(?:\/(tcp|udp))?$/);
        if (!m) {
          throw new Error(`Сервис '${rawSvc}': привязку порта нельзя перенести в RouterOS`);
        }
        const [, ip, host, cont, proto = "tcp"] = m;
        if (ip && !isIPv4(ip)) throw new Error(`Сервис '${rawSvc}': неверный IPv4`);
        const label = proto === "tcp" && !webAssigned ? ((webAssigned = true), "web") : "";
        ports.push(
          `${ip ? ip + ":" : ""}${host}:${cont}/${proto}${label ? ":" + label : ""}`,
        );
      }
    }

    // volumes
    const svcVolumes: string[] = [];
    for (const v of raw.volumes ?? []) {
      let s: string;
      if (typeof v === "string") {
        s = v;
      } else {
        if (v.type === "tmpfs") {
          warnings.push(`Сервис '${rawSvc}': tmpfs-том не поддерживается — пропущен`);
          continue;
        }
        if (!v.target) throw new Error(`Сервис '${rawSvc}': не задан каталог монтирования`);
        if (!v.source) {
          const n = `${svc}-${slug(v.target)}`;
          volumes[n] = null;
          svcVolumes.push(`${n}:${v.target}${v.read_only ? ":ro" : ""}`);
          continue;
        }
        s = `${v.source}:${v.target}${v.read_only ? ":ro" : ""}`;
      }
      const parts = s.split(":");
      if (parts.length >= 2) {
        const [src, dst, mode] = parts;
        if (src.startsWith(".") || src.startsWith("/")) {
          // bind mount -> именованный том (данные не переносятся)
          const n = slug(src);
          volumes[n] = null;
          svcVolumes.push(`${n}:${dst}${mode ? ":" + mode : ""}`);
          warnings.push(
            `Сервис '${rawSvc}': bind-том '${src}' заменён именованным '${n}' (содержимое НЕ скопировано)`,
          );
        } else {
          volumes[src] = null;
          svcVolumes.push(s);
        }
      } else {
        // анонимный
        const n = `${svc}-${slug(s)}`;
        volumes[n] = null;
        svcVolumes.push(`${n}:${s}`);
      }
    }

    // unsupported -> warnings
    if (raw.privileged) warnings.push(`Сервис '${rawSvc}': privileged не поддерживается RouterOS`);
    for (const c of raw.cap_add ?? []) warnings.push(`Сервис '${rawSvc}': cap_add ${c} — не поддерживается`);
    if (raw.network_mode === "host") warnings.push(`Сервис '${rawSvc}': network_mode host не поддерживается (у приложения один veth)`);
    for (const net of Object.keys(raw.networks ?? {})) warnings.push(`Сервис '${rawSvc}': сеть '${net}' проигнорирована (сервисы одного /app видны через localhost)`);
    if (raw.pid || raw.ipc || raw.cgroup) warnings.push(`Сервис '${rawSvc}': pid/ipc/cgroup namespace не поддерживаются`);
    const memLimit = raw.deploy?.resources?.limits?.memory;
    if (memLimit) warnings.push(`Сервис '${rawSvc}': memory limit ${memLimit} — проверьте RAM роутера`);
    if (raw.extends) warnings.push(`Сервис '${rawSvc}': extends не поддерживается`);
    if (raw.secrets) throw new Error(`Сервис '${rawSvc}': перенесите секреты в БД приложения до публикации`);

    services[svc] = {
      image: raw.image,
      ...(ports.length ? { ports } : {}),
      ...(svcVolumes.length ? { volumes: svcVolumes } : {}),
      ...(raw.depends_on
        ? {
            depends_on: Array.isArray(raw.depends_on)
              ? raw.depends_on.map(svcName)
              : Object.keys(raw.depends_on).map(svcName),
          }
        : {}),
      ...(raw.restart ? { restart: raw.restart } : {}),
      ...(raw.command ? { command: raw.command } : {}),
      ...(raw.entrypoint ? { entrypoint: raw.entrypoint } : {}),
      ...(raw.hostname ? { hostname: raw.hostname } : {}),
      ...(raw.healthcheck ? { healthcheck: raw.healthcheck } : {}),
    };
  }

  if (!Object.keys(services).length) {
    throw new Error("Не перенёсся ни один сервис (см. предупреждения)");
  }

  // верхние volumes из compose — просто объявляем
  for (const v of Object.keys(doc.volumes ?? {})) volumes[svcName(v)] = null;

  const manifest: AppManifest = {
    name,
    descr: doc.name ? `Импорт compose: ${doc.name}` : `Импорт docker-compose (${Object.keys(services).length} сервисов)`,
    category: guessCategory({ name: Object.values(services).map((s) => s.image).join(" ") }),
    icon: "icon.png",
    "auto-update": false,
    services,
    ...(Object.keys(volumes).length ? { volumes } : {}),
  };
  assertValid(manifest, `apps/${name}/app.yaml`);

  const appYaml = YAML.stringify(manifest, { lineWidth: 0, compat: "yaml-1.1" });
  const readme =
    `# ${name}\n\nИмпортировано из docker-compose.yml через store-combine.\n\n` +
    (warnings.length ? `## Предупреждения конвертации\n\n${warnings.map((w) => `- ⚠️ ${w}`).join("\n")}\n\n` : "") +
    `Манифест: \`apps/${name}/app.yaml\` — проверьте и поправьте при необходимости.\n`;

  return {
    name,
    manifest,
    warnings,
    files: {
      "app.yaml": appYaml,
      "README.md": readme,
      "icon.png": placeholderIcon(name),
    },
  };
}

/** Загрузка compose: путь или http(s) URL. */
export async function loadCompose(source: string, baseDir = "."): Promise<string> {
  if (/^https?:\/\//.test(source)) {
    let r: Response;
    try { r = await fetch(source); }
    catch { throw new Error("Не удалось подключиться к источнику Compose"); }
    if (!r.ok) throw new Error(`Не удалось скачать Compose (HTTP ${r.status})`);
    return r.text();
  }
  const p = path.isAbsolute(source) ? source : path.join(baseDir, source);
  return readFileSync(p, "utf8");
}
