// Offline migration of one service's legacy settings to a private SQLite file.
import { readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import YAML from "yaml";
import { composeDocument, legacySettings } from "./core/compose-input.js";

function main() {
  const [source, name, destination] = process.argv.slice(2);
  if (!source || !name || !destination) throw new Error("Укажите Compose-файл, имя сервиса и новый файл БД");
  const doc = composeDocument.parse(YAML.parse(readFileSync(source, "utf8"), { prettyErrors: false }));
  const service = doc.services[name];
  if (!service) throw new Error("Сервис отсутствует в Compose");
  const values = legacySettings(service, path.dirname(path.resolve(source)));
  const result = spawnSync("python3", [fileURLToPath(new URL("./settings.py", import.meta.url)),
    "--db", path.resolve(destination), "create-profile"], {
    input: JSON.stringify(values), stdio: ["pipe", "inherit", "inherit"],
  });
  if (result.error) throw result.error;
  if (result.status !== 0) throw new Error("Не удалось сохранить профиль");
  console.log(`Сохранено настроек: ${Object.keys(values).length}`);
}
try { main(); } catch (error) {
  console.error(error instanceof Error ? error.message : "Миграция завершилась ошибкой");
  process.exitCode = 1;
}
