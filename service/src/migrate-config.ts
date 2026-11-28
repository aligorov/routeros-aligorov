import { readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { parseEnv } from "node:util";
import { fileURLToPath } from "node:url";

const source = process.argv[2];
if (!source) throw new Error("Укажите путь к файлу прежней конфигурации");
const parsed = parseEnv(readFileSync(source, "utf8"));
const result = spawnSync("python3", [fileURLToPath(new URL("./settings.py", import.meta.url)), "import-json"], {
  input: JSON.stringify(parsed), stdio: ["pipe", "inherit", "inherit"],
});
if (result.error) throw result.error;
process.exitCode = result.status ?? 1;
