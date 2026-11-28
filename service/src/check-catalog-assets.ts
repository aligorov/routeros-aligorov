// CI checks the tracked assets in a clean checkout. A file extension is optional.
import { execFileSync } from "node:child_process";
import { closeSync, lstatSync, openSync, readSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { assertPublicAsset } from "./core/private-assets.js";

const root = path.resolve(process.argv[2] ?? fileURLToPath(new URL("../../", import.meta.url)));
const entries = execFileSync("git", ["ls-files", "-z", "--", "apps"], { cwd: root, encoding: "utf8", maxBuffer: 32 * 1024 * 1024 });
try {
  for (const name of entries.split("\0").filter(Boolean)) {
    const filename = path.join(root, name);
    const header = Buffer.alloc(32);
    let size = 0;
    if (lstatSync(filename).isFile()) {
      const fd = openSync(filename, "r");
      try { size = readSync(fd, header, 0, header.length, 0); }
      finally { closeSync(fd); }
    }
    assertPublicAsset(name, header.subarray(0, size));
  }
} catch (error) {
  console.error(error instanceof Error ? error.message : "Ошибка проверки файлов каталога");
  process.exitCode = 1;
}
