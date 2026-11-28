import { config } from "../config.js";
import { GitHub, type StoreRepository } from "./github.js";
import { appEntry } from "./build-store.js";
import { sources } from "./publisher.js";

export function remoteClient(): GitHub {
  if (!config.githubToken) throw new Error("Токен GitHub не настроен в БД");
  return new GitHub(config.githubToken);
}
export async function remoteReadApps(gh: StoreRepository = remoteClient()) {
  const entries = await sources(gh, await gh.snapshot());
  return entries.map(e => appEntry(e.dir, e.yaml));
}
