import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import test from "node:test";
import YAML from "yaml";
import { reconcileRouterOS, type CatalogCard, type InstalledCard } from "../src/core/routeros-reconcile.js";

const commit = "a".repeat(40);
const card = (name: string, image: string, extra = ""): CatalogCard => ({ name, yaml:
  `name: ${name}\nservices:\n  main:\n    image: ${image}\n${extra}` });
const instance = (input: CatalogCard, id = "*1"): InstalledCard => ({ ...input, id });
const image = "ghcr.io/example/app";
const target = card("A-demo", `${image}:1.7.8`, '    ports: ["8092:8080/tcp"]\n    volumes: ["data:/data"]\n');
const catalog = { commit, cards: [target] };

test("changed manifests are blocked and do not disclose configuration or secrets", () => {
  const secret = "private-fixture-password";
  const old = card("A-demo", `${image}:1`, `    ports: ["9000:8080/tcp"]\n    volumes: ["${secret}:/old"]\n    environment:\n      UI_PASSWORD: ${secret}\n`);
  const plan = reconcileRouterOS(catalog, [instance(old)]);
  assert.equal(plan.status, "blocked");
  assert.deepEqual(plan.entries[0].reasons, ["data_preservation_unconfirmed", "image_changed", "legacy_configuration", "mounts_changed", "ports_changed", "yaml_changed"]);
  assert.ok(!JSON.stringify(plan).includes(secret));
  assert.ok(!JSON.stringify(plan).includes(image));
  assert.deepEqual(plan, reconcileRouterOS(catalog, [instance(old)]));
});

test("an equal manifest means only YAML equality, not an equal installed image digest", () => {
  const result = reconcileRouterOS(catalog, [instance(target)]);
  assert.equal(result.status, "yaml_unchanged");
  assert.deepEqual(result.entries[0].reasons, []);
  assert.deepEqual(reconcileRouterOS({ commit: "main", cards: [target] }, [instance(target)]),
    { status: "blocked", commit: null, reason: "invalid_snapshot", entries: [] });
});

test("each RouterOS instance is independent; duplicate or invalid identifiers fail closed", () => {
  const two = reconcileRouterOS(catalog, [instance(target, "*1"), instance(target, "*2")]);
  assert.equal(two.entries.length, 2);
  assert.deepEqual(two.entries.map(entry => entry.instanceId), ["*1", "*2"]);
  assert.equal(two.status, "yaml_unchanged");
  const duplicated = reconcileRouterOS(catalog, [instance(target, "*a"), instance(target, "*A")]);
  assert.ok(duplicated.entries.every(entry => entry.reasons.includes("duplicate_instance_id")));
  assert.ok(reconcileRouterOS(catalog, [instance(target, "password")]).entries[0].reasons.includes("invalid_instance_id"));
  assert.ok(reconcileRouterOS({ commit, cards: [target, target] }, [instance(target)]).entries[0].reasons.includes("duplicate_catalog_name"));
  assert.equal(reconcileRouterOS(catalog, [instance(card("other", `${image}:1`))]).entries[0].name, null);
});

test("mapping order does not matter; sequence order always matters", () => {
  const a = { name: "A-demo", yaml: `name: A-demo\ndescription: example\nservices:\n  main:\n    image: ${image}:1\n    command: [one, two]\n` };
  const b = { name: "A-demo", yaml: `services:\n  main:\n    command: [one, two]\n    image: ${image}:1\nname: A-demo\ndescription: example\n` };
  const reversed = { ...b, yaml: b.yaml.replace("[one, two]", "[two, one]") };
  assert.equal(reconcileRouterOS({ commit, cards: [a] }, [instance(b)]).status, "yaml_unchanged");
  assert.ok(reconcileRouterOS({ commit, cards: [a] }, [instance(reversed)]).entries[0].reasons.includes("yaml_changed"));
});

test("real image tags, repository moves, registry ports and digest references are recognized", () => {
  for (const reference of ["ghcr.io/x/image:push-gateway-1.1.0", "ghcr.io/x/image:2.0.5-db.1", "localhost:5000/x/image:1.27-alpine", `ghcr.io/x/image@sha256:${"a".repeat(64)}`]) {
    const next = card("A-demo", reference);
    const old = card("A-demo", "ghcr.io/x/image:old");
    const reasons = reconcileRouterOS({ commit, cards: [next] }, [instance(old)]).entries[0].reasons;
    assert.ok(!reasons.includes("unsupported_image"), reference);
  }
  const old = card("A-demo", "ghcr.io/example/old:1");
  const next = card("A-demo", "ghcr.io/example/new:push-gateway-1.1.0");
  assert.ok(reconcileRouterOS({ commit, cards: [next] }, [instance(old)]).entries[0].reasons.includes("image_repository_changed"));
});

test("malformed YAML, unsafe image references and cyclic aliases fail closed without leaks", () => {
  assert.ok(reconcileRouterOS(catalog, [instance({ ...target, yaml: "name: [invalid" })]).entries[0].reasons.includes("invalid_card"));
  assert.ok(reconcileRouterOS(catalog, [instance({ ...target, yaml: "name: A-demo\nservices: &loop\n  main: *loop\n" })]).entries[0].reasons.includes("invalid_card"));
  const secret = "private-fixture-password";
  const credentialRef = card("A-demo", `https://user:${secret}@example.invalid/app:1`);
  const plan = reconcileRouterOS(catalog, [instance(credentialRef)]);
  assert.ok(plan.entries[0].reasons.includes("unsupported_image"));
  assert.ok(!JSON.stringify(plan).includes(secret));
});

test("all repository catalog cards compare to themselves, including two-service ICE", () => {
  const apps = new URL("../../apps/", import.meta.url);
  const cards: CatalogCard[] = [];
  for (const dir of readdirSync(apps)) {
    if (dir.startsWith("_") || dir.startsWith(".")) continue;
    const yaml = readFileSync(new URL(`${dir}/app.yaml`, apps), "utf8");
    const parsed: unknown = YAML.parse(yaml);
    assert.ok(typeof parsed === "object" && parsed !== null && "name" in parsed && typeof parsed.name === "string");
    cards.push({ name: parsed.name, yaml });
  }
  const result = reconcileRouterOS({ commit, cards }, cards.map((entry, index) => instance(entry, `*${(index + 1).toString(16)}`)));
  assert.equal(result.status, "yaml_unchanged");
  assert.equal(result.entries.length, cards.length);
});
