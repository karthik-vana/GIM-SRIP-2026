import { readFileSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import assert from "node:assert/strict";
const root = "public/evidence/";
const env = JSON.parse(readFileSync(root + "environment.json", "utf8"));
for (const [path, hash] of Object.entries(env.sources))
  assert.equal(
    createHash("sha256").update(readFileSync(path)).digest("hex"),
    hash,
    path,
  );
function rows(file: string, count: number) {
  const [header, ...data] = readFileSync(root + file + ".csv", "utf8")
    .trim()
    .split("\n");
  const keys = header.split(",");
  assert.equal(data.length, count);
  return data.map((line) =>
    Object.fromEntries(line.split(",").map((s, i) => [keys[i], s])),
  );
}
function stats(data: number[]) {
  data.sort((a, b) => a - b);
  assert.ok(data.every((v) => Number.isFinite(v)));
  const q = (p: number) => data[Math.ceil(data.length * p) - 1];
  return {
    n: data.length,
    p25: q(0.25),
    p50: q(0.5),
    p75: q(0.75),
    p95: q(0.95),
  };
}
const latency = rows("latency", 300),
  load = rows("load", 80),
  receives = rows("overhead", 180),
  cases = rows("revocation", 384);
const times = Object.fromEntries(
  Object.keys(latency[0])
    .slice(1)
    .map((k) => [k, stats(latency.map((r) => +r[k]))]),
);
const batches = [1, 4, 16, 64].map((pairs) => {
  const group = load.filter((r) => +r.pairs === pairs);
  return {
    pairs,
    batch: stats(group.map((r) => +r.batch_ms)),
    rate: stats(group.map((r) => +r.sessions_per_second)),
  };
});
const policies = ["snapshot", "entry", "release"].map((policy) => {
  const group = cases.filter((r) => r.policy === policy);
  function sum(phase: string, field: string) {
    return group
      .filter((r) => r.phase === phase)
      .reduce((acc, r) => acc + Number(r[field]), 0);
  }
  const per = receives.filter((r) => r.policy === policy);
  const paired = per.map(
    (r) =>
      +r.us_per_frame -
      Number(
        receives.find((o) => o.block === r.block && o.policy === "snapshot")!
          .us_per_frame,
      ),
  );
  return {
    policy,
    queued: sum("queued", "delivered"),
    pending: sum("pending", "delivered"),
    trials: group.length,
    perPhase: sum("queued", "queued"),
    cost: stats(per.map((r) => +r.us_per_frame)),
    difference: stats(paired),
  };
});
const json = JSON.stringify({ times, batches, policies }, null, 2) + "\n";
console.log(json);
writeFileSync(root + "summary.json", json);
