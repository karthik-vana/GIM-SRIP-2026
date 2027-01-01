import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import assert from "node:assert/strict";

const root = "public/evidence/";
const sha = (file: string) =>
  createHash("sha256").update(readFileSync(file)).digest("hex");
const delays = [0, 20, 50, -1];
function reduceRun(directory: string) {
  const path = root + directory;
  const env = JSON.parse(readFileSync(path + "propagation-run.json", "utf8"));
  for (const [file, hash] of Object.entries(env.sources))
    assert.equal(sha(file), hash, file);
  assert.equal(env.sha256, sha(path + "propagation.csv"));
  assert.equal(env.count, 480);
  assert.equal(env.maxAgeUs, 30000);
  assert.equal(env.heartbeatMs, 10);
  const [header, ...lines] = readFileSync(path + "propagation.csv", "utf8")
    .trim()
    .split("\n");
  const cols = header.split(",");
  const data = lines.map((line) =>
    Object.fromEntries(line.split(",").map((v, i) => [cols[i], v])),
  );
  assert.equal(data.length, 480);
  function metrics(policy: string, lag?: number) {
    const selected = data.filter(
      (r) => r.policy === policy && (lag === undefined || +r.lag_ms === lag),
    );
    const active = selected.filter((r) => r.truth === "active"),
      revoked = selected.filter((r) => r.truth === "revoked");
    assert.equal(active.length, lag === undefined ? 120 : 30);
    assert.equal(revoked.length, active.length);
    const attempts = active.length;
    return {
      attempts,
      late: revoked.filter((r) => r.outcome === "delivered").length,
      withheld: active.filter((r) => r.outcome !== "delivered").length,
    };
  }
  return {
    // Exploratory paired replay. Each row is held fixed at the observed
    // decision instant. A different cutoff does not generate a new session.
    replay: Array.from({ length: 16 }, (_, i) => {
      const limit = (i + 1) * 5;
      const fresh = (r: Record<string, string>) =>
        +r.check_us - +r.issued_us < limit * 1000;
      return {
        limit,
        attempts: data.length / 2,
        late: data.filter(
          (r) => r.truth === "revoked" && +r.version === 0 && fresh(r),
        ).length,
        withheld: data.filter((r) => r.truth === "active" && !fresh(r)).length,
      };
    }),
    total: { cached: metrics("cached"), bounded: metrics("bounded") },
    conditions: delays.map((lag) => ({
      lag,
      cached: metrics("cached", lag),
      bounded: metrics("bounded", lag),
    })),
  };
}
const propagation = [reduceRun(""), reduceRun("repeat/")];
writeFileSync(
  root + "propagation-summary.json",
  JSON.stringify(propagation, null, 2) + "\n",
);
console.log(propagation.map((r) => r.total));
