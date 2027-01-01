import assert from "node:assert/strict";
import { writeFileSync, readFileSync } from "node:fs";
import { cpus, availableParallelism, arch, platform, release } from "node:os";
import { setup, connect, type Policy } from "../src/protocol.ts";
import { verifyProof } from "../src/audit.ts";
import { createHash } from "node:crypto";

const root = "public/evidence/";
const policies: Policy[] = ["snapshot", "entry", "release"];
const payload = "x".repeat(256);
const now = () => performance.now();
const save = (name: string, header: string, rows: (string | number)[][]) =>
  writeFileSync(
    root + name + ".csv",
    [header, ...rows.map((x) => x.join(","))].join("\n") + "\n",
  );
const start = new Date().toISOString();
const optional = (path: string) => {
  try {
    return readFileSync(path, "utf8").trim();
  } catch {
    return null;
  }
};
async function life() {
  const t = [now()];
  const { d, a, b, scope } = await setup();
  t.push(now());
  const s = await connect(d, a, b, scope, () => t.push(now()));
  const frame = await s.A.seal(payload);
  const plain = await s.B.open(frame);
  t.push(now());
  assert.equal(plain, payload);
  await s.close("Delivered");
  const p = await d.log.export();
  await verifyProof(p, p.publicKey, p.head);
  t.push(now());
  return t
    .slice(1)
    .map((v, i) => v - t[i])
    .concat(t[4] - t[1], t[6] - t[0]);
}
const times: number[][] = [];
for (let i = -20; i < 300; i++) {
  const m = await life();
  if (i >= 0) times.push([i, ...m]);
}
save(
  "latency",
  "trial,enrollment,request,challenge,keys,exchange,audit,handshake,total",
  times,
);

const load: number[][] = [];
const levels = [1, 4, 16, 64];
for (let i = -1; i < 20; i++)
  for (let j = 0; j < 4; j++) {
    const pairs = levels[(j + i + 4) % 4];
    const t = now();
    await Promise.all(Array.from({ length: pairs }, () => life()));
    const ms = now() - t;
    if (i >= 0) load.push([i, pairs, ms, (1000 * pairs) / ms]);
  }
save("load", "block,pairs,batch_ms,sessions_per_second", load);

const overhead: (number | string)[][] = [];
for (let i = -6; i < 60; i++) {
  for (let j = 0; j < 3; j++) {
    const policy = policies[(j + i + 6) % 3];
    const { d, a, b, scope } = await setup();
    const s = await connect(d, a, b, scope, undefined, policy);
    const frames = [];
    for (let k = 0; k < 32; k++) frames.push(await s.A.seal(payload));
    const t = now();
    for (const f of frames) assert.equal(await s.B.open(f), payload);
    const elapsed = now() - t;
    if (i >= 0)
      overhead.push([i, policy, elapsed, (elapsed * 1000) / frames.length]);
    await s.close("Delivered");
  }
}
save("overhead", "block,policy,batch_ms,us_per_frame", overhead);

const rows: (number | string)[][] = [];
for (let repeat = 0; repeat < 4; repeat++)
  for (const policy of policies)
    for (const target of ["sender", "receiver"])
      for (const phase of ["queued", "pending"])
        for (let count = 1; count <= 8; count++) {
          const { d, a, b, scope } = await setup();
          const s = await connect(d, a, b, scope, undefined, policy);
          const frames = [];
          for (let k = 0; k < count; k++) frames.push(await s.A.seal(payload));
          // In the pending case Web Crypto has been called, but its promise cannot
          // resume the handler until this synchronous turn (including revocation) ends.
          const first = phase === "pending" ? s.B.open(frames[0]) : null;
          const event = d.revoke(target === "sender" ? a.cert : b.cert);
          let delivered = 0,
            denied = 0;
          for (const [i, f] of frames.entries()) {
            try {
              assert.equal(
                await (i === 0 && first ? first : s.B.open(f)),
                payload,
              );
              delivered++;
            } catch (e) {
              if (!(e instanceof Error) || e.message !== "Credential revoked")
                throw e;
              denied++;
              break;
            }
          }
          await event;
          await s.close(denied ? "Credential revoked" : "Delivered");
          rows.push([
            repeat,
            policy,
            target,
            phase,
            count,
            delivered,
            denied,
            count - delivered - denied,
          ]);
        }
save(
  "revocation",
  "repeat,policy,peer,phase,queued,delivered,denied,unattempted",
  rows,
);
writeFileSync(
  root + "environment.json",
  JSON.stringify(
    {
      start,
      finish: new Date().toISOString(),
      node: process.version,
      openssl: process.versions.openssl,
      platform: platform(),
      release: release(),
      arch: arch(),
      model: cpus()[0].model,
      availableParallelism: availableParallelism(),
      cpuQuota: optional("/sys/fs/cgroup/cpu.max"),
      memoryLimit: optional("/sys/fs/cgroup/memory.max"),
      workerPool: process.env.UV_THREADPOOL_SIZE ?? "default",
      sources: Object.fromEntries(
        [
          "src/protocol.ts",
          "src/audit.ts",
          "src/crypto.ts",
          "scripts/experiment.ts",
        ].map((path) => [
          path,
          createHash("sha256").update(readFileSync(path)).digest("hex"),
        ]),
      ),
    },
    null,
    2,
  ) + "\n",
);
