// New prospective study. See docs/AGE-STUDY.md. This keeps the historical
// two-process runner byte-identical for independent verification.
import { fork } from "node:child_process";
import { createHash } from "node:crypto";
import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { gzipSync } from "node:zlib";
import { connect, Directory, type Credential } from "../src/protocol.ts";
import { verifyProof } from "../src/audit.ts";
import { loadPublic, requireThat } from "../src/crypto.ts";
import { StatusView, type Notice } from "../src/status.ts";

const count = () => Number(process.hrtime.bigint() / 1000n);
const hash = (x: Uint8Array) => createHash("sha256").update(x).digest("hex");
type Trial = {
  maxAgeMs: number;
  revoked: boolean;
  lag: number;
  targetMs: number;
};
function schedule(seed: number) {
  const grid: Trial[] = [];
  for (let targetMs = 1; targetMs <= 80; targetMs++)
    for (const lag of [0, 20, 50, -1])
      for (const revoked of [false, true])
        for (const maxAgeMs of [30, 35])
          grid.push({ maxAgeMs, revoked, lag, targetMs });
  for (let j = grid.length - 1; j > 0; j--) {
    seed = (seed * 16807) % 2147483647;
    const k = Math.floor((seed * (j + 1)) / 2147483647);
    [grid[j], grid[k]] = [grid[k], grid[j]];
  }
  return grid;
}
class Denied extends Error {}
class Receiver extends Directory {
  control?: { serial: string; view: StatusView; maxAgeMs: number };
  observation?: ReturnType<StatusView["inspect"]>;
  outcome?: "delivered" | "expired" | "revoked";
  override active(c: Credential["claims"]) {
    super.active(c);
    const ctl = this.control;
    if (!ctl || c[3] !== ctl.serial) return;
    assert.ok(!this.observation, "Exactly one sender check required");
    const v = (this.observation = ctl.view.inspect("cached"));
    requireThat(v.current, "Missing initial grant");
    this.outcome = v.current.revoked
      ? "revoked"
      : v.at - v.current.issued >= ctl.maxAgeMs * 1000
        ? "expired"
        : "delivered";
    if (this.outcome !== "delivered") throw new Denied(this.outcome);
  }
}
type Msg =
  | { kind: "pin"; key: string }
  | { kind: "notice"; update: Notice }
  | { kind: "committed"; sid: string; origin: number };
type State = {
  sid: string;
  view: StatusView;
  grant: ReturnType<typeof Promise.withResolvers<void>>;
  start: ReturnType<typeof Promise.withResolvers<number>>;
};

async function sweep(dest: string, seed: number) {
  const started = new Date().toISOString();
  const rows: string[] = [];
  const child = fork(new URL("./status-authority.ts", import.meta.url), [], {
    stdio: ["ignore", "ignore", "inherit", "ipc"],
  });
  const pin = Promise.withResolvers<string>();
  let state: State | undefined;
  const stop = (e: Error) => {
    console.error(e);
    child.kill();
    process.exit(1);
  };
  const timer = setTimeout(() => stop(new Error("Timeout")), 10000);
  child.on("exit", () => {
    if (!child.killed) stop(new Error("Authority stopped"));
  });
  child.on("error", stop);
  child.on("message", async (msg: Msg) => {
    try {
      if (msg.kind === "pin") {
        pin.resolve(msg.key);
        return;
      }
      const s = state;
      if (!s) return;
      if (msg.kind === "committed") {
        if (msg.sid === s.sid) s.start.resolve(msg.origin);
      } else if (msg.update.sid === s.sid) {
        await s.view.apply(msg.update);
        if (msg.update.version === 0) s.grant.resolve();
      }
    } catch (e) {
      stop(e as Error);
    }
  });
  try {
    const key = await pin.promise;
    const issuer = await loadPublic(key, "ECDSA");
    for (const trial of schedule(seed)) {
      timer.refresh();
      const d = new Receiver(),
        scope = "telemetry:read";
      const a = await d.enroll("orbiter", scope),
        b = await d.enroll("station", scope);
      const session = await connect(d, a, b, scope);
      const text = "x".repeat(256);
      const frame = await session.A.seal(text);
      const binding = { sid: session.sid, serial: a.cert.claims[3] };
      const view = new StatusView(binding, issuer, count);
      state = {
        sid: session.sid,
        view,
        grant: Promise.withResolvers<void>(),
        start: Promise.withResolvers<number>(),
      };
      child.send({
        kind: "begin",
        trial: { ...binding, lag: trial.lag, revoked: trial.revoked },
      });
      await state.grant.promise;
      d.control = { serial: binding.serial, view, maxAgeMs: trial.maxAgeMs };
      child.send({ kind: "commit", sid: binding.sid });
      const origin = await state.start.promise;
      const target = origin + 1000 * trial.targetMs;
      while (count() < target)
        await delay(Math.max(1, Math.ceil((target - count()) / 1000)));
      let delivered = false;
      try {
        assert.equal(await session.B.open(frame), text);
        delivered = true;
      } catch (e) {
        if (!(e instanceof Denied)) throw e;
      }
      const obs = d.observation;
      requireThat(obs?.current && d.outcome, "Observation missing");
      assert.equal(delivered, d.outcome === "delivered");
      await session.close(d.outcome);
      const proof = await d.log.export();
      await verifyProof(proof, proof.publicKey, proof.head);
      rows.push(
        JSON.stringify({
          trial,
          origin,
          at: obs.at,
          first: obs.firstUpdate ?? null,
          notice: obs.current,
          outcome: d.outcome,
          proof,
        }),
      );
      state = undefined;
    }
    assert.equal(rows.length, 1280);
    const archive = gzipSync(rows.join("\n") + "\n", { level: 9 });
    const sources = [
      "src/audit.ts",
      "src/crypto.ts",
      "src/protocol.ts",
      "src/status.ts",
      "scripts/status-authority.ts",
      "scripts/age-study.ts",
      "docs/AGE-STUDY.md",
    ];
    const manifest = {
      seed,
      key,
      started,
      finished: new Date().toISOString(),
      node: process.version,
      platform: process.platform,
      sha256: hash(archive),
      count: rows.length,
      sources: Object.fromEntries(
        sources.map((k) => [k, hash(readFileSync(k))]),
      ),
    };
    const path = join(dest, "age-" + seed);
    writeFileSync(path + ".jsonl.gz", archive, { flag: "wx" });
    writeFileSync(path + ".json", JSON.stringify(manifest, null, 2) + "\n", {
      flag: "wx",
    });
    console.log("Completed", rows.length, "sessions for seed", seed);
  } finally {
    clearTimeout(timer);
    child.kill();
  }
}
const dest = process.argv[2];
requireThat(dest, "Specify an empty destination directory");
for (const seed of [1729, 2027]) await sweep(dest, seed);
