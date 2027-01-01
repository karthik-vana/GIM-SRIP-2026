import { fork } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { setTimeout as wait } from "node:timers/promises";
import assert from "node:assert/strict";
import { join } from "node:path";
import { Directory, connect, type Credential } from "../src/protocol.ts";
import { verifyProof } from "../src/audit.ts";
import { loadPublic, requireThat } from "../src/crypto.ts";
import { StatusView, MAX_AGE_US, type Notice } from "../src/status.ts";

const now = () => Number(process.hrtime.bigint() / 1000n);
type Mode = "cached" | "bounded";
type Case = {
  mode: Mode;
  revoked: boolean;
  lag: number;
  offset: number;
  repeat: number;
};
type Message =
  | { kind: "pin"; key: string }
  | { kind: "notice"; update: Notice }
  | { kind: "committed"; sid: string; origin: number };
class StatusDenied extends Error {}
class ReceiverDirectory extends Directory {
  guard?: { serial: string; view: StatusView; mode: Mode };
  observation?: ReturnType<StatusView["inspect"]>;
  override active(claims: Credential["claims"]) {
    super.active(claims);
    if (this.guard && this.guard.serial === claims[3]) {
      this.observation = this.guard.view.inspect(this.guard.mode);
      if (this.observation.decision !== "delivered")
        throw new StatusDenied(this.observation.decision);
    }
  }
}

// Balanced conditions with a fixed reproducible shuffle, unrelated to keys.
function schedule() {
  const trials: Case[] = [];
  for (let repeat = 0; repeat < 10; repeat++)
    for (const mode of ["cached", "bounded"] as const)
      for (const revoked of [false, true])
        for (const lag of [0, 20, 50, -1])
          for (const offset of [10, 40, 70])
            trials.push({ mode, revoked, lag, offset, repeat });
  let seed = 202601;
  for (let i = trials.length - 1; i > 0; i--) {
    seed = (seed * 16807) % 2147483647;
    const j = Math.floor(((i + 1) * seed) / 2147483647);
    [trials[i], trials[j]] = [trials[j], trials[i]];
  }
  return trials;
}
async function run() {
  const authority = fork(
    new URL("./status-authority.ts", import.meta.url),
    [],
    { stdio: ["ignore", "ignore", "inherit", "ipc"] },
  );
  const ready = Promise.withResolvers<CryptoKey>();
  type Round = {
    sid: string;
    view: StatusView;
    initial: ReturnType<typeof Promise.withResolvers<void>>;
    start: ReturnType<typeof Promise.withResolvers<number>>;
  };
  let round: Round | undefined;
  const fatal = (error: Error) => {
    console.error(error);
    authority.kill();
    process.exit(1);
  };
  authority.on("error", fatal);
  authority.on("exit", () => {
    if (!authority.killed) fatal(new Error("Authority stopped early"));
  });
  authority.on("message", async (msg: Message) => {
    try {
      if (msg.kind === "pin") {
        ready.resolve(await loadPublic(msg.key, "ECDSA"));
        return;
      }
      const current = round;
      if (!current) return;
      if (msg.kind === "committed") {
        if (msg.sid === current.sid) current.start.resolve(msg.origin);
      } else if (msg.update.sid === current.sid) {
        await current.view.apply(msg.update);
        if (msg.update.version === 0) current.initial.resolve();
      }
    } catch (err) {
      fatal(err as Error);
    }
  });
  const header =
    "repeat,policy,truth,lag_ms,target_ms,check_us,first_update_us,version,issued_us,applied_us,outcome";
  const rows = [header];
  const began = new Date().toISOString();
  let watchdog = setTimeout(() => fatal(new Error("IPC timeout")), 10000);
  try {
    const issuer = await ready.promise;
    for (const c of schedule()) {
      watchdog.refresh();
      const d = new ReceiverDirectory(),
        scope = "telemetry:read";
      const a = await d.enroll("orbiter", scope),
        b = await d.enroll("station", scope);
      const session = await connect(d, a, b, scope);
      const payload = "x".repeat(256);
      const frame = await session.A.seal(payload);
      const binding = { sid: session.sid, serial: a.cert.claims[3] };
      const view = new StatusView(binding, issuer, now);
      round = {
        sid: session.sid,
        view,
        initial: Promise.withResolvers<void>(),
        start: Promise.withResolvers<number>(),
      };
      authority.send({
        kind: "begin",
        trial: { ...binding, lag: c.lag, revoked: c.revoked },
      });
      await round.initial.promise;
      d.guard = { view, mode: c.mode, serial: binding.serial };
      authority.send({ kind: "commit", sid: binding.sid });
      const t0 = await round.start.promise;
      const target = t0 + c.offset * 1000;
      while (now() < target)
        await wait(Math.max(1, Math.ceil((target - now()) / 1000)));
      let delivered = false;
      try {
        const result = await session.B.open(frame);
        assert.equal(result, payload);
        delivered = true;
      } catch (error) {
        if (!(error instanceof StatusDenied)) throw error;
      }
      const obs = d.observation;
      requireThat(obs?.current, "No observation");
      assert.equal(delivered, obs.decision === "delivered");
      await session.close(obs.decision);
      const proof = await d.log.export();
      await verifyProof(proof, proof.publicKey, proof.head);
      rows.push(
        [
          c.repeat,
          c.mode,
          c.revoked ? "revoked" : "active",
          c.lag,
          c.offset,
          obs.at - t0,
          obs.firstUpdate === undefined ? "" : obs.firstUpdate - t0,
          obs.current.version,
          obs.current.issued - t0,
          obs.current.applied - t0,
          obs.decision,
        ].join(","),
      );
      round = undefined;
    }
  } finally {
    clearTimeout(watchdog);
    authority.kill();
  }
  const out = process.argv[2] ?? "public/evidence";
  const text = rows.join("\n") + "\n";
  const files = [
    "scripts/propagation.ts",
    "scripts/status-authority.ts",
    "src/status.ts",
    "src/protocol.ts",
    "src/crypto.ts",
    "src/audit.ts",
  ];
  const metadata = {
    began,
    finished: new Date().toISOString(),
    platform: process.platform,
    node: process.version,
    count: rows.length - 1,
    heartbeatMs: 10,
    maxAgeUs: MAX_AGE_US,
    sha256: createHash("sha256").update(text).digest("hex"),
    sources: Object.fromEntries(
      files.map((k) => [
        k,
        createHash("sha256").update(readFileSync(k)).digest("hex"),
      ]),
    ),
  };
  writeFileSync(join(out, "propagation.csv"), text);
  writeFileSync(
    join(out, "propagation-run.json"),
    JSON.stringify(metadata, null, 2) + "\n",
  );
  console.log("Completed", rows.length - 1, "single-message sessions");
}
await run();
