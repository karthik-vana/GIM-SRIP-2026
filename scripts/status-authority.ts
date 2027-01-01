// Runs as a separate, short-lived child process, communicating only by IPC.
// The controller learns the event timestamp separately from the delayed
// signed updates. That timestamp only schedules a receive attempt.
import { pair, raw, requireThat } from "../src/crypto.ts";
import { issue, type Binding } from "../src/status.ts";
import { setTimeout as wait } from "node:timers/promises";
const now = () => Number(process.hrtime.bigint() / 1000n);
const signer = await pair("ECDSA");
type Trial = Binding & { lag: number; revoked: boolean };
let trial: Trial | undefined;
let ticker: ReturnType<typeof setInterval> | undefined;

async function send(t: Trial, version: number) {
  const issued = now();
  const update = await issue(signer.privateKey, {
    sid: t.sid,
    serial: t.serial,
    version,
    issued,
    revoked: version > 0 && t.revoked,
  });
  if (version > 0) {
    while (trial === t && now() - issued < t.lag * 1000)
      await wait(Math.ceil((t.lag * 1000 - now() + issued) / 1000));
  }
  if (trial === t) process.send!({ kind: "notice", update });
}
process.on(
  "message",
  async (
    msg: { kind: "begin"; trial: Trial } | { kind: "commit"; sid: string },
  ) => {
    if (msg.kind === "begin") {
      clearInterval(ticker);
      trial = msg.trial;
      await send(trial, 0);
    } else {
      const t = trial;
      requireThat(t && t.sid === msg.sid, "Unexpected trial");
      const origin = now();
      process.send!({ kind: "committed", sid: t.sid, origin });
      if (t.lag < 0) return;
      let version = 1;
      void send(t, version);
      ticker = setInterval(() => void send(t, ++version), 10);
    }
  },
);
process.on("disconnect", () => process.exit());
process.send!({ kind: "pin", key: await raw(signer.publicKey) });
