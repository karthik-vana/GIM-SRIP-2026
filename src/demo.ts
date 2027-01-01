import { connect, setup, type Step } from "./protocol.ts";
import { verifyProof } from "./audit.ts";
import { requireThat } from "./crypto.ts";
export type Example = "read" | "write" | "revoke" | "pending";
export async function demonstrate(
  example: Example,
  message: string,
  step: Step = () => {},
) {
  const { d, a, b, scope } = await setup();
  step(1, a.cert.claims[3]);
  let ciphertext = "",
    decoded = "",
    outcome = "",
    sid = "";
  const started = performance.now();
  try {
    const s = await connect(
      d,
      a,
      b,
      example === "write" ? "telemetry:write" : scope,
      step,
    );
    sid = s.sid;
    try {
      const frame = await s.A.seal(message);
      ciphertext = frame.body;
      if (example === "revoke") await d.revoke(a.cert);
      // The receive suspends at its first decryption await. Revoke in
      // the same turn, before the release check can run.
      const reading = s.B.open(frame);
      if (example === "pending") {
        const [opened, revoked] = await Promise.allSettled([
          reading,
          d.revoke(a.cert),
        ]);
        if (revoked.status === "rejected") throw revoked.reason;
        if (opened.status === "rejected") throw opened.reason;
        decoded = opened.value;
      } else decoded = await reading;
      requireThat(decoded === message, "Payload mismatch");
      outcome = "Delivered";
      step(5, ciphertext);
    } catch (e) {
      if (
        (example !== "revoke" && example !== "pending") ||
        !(e instanceof Error) ||
        e.message !== "Credential revoked"
      )
        throw e;
      outcome = e.message;
      step(5, outcome);
    } finally {
      await s.close(outcome || "Failed");
    }
  } catch (e) {
    if (
      example !== "write" ||
      !(e instanceof Error) ||
      e.message !== "Capability denied"
    )
      throw e;
    outcome = e.message;
    step(2, outcome);
    await d.log.append("deny", a.cert.claims[3], outcome);
  }
  const proof = await d.log.export();
  await verifyProof(proof, proof.publicKey, proof.head);
  step(6, proof.head);
  return {
    proof,
    outcome,
    ciphertext,
    decoded,
    sid,
    elapsed: performance.now() - started,
  };
}
