import { test } from "node:test";
import assert from "node:assert/strict";
import { setup, connect, request, admit } from "../src/protocol.ts";
import { verifyProof, type Proof } from "../src/audit.ts";
import { demonstrate } from "../src/demo.ts";
import { pair, raw } from "../src/crypto.ts";
async function ready() {
  let now = Date.now();
  const { d, a, b, scope } = await setup(() => now);
  const s = await connect(d, a, b, scope);
  return {
    d,
    a,
    b,
    scope,
    s,
    advance: (ms: number) => {
      now += ms;
    },
  };
}
test("non-exportable private keys and unique enrollment", async () => {
  const { a, d, scope } = await setup();
  await assert.rejects(crypto.subtle.exportKey("jwk", a.secret));
  await assert.rejects(d.enroll("orbiter", scope), /Duplicate/);
});
test("valid signatures still require the expected identities and permissions", async () => {
  const { a, b, d, scope } = await setup();
  await assert.rejects(d.verify(a.cert, "station", scope), /identity/);
  await assert.rejects(connect(d, a, b, "telemetry:write"), /Capability/);
  const other = await d.enroll("other", "telemetry:write");
  await assert.rejects(connect(d, a, other, scope), /Service/);
  await assert.rejects(connect(d, a, a, scope), /peer/);
});
for (const side of ["initiator", "responder"])
  test("wrong " + side + " signing key", async () => {
    const { d, a, b, scope } = await setup();
    const wrong = {
      ...(side === "initiator" ? a : b),
      secret: (await pair("ECDSA")).privateKey,
    };
    await assert.rejects(
      side === "initiator"
        ? connect(d, wrong, b, scope)
        : connect(d, a, wrong, scope),
      /signature/,
    );
  });
test("forged credential fields and foreign issuer rejected", async () => {
  const { a, d, scope } = await setup(),
    other = await setup();
  const cert = structuredClone(a.cert);
  Object.assign(cert.claims, { 2: "telemetry:write" });
  await assert.rejects(
    d.verify(cert, "orbiter", "telemetry:write"),
    /signature/,
  );
  await assert.rejects(d.verify(other.a.cert, "orbiter", scope), /signature/);
});
test("request binds peer, scope, key and time, caching only valid requests", async () => {
  const { d, a, b, scope } = await setup();
  const { offer } = await request(d, a, "station", scope);
  const receive = (change = {}) =>
    admit(d, { ...offer, ...change }, b, "orbiter", scope);
  await assert.rejects(receive({ to: "other" }), /peer/);
  await assert.rejects(receive({ scope: "write" }), /Capability/);
  await assert.rejects(
    receive({ ephemeral: await raw((await pair("ECDH")).publicKey) }),
    /signature/,
  );
  await assert.rejects(receive({ at: offer.at + 1 }), /signature/);
  await assert.rejects(receive({ sig: "00" }), /signature/);
  const results = await Promise.allSettled([receive(), receive()]);
  assert.equal(results.filter((x) => x.status === "fulfilled").length, 1);
  await assert.rejects(receive(), /Duplicate request/);
});
test("freshness deadlines and credential lifetime", async () => {
  const { d, a, b, scope, advance } = await ready();
  const { offer } = await request(d, a, "station", scope);
  advance(5001);
  await assert.rejects(admit(d, offer, b, "orbiter", scope), /Stale/);
  advance(295000);
  await assert.rejects(connect(d, a, b, scope), /Expired credential/);
});
test("bidirectional messages, independent sequence numbers and replay", async () => {
  const {
    s: { A, B },
  } = await ready();
  const [x, y] = await Promise.all([A.seal("α"), B.seal("β")]);
  await assert.rejects(B.open(y), /Unexpected/);
  assert.equal(await B.open(x), "α");
  assert.equal(await A.open(y), "β");
  await assert.rejects(B.open(x), /Unexpected/);
});
test("altered data, out of order or cross-session delivery fails without consuming counters", async () => {
  const { d, a, b, s, scope } = await ready();
  const other = await connect(d, a, b, scope);
  assert.notEqual(other.sid, s.sid);
  const [x, y] = await Promise.all([s.A.seal("one"), s.A.seal("two")]);
  await assert.rejects(other.B.open(x), /Unexpected/);
  await assert.rejects(other.B.open({ ...x, sid: other.sid }));
  await assert.rejects(s.B.open(y), /Unexpected/);
  await assert.rejects(s.B.open({ ...x, body: "ff" + x.body }));
  await assert.rejects(s.B.open({ ...x, body: "??" }), /encoding/);
  const both = await Promise.allSettled([s.B.open(x), s.B.open(x)]);
  assert.equal(both.filter((x) => x.status === "fulfilled").length, 1);
  assert.equal(await s.B.open(y), "two");
});
test("limits bytes", async () => {
  const { s } = await ready();
  await assert.rejects(s.A.seal("💡".repeat(16385)), /large/);
  assert.equal(
    (await s.B.open(await s.A.seal("a".repeat(65536)))).length,
    65536,
  );
});
for (const peer of ["a", "b"] as const)
  for (const timing of ["prior", "in flight"] as const) {
    test("revoked " + peer + " " + timing, async () => {
      const state = await ready();
      const { s, d, a, b, scope } = state;
      const frame = await s.A.seal("deny");
      if (timing === "prior") await d.revoke(state[peer].cert);
      const reading = s.B.open(frame);
      if (timing === "in flight") void d.revoke(state[peer].cert);
      await assert.rejects(reading, /revoked/);
      await assert.rejects(s.B.seal("blocked"), /revoked/);
      await assert.rejects(connect(d, a, b, scope), /revoked/);
    });
  }
test("expiry enforced on both sides and during opening", async () => {
  const { s, advance } = await ready();
  const frame = await s.A.seal("x"),
    p = s.B.open(frame);
  advance(60000);
  await assert.rejects(p, /Expired session/);
  await assert.rejects(s.A.seal("late"), /Expired session/);
});
test("close invalidates pending delivery and both peers", async () => {
  const { s } = await ready();
  const x = await s.A.seal("x"),
    p = s.B.open(x);
  const closed = s.close("closed");
  await assert.rejects(p, /closed/);
  await closed;
  for (const peer of [s.A, s.B]) await assert.rejects(peer.seal("x"), /closed/);
  assert.throws(() => s.close("again"), /closed/);
});
for (const [scenario, expected] of [
  ["read", "Delivered"],
  ["write", "Capability denied"],
  ["revoke", "Credential revoked"],
  ["pending", "Credential revoked"],
] as const) {
  test("example " + scenario, async () => {
    const { outcome, proof, decoded } = await demonstrate(
      scenario,
      "confidential",
    );
    assert.equal(outcome, expected);
    assert.equal(decoded, scenario === "read" ? "confidential" : "");
    assert.ok(!JSON.stringify(proof).includes("confidential"));
    assert.equal(proof.rows.at(-1)![4], expected);
  });
}
test("audit signature, integrity, order, rollback and independent pin", async () => {
  const { proof } = await demonstrate("revoke", "test");
  const verify = (p: Proof) => verifyProof(p, proof.publicKey, proof.head);
  assert.ok(await verify(proof));
  const changes: ((p: Proof) => void)[] = [
    (p) => p.rows.pop(),
    (p) => p.rows.reverse(),
    (p) => (p.rows[0][4] = "changed"),
    (p) => (p.signature = "00"),
    (p) => (p.rows[1][5] = "ff"),
    (p) => (p.head = "00"),
  ];
  for (const change of changes) {
    const copy = structuredClone(proof);
    change(copy);
    await assert.rejects(verify(copy));
  }
  await assert.rejects(verifyProof(proof, "00", proof.head));
});
