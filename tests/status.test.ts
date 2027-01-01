import { test } from "node:test";
import assert from "node:assert/strict";
import { issue, StatusView, MAX_AGE_US } from "../src/status.ts";
import { pair, randomId } from "../src/crypto.ts";

async function fixture() {
  const issuer = await pair("ECDSA");
  const binding = { sid: randomId(), serial: randomId() };
  let now = 100_000;
  const view = new StatusView(binding, issuer.publicKey, () => now);
  return {
    view,
    advance: (us: number) => {
      now += us;
    },
    notice: (version: number, revoked = false, issued = now) =>
      issue(issuer.privateKey, { ...binding, version, issued, revoked }),
  };
}

test("no initial grant fails closed in both treatments", async () => {
  const { view } = await fixture();
  assert.equal(view.inspect("bounded").decision, "unavailable");
  assert.equal(view.inspect("cached").decision, "unavailable");
});

test("expiry uses authenticated issue time even after delayed arrival", async () => {
  const { view, advance, notice } = await fixture();
  const grant = await notice(0);
  advance(MAX_AGE_US - 1);
  await view.apply(grant);
  assert.equal(view.inspect("bounded").decision, "delivered");
  advance(1);
  assert.equal(view.inspect("bounded").decision, "expired");
  assert.equal(view.inspect("cached").decision, "delivered");
  assert.equal(await view.apply(grant), false);
  assert.equal(view.inspect("bounded").decision, "expired");
  await view.apply(await notice(1));
  assert.equal(view.inspect("bounded").decision, "delivered");
});

test("status is bound to serial, session, issuer, version and decision", async () => {
  const { view, notice } = await fixture();
  const update = await notice(0);
  for (const field of ["sid", "serial"])
    await assert.rejects(
      view.apply({ ...update, [field]: randomId() }),
      /binding/,
    );
  for (const patch of [
    { version: 4 },
    { issued: 10 },
    { revoked: true },
    { signature: (await (await fixture()).notice(0)).signature },
  ]) {
    await assert.rejects(view.apply({ ...update, ...patch }), /signature/);
  }
  await assert.rejects(view.apply(await notice(1, false, 110_000)), /Future/);
  assert.equal(view.inspect("bounded").decision, "unavailable");
});

test("old messages cannot refresh a lease or undo revocation", async () => {
  const { view, notice, advance } = await fixture();
  const old = await notice(1);
  advance(1);
  await view.apply(await notice(2, true));
  assert.equal(await view.apply(old), false);
  assert.equal(await view.apply(await notice(3, false, 99_000)), false);
  await assert.rejects(view.apply(await notice(4)), /final/);
  advance(2 * MAX_AGE_US);
  for (const mode of ["cached", "bounded"] as const)
    assert.equal(view.inspect(mode).decision, "revoked");
});

test("concurrent update completions preserve the highest signed version", async () => {
  const { view, notice } = await fixture();
  const updates = await Promise.all([notice(4, true), notice(2), notice(3)]);
  await Promise.all(updates.map((update) => view.apply(update)));
  assert.equal(view.inspect("bounded").current?.version, 4);
  assert.equal(view.inspect("bounded").decision, "revoked");
});
