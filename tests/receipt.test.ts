import { test } from "node:test";
import assert from "node:assert/strict";
import { minedReceipt } from "../scripts/receipt.ts";
const hash = "0x" + "a".repeat(64);
const ok = {
  transactionHash: hash,
  blockHash: "0x" + "b".repeat(64),
  status: "0x1",
};
test("a pending local transaction may be mined on a later poll", async () => {
  let reads = 0;
  assert.equal(
    await minedReceipt(hash, async () => (++reads === 3 ? ok : null), 3, 0),
    ok,
  );
  assert.equal(reads, 3);
});
test("a missing receipt stops after the configured attempts", async () => {
  let reads = 0;
  await assert.rejects(
    minedReceipt(
      hash,
      async () => {
        reads++;
        return null;
      },
      2,
      0,
    ),
    /polling limit/,
  );
  assert.equal(reads, 2);
});
test("unrelated, failed and incomplete receipts cannot complete the run", async () => {
  for (const bad of [
    { ...ok, status: "0x0" },
    { ...ok, transactionHash: "unexpected" },
    { ...ok, blockHash: "" },
  ]) {
    await assert.rejects(
      minedReceipt(hash, async () => bad, 1, 0),
      assert.AssertionError,
    );
  }
});
