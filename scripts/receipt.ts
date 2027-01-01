import { setTimeout as wait } from "node:timers/promises";
import assert from "node:assert/strict";

type Receipt = { transactionHash: string; blockHash: string; status: string };

// A local submission returns a transaction hash before a receipt must exist.
// Only a pending (null) result is retryable. RPC errors terminate the check.
export async function minedReceipt(
  hash: string,
  read: () => Promise<Receipt | null>,
  attempts = 100,
  intervalMs = 50,
) {
  for (let n = 0; n < attempts; n++) {
    const receipt = await read();
    if (receipt !== null) {
      assert.equal(receipt.transactionHash, hash, "Unexpected transaction");
      assert.equal(receipt.status, "0x1", "Local transaction failed");
      assert.match(receipt.blockHash, /^0x[0-9a-f]{64}$/, "Missing block hash");
      return receipt;
    }
    if (n + 1 < attempts) await wait(intervalMs);
  }
  throw new Error("No mined receipt within the local polling limit");
}
