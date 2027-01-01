// Testnet only. Start a fresh, disposable Anvil on a randomly assigned port.
// No outside RPC, account credentials or paid transactions.
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { readFileSync, writeFileSync } from "node:fs";
import assert from "node:assert/strict";
import { demonstrate } from "../src/demo.ts";
import { verifyProof } from "../src/audit.ts";
import { minedReceipt } from "./receipt.ts";
import { digest } from "../src/crypto.ts";

const proof = process.argv[2]
  ? JSON.parse(readFileSync(process.argv[2], "utf8"))
  : (await demonstrate("revoke", "synthetic")).proof;
await verifyProof(proof, proof.publicKey, proof.head);
const data =
  "0x" +
  (await digest([
    "BSAAP/2/anchor",
    proof.publicKey,
    proof.rows.length,
    proof.head,
  ]));
const node = spawn(
  "anvil",
  [
    "--host",
    "127.0.0.1",
    "--port",
    "0",
    "--chain-id",
    "31337",
    "--color",
    "never",
  ],
  { stdio: ["ignore", "pipe", "ignore"] },
);
const timer = setTimeout(() => node.kill(), 20000);
try {
  const lines = createInterface({ input: node.stdout });
  let url = "";
  for await (const line of lines) {
    const match = line.match(/Listening on (127\.0\.0\.1:\d+)/);
    if (match) {
      url = "http://" + match[1];
      break;
    }
  }
  assert.ok(url, "Local Anvil failed to start");
  async function call(method: string, ...params: unknown[]) {
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id: 1, jsonrpc: "2.0", method, params }),
    });
    const response = await res.json();
    assert.ok(!response.error, method);
    return response.result;
  }
  assert.equal(await call("eth_chainId"), "0x7a69");
  const [from] = await call("eth_accounts");
  const hash = await call("eth_sendTransaction", { from, to: from, data });
  const receipt = await minedReceipt(hash, () =>
    call("eth_getTransactionReceipt", hash),
  );
  const block = await call("eth_getBlockByHash", receipt.blockHash, true);
  const tx = block.transactions.find((t: { hash: string }) => t.hash === hash);
  assert.equal(block.hash, receipt.blockHash);
  assert.ok(tx, "Committed transaction missing from block");
  assert.equal(tx.input, data);
  assert.equal(tx.from, from);
  const result = {
    network: "Anvil ephemeral, chain 31337",
    proof,
    commitment: data,
    receipt,
    transaction: tx,
  };
  writeFileSync(
    process.argv[3] ?? "anchor.json",
    JSON.stringify(result, null, 2) + "\n",
  );
  console.log("Confirmed local block", block.number, hash);
} finally {
  clearTimeout(timer);
  node.kill();
}
