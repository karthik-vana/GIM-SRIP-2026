import {
  check,
  digest,
  loadPublic,
  pair,
  raw,
  requireThat,
  sign,
} from "./crypto.ts";
export type Row = [number, number, string, string, string, string]; // index, time, event, context, decision, previous
export type Proof = {
  rows: Row[];
  head: string;
  publicKey: string;
  signature: string;
};
const zero = "0".repeat(64);
export const checkpoint = (count: number, head: string) => [
  "BSAAP/2/checkpoint",
  count,
  head,
];
export async function verifyProof(
  input: Proof,
  pin: string,
  expectedHead: string,
) {
  const proof = structuredClone(input);
  requireThat(
    proof.publicKey === pin &&
      proof.head === expectedHead &&
      proof.rows.length > 0,
    "Checkpoint mismatch",
  );
  let prev = zero;
  for (const [i, r] of proof.rows.entries()) {
    requireThat(
      Array.isArray(r) &&
        r.length === 6 &&
        r[0] === i &&
        Number.isSafeInteger(r[1]) &&
        r[5] === prev &&
        r.slice(2).every((s) => typeof s === "string"),
      "Broken audit link",
    );
    prev = await digest(r);
  }
  requireThat(proof.head === prev, "Altered audit head");
  await check(
    await loadPublic(pin, "ECDSA"),
    checkpoint(proof.rows.length, prev),
    proof.signature,
  );
  return true;
}
export class Journal {
  #signer = pair("ECDSA");
  #head = zero;
  #rows: Row[] = [];
  #queue = Promise.resolve();
  append(event: string, context: string, decision: string) {
    const time = Date.now();
    return (this.#queue = this.#queue.then(async () => {
      const row: Row = [
        this.#rows.length,
        time,
        event,
        context,
        decision,
        this.#head,
      ];
      this.#head = await digest(row);
      this.#rows.push(row);
    }));
  }
  async export(): Promise<Proof> {
    await this.#queue;
    const signer = await this.#signer,
      rows = structuredClone(this.#rows),
      head = this.#head;
    requireThat(rows.length, "Empty audit");
    return {
      rows,
      head,
      publicKey: await raw(signer.publicKey),
      signature: await sign(signer.privateKey, checkpoint(rows.length, head)),
    };
  }
}
