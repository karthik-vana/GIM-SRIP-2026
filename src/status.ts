// Optional status authority. Times are microseconds on one host's monotonic clock.
// The signed issuance time, never local receipt time, starts the freshness window.
import { check, requireThat, sign } from "./crypto.ts";

export type Binding = { sid: string; serial: string };
type Update = Binding & { version: number; issued: number; revoked: boolean };
export type Notice = Update & { signature: string };
export type Decision = "delivered" | "revoked" | "expired" | "unavailable";
export const MAX_AGE_US = 30_000;
const fields = (u: Update) => [
  "BSAAP/2/status",
  u.sid,
  u.serial,
  u.version,
  u.issued,
  u.revoked,
];
export async function issue(key: CryptoKey, update: Update): Promise<Notice> {
  const snapshot = { ...update };
  return { ...snapshot, signature: await sign(key, fields(snapshot)) };
}

export class StatusView {
  readonly #binding: Binding;
  readonly #issuer: CryptoKey;
  readonly #now: () => number;
  #current?: Readonly<Notice & { applied: number }>;
  #firstUpdate?: number;

  constructor(binding: Binding, issuer: CryptoKey, now: () => number) {
    this.#binding = { ...binding };
    this.#issuer = issuer;
    this.#now = now;
  }

  async apply(input: Notice) {
    const update = { ...input };
    requireThat(
      update.sid === this.#binding.sid &&
        update.serial === this.#binding.serial,
      "Wrong status binding",
    );
    requireThat(
      Number.isSafeInteger(update.version) &&
        update.version >= 0 &&
        Number.isSafeInteger(update.issued) &&
        update.issued >= 0 &&
        typeof update.revoked === "boolean",
      "Malformed status",
    );
    await check(this.#issuer, fields(update), update.signature);
    // Another verification can have completed while this one was waiting.
    const now = this.#now();
    requireThat(update.issued <= now, "Future status");
    if (this.#current) {
      if (
        update.version <= this.#current.version ||
        update.issued < this.#current.issued
      )
        return false;
      requireThat(
        !this.#current.revoked || update.revoked,
        "Revocation is final",
      );
    }
    if (update.version > 0) this.#firstUpdate ??= now;
    this.#current = Object.freeze({ ...update, applied: now });
    return true;
  }

  inspect(mode: "cached" | "bounded") {
    const current = this.#current,
      at = this.#now();
    const decision: Decision = !current
      ? "unavailable"
      : current.revoked
        ? "revoked"
        : mode === "bounded" && at - current.issued >= MAX_AGE_US
          ? "expired"
          : "delivered";
    return { at, current, decision, firstUpdate: this.#firstUpdate };
  }
}
