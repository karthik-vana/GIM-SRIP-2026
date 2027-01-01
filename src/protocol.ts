import {
  bytes,
  check,
  digest,
  hex,
  loadPublic,
  pair,
  params,
  randomId,
  raw,
  requireThat,
  sign,
  trafficKeys,
  utf,
} from "./crypto.ts";
import { Journal } from "./audit.ts";

type Claims = readonly [
  id: string,
  key: string,
  capability: string,
  serial: string,
  issued: number,
  expires: number,
];
export type Credential = { claims: Claims; sig: string };
export type Agent = { cert: Credential; secret: CryptoKey };
const domain = "BSAAP/2";
const credential = (c: Claims) => [domain, "credential", c];
export class Directory {
  #issuer = pair("ECDSA");
  #known = new Map<string, string>();
  #revoked = new Set<string>();
  #seen = new Map<string, number>();
  #clock: () => number;
  log = new Journal();
  constructor(clock = Date.now) {
    this.#clock = clock;
  }
  now() {
    return this.#clock();
  }
  // Only the trusted setup fixture may enroll principals.
  async enroll(id: string, capability: string): Promise<Agent> {
    requireThat(
      /^[a-z-]{1,48}$/.test(id) && /^[a-z:.\-]{1,64}$/.test(capability),
      "Invalid enrollment",
    );
    const kp = await pair("ECDSA"),
      now = this.now();
    const claims: Claims = Object.freeze([
      id,
      await raw(kp.publicKey),
      capability,
      randomId(),
      now,
      now + 300000,
    ]);
    const sig = await sign((await this.#issuer).privateKey, credential(claims));
    requireThat(!this.#known.has(id), "Duplicate identity");
    this.#known.set(id, claims[3]);
    await this.log.append("enroll", claims[3], "issued");
    return Object.freeze({
      cert: Object.freeze({ claims, sig }),
      secret: kp.privateKey,
    });
  }
  revoke(cert: Credential) {
    const serial = cert.claims[3];
    requireThat(
      this.#known.get(cert.claims[0]) === serial,
      "Unknown credential",
    );
    this.#revoked.add(serial);
    return this.log.append("revoke", serial, "revoked");
  }
  active(c: Claims) {
    requireThat(this.#known.get(c[0]) === c[3], "Unknown credential");
    requireThat(!this.#revoked.has(c[3]), "Credential revoked");
    requireThat(c[4] <= this.now() && this.now() < c[5], "Expired credential");
  }
  async verify(cert: Credential, expected: string, scope: string) {
    const { claims, sig } = structuredClone(cert);
    await check((await this.#issuer).publicKey, credential(claims), sig);
    this.active(claims);
    requireThat(claims[0] === expected, "Wrong identity");
    requireThat(claims[2] === scope, "Capability denied");
    return loadPublic(claims[1], "ECDSA");
  }
  fresh(time: number) {
    requireThat(
      Number.isSafeInteger(time) && Math.abs(this.now() - time) <= 5000,
      "Stale request",
    );
  }
  claim(nonce: string, time: number) {
    this.fresh(time);
    const now = this.now();
    for (const [n, end] of this.#seen) {
      if (end < now) this.#seen.delete(n);
    }
    requireThat(!this.#seen.has(nonce), "Duplicate request");
    requireThat(this.#seen.size < 8192, "Request capacity");
    this.#seen.set(nonce, time + 5000);
  }
}

export type Request = {
  from: Credential;
  to: string;
  scope: string;
  at: number;
  nonce: string;
  ephemeral: string;
  sig: string;
};
function requestBody(r: Omit<Request, "sig">) {
  return [
    domain,
    "request",
    r.from.claims,
    r.to,
    r.scope,
    r.at,
    r.nonce,
    r.ephemeral,
  ];
}
export async function request(
  d: Directory,
  a: Agent,
  to: string,
  scope: string,
) {
  const key = await pair("ECDH");
  const data = {
    from: a.cert,
    to,
    scope,
    at: d.now(),
    nonce: randomId(),
    ephemeral: await raw(key.publicKey),
  };
  return {
    offer: { ...data, sig: await sign(a.secret, requestBody(data)) },
    local: key.privateKey,
  };
}
export async function admit(
  d: Directory,
  r: Request,
  b: Agent,
  expected: string,
  service: string,
) {
  const offer = structuredClone(r);
  requireThat(
    offer.to === b.cert.claims[0] && offer.to !== expected,
    "Wrong peer",
  );
  requireThat(/^[0-9a-f]{48}$/.test(offer.nonce), "Invalid nonce");
  d.fresh(offer.at);
  const pk = await d.verify(offer.from, expected, offer.scope);
  await check(pk, requestBody(offer), offer.sig);
  requireThat(offer.scope === service, "Service denied");
  await loadPublic(offer.ephemeral, "ECDH");
  d.claim(offer.nonce, offer.at);
  return { pk, offer };
}
type Frame = { sid: string; direction: string; n: number; body: string };
export type Policy = "snapshot" | "entry" | "release";
type Life = { until: number; closed: boolean };
function channel(
  keys: CryptoKey[],
  sender: 0 | 1,
  sid: string,
  d: Directory,
  life: Life,
  peers: Claims[],
  policy: Policy,
) {
  const outgoing = sender === 0 ? "A>B" : "B>A",
    incoming = sender === 0 ? "B>A" : "A>B";
  let sent = 0,
    received = 0,
    busy = false;
  const valid = (authorize: boolean) => {
    requireThat(!life.closed, "Session closed");
    requireThat(d.now() < life.until, "Expired session");
    if (authorize) for (const peer of peers) d.active(peer);
  };
  return {
    async seal(text: string): Promise<Frame> {
      valid(true);
      const plain = utf(text);
      requireThat(plain.length <= 65536, "Payload too large");
      // Reserve synchronously before the first await. Sequence zero is for confirmation.
      const n = ++sent;
      const ciphertext = await crypto.subtle.encrypt(
        params(sid, outgoing, n),
        keys[sender],
        plain,
      );
      valid(true);
      return { sid, direction: outgoing, n, body: hex(ciphertext) };
    },
    async open(frame: Frame) {
      const { sid: id, direction, n, body } = frame;
      requireThat(!busy, "Receiver busy");
      valid(policy === "entry");
      requireThat(
        id === sid && direction === incoming && n === received + 1,
        "Unexpected frame",
      );
      requireThat(
        typeof body === "string" && body.length <= 131104,
        "Payload too large",
      );
      busy = true;
      try {
        const plain = await crypto.subtle.decrypt(
          params(sid, incoming, n),
          keys[1 - sender],
          bytes(body),
        );
        // Final decision and state transition are synchronous in this JS realm.
        valid(policy === "release");
        received = n;
        return new TextDecoder().decode(plain);
      } finally {
        busy = false;
      }
    },
    drop() {
      keys.length = 0;
    },
  };
}
export type Step = (stage: number, value: string) => void;
// A single orchestrator performs both peers' operations. It never accepts a
// session ID from the caller or releases a channel before mutual confirmation.
export async function connect(
  d: Directory,
  a: Agent,
  b: Agent,
  scope: string,
  step: Step = () => {},
  policy: Policy = "release",
) {
  a = { secret: a.secret, cert: structuredClone(a.cert) };
  b = { secret: b.secret, cert: structuredClone(b.cert) };
  const alice = a.cert.claims,
    bob = b.cert.claims;
  const { offer, local } = await request(d, a, bob[0], scope);
  const { pk, offer: accepted } = await admit(d, offer, b, alice[0], bob[2]);
  step(2, accepted.nonce);
  const response = await pair("ECDH");
  const pub = await raw(response.publicKey),
    challenge = randomId();
  const transcript = (r: Request) => [
    domain,
    "transcript",
    requestBody(r),
    bob,
    pub,
    challenge,
  ];
  const bProof = await sign(b.secret, [
    domain,
    "challenge",
    transcript(accepted),
  ]);
  const bKey = await d.verify(b.cert, offer.to, scope);
  await check(bKey, [domain, "challenge", transcript(offer)], bProof);
  const aProof = await sign(a.secret, [domain, "finish", transcript(offer)]);
  await check(pk, [domain, "finish", transcript(accepted)], aProof);
  step(3, challenge);
  const sid = await digest(transcript(offer));
  const [left, right] = await Promise.all([
    trafficKeys(local, pub, sid),
    trafficKeys(response.privateKey, accepted.ephemeral, sid),
  ]);
  for (const [i, dir] of ["A>B", "B>A"].entries()) {
    const header = params(sid, dir, 0);
    const tag = await crypto.subtle.encrypt(
      header,
      i ? right[i] : left[i],
      new Uint8Array(),
    );
    await crypto.subtle.decrypt(header, i ? left[i] : right[i], tag);
  }
  d.fresh(offer.at);
  d.active(alice);
  d.active(bob);
  const life = {
    closed: false,
    until: Math.min(d.now() + 60000, alice[5], bob[5]),
  };
  const peers = [alice, bob];
  const A = channel(left, 0, sid, d, life, peers, policy),
    B = channel(right, 1, sid, d, life, peers, policy);
  step(4, sid);
  return {
    sid,
    A,
    B,
    close(outcome: string) {
      requireThat(!life.closed, "Session closed");
      life.closed = true;
      A.drop();
      B.drop();
      return d.log.append("close", sid, outcome);
    },
  };
}
export async function setup(clock = Date.now) {
  const d = new Directory(clock);
  const scope = "telemetry:read";
  const [a, b] = await Promise.all([
    d.enroll("orbiter", scope),
    d.enroll("station", scope),
  ]);
  return { d, a, b, scope };
}
