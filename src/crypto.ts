// All signed values are positional arrays. Only JSON strings, safe integers and
// nested tuples are used in the protocol. There is no object-key sort order.
const web = crypto.subtle;
export const utf = (s: string) => new TextEncoder().encode(s);
export const encode = (v: unknown) => utf(JSON.stringify(v));
export function requireThat(value: unknown, reason: string): asserts value {
  if (!value) throw new Error(reason);
}
export function hex(data: ArrayBuffer | Uint8Array) {
  return [...new Uint8Array(data)]
    .map((n) => n.toString(16).padStart(2, "0"))
    .join("");
}
export function bytes(s: string) {
  requireThat(
    typeof s === "string" &&
      s.length > 0 &&
      s.length % 2 === 0 &&
      !/[^0-9a-f]/.test(s),
    "Invalid encoding",
  );
  return Uint8Array.from(s.match(/../g)!, (pair) => parseInt(pair, 16));
}
export const randomId = () => hex(crypto.getRandomValues(new Uint8Array(24)));
export const digest = async (v: unknown) =>
  hex(await web.digest("SHA-256", encode(v)));
export function pair(name: "ECDSA" | "ECDH") {
  return web.generateKey(
    { name, namedCurve: "P-256" },
    false,
    name === "ECDSA" ? ["sign", "verify"] : ["deriveBits"],
  );
}
export const raw = async (k: CryptoKey) => hex(await web.exportKey("raw", k));
export const loadPublic = (key: string, name: "ECDSA" | "ECDH") =>
  web.importKey(
    "raw",
    bytes(key),
    { name, namedCurve: "P-256" },
    false,
    name === "ECDSA" ? ["verify"] : [],
  );
const algorithm = { name: "ECDSA", hash: "SHA-256" };
export const sign = async (key: CryptoKey, data: unknown) =>
  hex(await web.sign(algorithm, key, encode(data)));
export async function check(key: CryptoKey, data: unknown, sig: string) {
  requireThat(
    sig.length === 128 &&
      (await web.verify(algorithm, key, bytes(sig), encode(data))),
    "Invalid signature",
  );
}
export async function trafficKeys(
  secret: CryptoKey,
  remote: string,
  session: string,
) {
  const bits = await web.deriveBits(
    { name: "ECDH", public: await loadPublic(remote, "ECDH") },
    secret,
    256,
  );
  const hk = await web.importKey("raw", bits, "HKDF", false, ["deriveKey"]);
  new Uint8Array(bits).fill(0);
  const derive = (direction: string) =>
    web.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: bytes(session),
        info: encode(["BSAAP/2", direction]),
      },
      hk,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
  return Promise.all([derive("A>B"), derive("B>A")]);
}
export function params(sid: string, direction: string, n: number) {
  requireThat(
    Number.isSafeInteger(n) && n >= 0 && n < 2 ** 32,
    "Counter out of range",
  );
  const iv = new Uint8Array(12);
  new DataView(iv.buffer).setUint32(8, n);
  return {
    name: "AES-GCM",
    iv,
    additionalData: encode(["BSAAP/2", sid, direction, n]),
    tagLength: 128,
  };
}
