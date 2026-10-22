import { verifyWith, type Backend, type Result, type VerifyOptions } from "./core.js";

export * from "./core.js";

const subtle = (globalThis as unknown as { crypto: Crypto }).crypto.subtle;

const fromHex = (h: string): Uint8Array => {
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
};
const toHex = (b: ArrayBuffer): string =>
  Array.from(new Uint8Array(b), (x) => x.toString(16).padStart(2, "0")).join("");

/** WebCrypto backend (browsers, Deno, Bun, Node 20+). Ed25519 needs a current browser. */
export const webCryptoBackend: Backend = {
  async sha256Hex(data) {
    return toHex(await subtle.digest("SHA-256", data as BufferSource));
  },
  async ed25519Verify(publicKeyHex, message, signatureHex) {
    try {
      const key = await subtle.importKey("raw", fromHex(publicKeyHex) as BufferSource, { name: "Ed25519" }, false, ["verify"]);
      return await subtle.verify("Ed25519", key, fromHex(signatureHex) as BufferSource, message as BufferSource);
    } catch {
      return false;
    }
  },
};

async function fetchJson(url: string): Promise<unknown> {
  const res = await fetch(url);
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

/** Verify a Predge signed record using WebCrypto. */
export function verifyRecord(record: unknown, opts: VerifyOptions = {}): Promise<Result> {
  return verifyWith(webCryptoBackend, record, opts, fetchJson);
}
