import { createHash, createPublicKey, verify } from "node:crypto";
import { verifyWith, type Backend, type Result, type VerifyOptions } from "./core.js";

export * from "./core.js";

// SPKI DER prefix for a raw 32-byte ed25519 public key.
const SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

export const nodeBackend: Backend = {
  async sha256Hex(data) {
    return createHash("sha256").update(data).digest("hex");
  },
  async ed25519Verify(publicKeyHex, message, signatureHex) {
    try {
      const key = createPublicKey({
        format: "der",
        type: "spki",
        key: Buffer.concat([SPKI_PREFIX, Buffer.from(publicKeyHex, "hex")]),
      });
      return verify(null, message, key, Buffer.from(signatureHex, "hex"));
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

/** Verify a Predge signed record using node:crypto. */
export function verifyRecord(record: unknown, opts: VerifyOptions = {}): Promise<Result> {
  return verifyWith(nodeBackend, record, opts, fetchJson);
}
