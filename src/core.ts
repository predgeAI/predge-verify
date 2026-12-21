/**
 * Runtime-independent verifier for Predge signed records (predge-attest-v1 and predge-attest-v2).
 * Crypto is injected, so the same logic runs on node:crypto and on WebCrypto.
 */

export type Status = "authentic" | "key_revoked" | "invalid_signature" | "unknown_key" | "malformed";

export interface Check {
  name: string;
  ok: boolean;
  detail?: string;
}

export interface Result {
  status: Status;
  kid: string | null;
  checks: Check[];
}

export interface KeyEntry {
  kid: string;
  public_key: string;
  algorithm?: string;
  active?: boolean;
  status?: "active" | "retired" | "revoked" | string;
  role?: string;
  revoked_at?: string;
  reason?: string;
}

export interface KeySet {
  keys: KeyEntry[];
  [k: string]: unknown;
}

export interface Backend {
  sha256Hex(data: Uint8Array): Promise<string>;
  ed25519Verify(publicKeyHex: string, message: Uint8Array, signatureHex: string): Promise<boolean>;
}

export interface VerifyOptions {
  /** Key set as published at /.well-known/predge-keys.json (object or bare array). */
  keys?: KeySet | KeyEntry[];
  /** Fetch the key set from here when `keys` is not given. */
  keysUrl?: string;
  /** Raw HTTP body bytes, to check the detached body signature. */
  body?: Uint8Array;
  /** Value of the `x-predge-body-signature` header. */
  bodySignature?: string;
  /** Value of the `x-predge-body-sha256` header (optional extra check). */
  bodySha256?: string;
}

export const DEFAULT_KEYS_URL = "https://api.predge.io/.well-known/predge-keys.json";

/** Signature schemes, named by the envelope `version`. The version is read, never guessed. */
export const ATTEST_V1 = "predge-attest-v1";
export const ATTEST_V2 = "predge-attest-v2";
const BODY_V1 = "predge-body-v1";
const BODY_V2 = "predge-body-v2";
const HEX = /^[0-9a-f]+$/;

const enc = new TextEncoder();

/** Canonical JSON, section 2 of the spec, same for both versions (subset of RFC 8785). */
export function canonicalJson(v: unknown): string {
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(canonicalJson).join(",")}]`;
  const o = v as Record<string, unknown>;
  const parts: string[] = [];
  for (const k of Object.keys(o).sort()) {
    if (o[k] === undefined) continue;
    parts.push(`${JSON.stringify(k)}:${canonicalJson(o[k])}`);
  }
  return `{${parts.join(",")}}`;
}

/** The message a payload or envelope signature covers: v1 the canonical text itself, v2 its sha256 under a domain prefix. */
async function attestMessage(backend: Backend, version: string, canonical: string): Promise<Uint8Array> {
  const bytes = enc.encode(canonical);
  return version === ATTEST_V2 ? enc.encode(`${ATTEST_V2}\n${await backend.sha256Hex(bytes)}`) : bytes;
}

/** The message a detached body signature covers. */
async function bodyMessage(backend: Backend, v: 1 | 2, body: Uint8Array): Promise<Uint8Array> {
  if (v === 2) return enc.encode(`${BODY_V2}\n${await backend.sha256Hex(body)}`);
  const prefix = enc.encode(`${BODY_V1}\n`);
  const msg = new Uint8Array(prefix.length + body.length);
  msg.set(prefix, 0);
  msg.set(body, prefix.length);
  return msg;
}

/** Parse an `x-predge-body-signature` value: v1 has no `v`, v2 has `v=2`. null when malformed or of an unknown version. */
export function parseBodySignature(header: string): { kid: string; alg: string; sig: string; v: 1 | 2 } | null {
  const m: Record<string, string> = {};
  for (const part of header.split(";")) {
    const i = part.indexOf("=");
    if (i > 0) m[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  if (!hex(m.kid, 8) || !hex(m.sig, 64)) return null;
  if (m.v !== undefined && m.v !== "1" && m.v !== "2") return null;
  return { kid: m.kid, alg: m.alg ?? "ed25519", sig: m.sig, v: m.v === "2" ? 2 : 1 };
}

function isObj(x: unknown): x is Record<string, unknown> {
  return typeof x === "object" && x !== null && !Array.isArray(x);
}

function hex(s: unknown, bytes: number): s is string {
  return typeof s === "string" && s.length === bytes * 2 && HEX.test(s);
}

/** Accept a full API response ({attestation}), a bare envelope, JSON text, or bytes. */
function extractEnvelope(record: unknown): Record<string, unknown> | null {
  let r = record;
  if (r instanceof Uint8Array) r = new TextDecoder().decode(r);
  if (typeof r === "string") {
    try {
      r = JSON.parse(r);
    } catch {
      return null;
    }
  }
  if (!isObj(r)) return null;
  if (isObj(r.attestation)) return r.attestation;
  if (typeof r.canonical === "string" || "signature" in r) return r;
  return null;
}

function keyList(keys: KeySet | KeyEntry[] | undefined): KeyEntry[] | null {
  if (!keys) return null;
  const list = Array.isArray(keys) ? keys : keys.keys;
  return Array.isArray(list) ? list.filter((k) => isObj(k) && typeof k.kid === "string") : null;
}

function isRevoked(k: KeyEntry): boolean {
  return k.status === "revoked" || typeof k.revoked_at === "string";
}

export async function verifyWith(
  backend: Backend,
  record: unknown,
  opts: VerifyOptions,
  fetchJson: (url: string) => Promise<unknown>,
): Promise<Result> {
  const checks: Check[] = [];
  const done = (status: Status, kid: string | null): Result => ({ status, kid, checks });
  const add = (name: string, ok: boolean, detail?: string) => {
    checks.push(detail === undefined ? { name, ok } : { name, ok, detail });
    return ok;
  };

  const env = extractEnvelope(record);
  if (!env) {
    add("parse", false, "no attestation envelope found");
    return done("malformed", null);
  }
  const { payload, canonical, signature, public_key } = env;
  if (!isObj(payload) || typeof canonical !== "string" || !hex(signature, 64) || !hex(public_key, 32)) {
    add("envelope_shape", false, "need payload (object), canonical (string), signature (64-byte hex), public_key (32-byte hex)");
    return done("malformed", typeof env.kid === "string" ? env.kid : null);
  }
  add("envelope_shape", true);
  const kid = typeof env.kid === "string" ? env.kid : public_key.slice(0, 16);
  // An envelope without a version field is read as v1, as before v2 existed.
  const version = env.version === undefined ? ATTEST_V1 : env.version;
  if (version !== ATTEST_V1 && version !== ATTEST_V2) {
    add("version", false, `unsupported version ${String(version)}`);
    return done("malformed", kid);
  }
  add("version", true, version);

  // Key set
  let keys = keyList(opts.keys);
  if (!keys) {
    const url = opts.keysUrl ?? DEFAULT_KEYS_URL;
    try {
      keys = keyList((await fetchJson(url)) as KeySet);
    } catch (e) {
      add("key_set", false, `cannot load key set from ${url}: ${(e as Error).message}`);
      return done("unknown_key", kid);
    }
    if (!keys) {
      add("key_set", false, "key set has no keys[] array");
      return done("malformed", kid);
    }
  }
  add("key_set", true, `${keys.length} keys`);

  const findKey = (k: string) => keys!.find((x) => x.kid === k || x.public_key?.startsWith(k));
  const entry = findKey(kid) ?? keys.find((x) => x.public_key === public_key);

  // Body signature header may name another key; resolve it up front.
  const bodySig = opts.bodySignature !== undefined ? parseBodySignature(opts.bodySignature) : null;
  let bodyEntry: KeyEntry | undefined;
  if (opts.bodySignature !== undefined && opts.body) {
    if (!bodySig || bodySig.alg !== "ed25519") {
      add("body_signature_format", false, "unparseable x-predge-body-signature");
      return done("malformed", kid);
    }
    bodyEntry = findKey(bodySig.kid);
  }

  // Revocation first: a revoked key fails regardless of timestamp or signature validity.
  if (entry && isRevoked(entry)) {
    add("key_status", false, `key ${entry.kid} revoked${entry.revoked_at ? ` at ${entry.revoked_at}` : ""}${entry.reason ? `: ${entry.reason}` : ""}; fails regardless of signing time`);
    return done("key_revoked", kid);
  }
  if (bodyEntry && isRevoked(bodyEntry)) {
    add("key_status", false, `body-signature key ${bodyEntry.kid} revoked${bodyEntry.reason ? `: ${bodyEntry.reason}` : ""}`);
    return done("key_revoked", bodySig!.kid);
  }
  if (!entry) {
    add("key_status", false, `kid ${kid} is not in the key set`);
    return done("unknown_key", kid);
  }
  if (opts.bodySignature !== undefined && opts.body && !bodyEntry) {
    add("key_status", false, `body-signature kid ${bodySig!.kid} is not in the key set`);
    return done("unknown_key", bodySig!.kid);
  }
  add("key_status", true, entry.status ?? (entry.active === false ? "retired" : "active"));

  let bad = false;
  const fail = (name: string, detail: string) => {
    add(name, false, detail);
    bad = true;
  };

  if (entry.public_key !== public_key) fail("public_key_matches_key_set", "envelope public_key differs from the key set entry for this kid");
  else add("public_key_matches_key_set", true);

  if (entry.algorithm && entry.algorithm !== "ed25519") fail("algorithm", `unsupported algorithm ${entry.algorithm}`);

  // 1. payload rebuilds canonical
  if (canonicalJson(payload) === canonical) add("canonical_matches_payload", true);
  else fail("canonical_matches_payload", "C(payload) does not reproduce canonical");

  // 2. content hash
  const canonBytes = enc.encode(canonical);
  if (env.content_hash !== undefined) {
    const h = await backend.sha256Hex(canonBytes);
    if (h === env.content_hash) add("content_hash", true);
    else fail("content_hash", "sha256(canonical) differs from content_hash");
  }

  // 3. ed25519 over the message the stated version defines
  if (await backend.ed25519Verify(public_key, await attestMessage(backend, version, canonical), signature)) add("signature", true);
  else fail("signature", `ed25519 signature does not verify as ${version}`);

  // 4. whole-envelope signature
  if (env.envelope_signature !== undefined) {
    if (!hex(env.envelope_signature, 64)) fail("envelope_signature", "not 64-byte hex");
    else {
      const { envelope_signature, ...rest } = env;
      const ok = await backend.ed25519Verify(public_key, await attestMessage(backend, version, canonicalJson(rest)), envelope_signature as string);
      if (ok) add("envelope_signature", true);
      else fail("envelope_signature", "signature over the envelope (annotations included) does not verify");
    }
  }

  // 5. detached HTTP body signature
  if (opts.body && opts.bodySha256 !== undefined) {
    const h = await backend.sha256Hex(opts.body);
    if (h === opts.bodySha256.toLowerCase()) add("body_sha256", true);
    else fail("body_sha256", "sha256(body) differs from x-predge-body-sha256");
  }
  if (opts.body && bodySig && bodyEntry) {
    const msg = await bodyMessage(backend, bodySig.v, opts.body);
    if (await backend.ed25519Verify(bodyEntry.public_key, msg, bodySig.sig)) add("body_signature", true, `kid ${bodySig.kid}, v${bodySig.v}`);
    else fail("body_signature", `detached body signature does not verify as ${bodySig.v === 2 ? BODY_V2 : BODY_V1}`);
  }

  return done(bad ? "invalid_signature" : "authentic", kid);
}
