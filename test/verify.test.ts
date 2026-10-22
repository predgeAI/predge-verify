import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { generateKeyPairSync, sign, createHash } from "node:crypto";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { verifyRecord, canonicalJson, type KeySet } from "../src/node.js";
import { verifyRecord as verifyRecordBrowser } from "../src/browser.js";

// compiled to dist/test, fixtures live in the source tree
const FX = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "test", "fixtures");
const raw = readFileSync(join(FX, "live-record.json"));
const live = JSON.parse(raw.toString("utf8"));
const keys: KeySet = JSON.parse(readFileSync(join(FX, "keys.json"), "utf8"));
const headers = readFileSync(join(FX, "live-headers.txt"), "utf8");
const header = (n: string) => headers.split("\n").find((l) => l.toLowerCase().startsWith(n + ":"))!.slice(n.length + 1).trim();
const clone = <T>(x: T): T => JSON.parse(JSON.stringify(x));
const names = (r: { checks: { name: string; ok: boolean }[] }) => r.checks.filter((c) => !c.ok).map((c) => c.name);

// Build a freshly signed envelope with a generated key.
function makeSigned(payload: Record<string, unknown>) {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pub = (publicKey.export({ format: "der", type: "spki" }) as Buffer).subarray(-32).toString("hex");
  const canonical = canonicalJson(payload);
  const env: Record<string, unknown> = {
    version: "predge-attest-v1", issuer: "predge.io", algorithm: "ed25519", kind: "test",
    public_key: pub, canonical, signature: sign(null, Buffer.from(canonical), privateKey).toString("hex"),
    payload, kid: pub.slice(0, 16), content_hash: createHash("sha256").update(canonical).digest("hex"),
  };
  const { envelope_signature: _omit, ...rest } = env as Record<string, unknown>;
  env.envelope_signature = sign(null, Buffer.from(canonicalJson(rest)), privateKey).toString("hex");
  return { env, pub, kid: pub.slice(0, 16) };
}

test("live record (fetched from api.predge.io) is authentic, incl. envelope + body signature", async () => {
  const r = await verifyRecord(live, {
    keys, body: new Uint8Array(raw), bodySignature: header("x-predge-body-signature"), bodySha256: header("x-predge-body-sha256"),
  });
  assert.equal(r.status, "authentic", JSON.stringify(r.checks));
  assert.equal(r.kid, "3b6551a6439b9bda");
  for (const n of ["canonical_matches_payload", "content_hash", "signature", "envelope_signature", "body_sha256", "body_signature"])
    assert.ok(r.checks.find((c) => c.name === n)?.ok, n);
});

test("browser (WebCrypto) variant agrees on the live record", async () => {
  const r = await verifyRecordBrowser(live, { keys, body: new Uint8Array(raw), bodySignature: header("x-predge-body-signature") });
  assert.equal(r.status, "authentic", JSON.stringify(r.checks));
});

test("accepts a bare envelope and JSON text", async () => {
  assert.equal((await verifyRecord(live.attestation, { keys })).status, "authentic");
  assert.equal((await verifyRecord(raw.toString("utf8"), { keys })).status, "authentic");
});

test("tampered payload is invalid_signature", async () => {
  const t = clone(live);
  t.attestation.payload.dispute_count = "0";
  const r = await verifyRecord(t, { keys });
  assert.equal(r.status, "invalid_signature");
  assert.ok(names(r).includes("canonical_matches_payload"));
});

test("tampered payload with re-synced canonical still fails the signature", async () => {
  const t = clone(live);
  t.attestation.payload.dispute_count = "0";
  t.attestation.canonical = canonicalJson(t.attestation.payload);
  const r = await verifyRecord(t, { keys });
  assert.equal(r.status, "invalid_signature");
  assert.ok(names(r).includes("signature"));
  assert.ok(names(r).includes("content_hash"));
});

test("swapped annotation (kind) breaks the envelope signature only", async () => {
  const t = clone(live);
  t.attestation.kind = "something-else";
  const r = await verifyRecord(t, { keys });
  assert.equal(r.status, "invalid_signature");
  assert.deepEqual(names(r), ["envelope_signature"]);
});

test("tampered body bytes fail the detached body signature", async () => {
  const b = new Uint8Array(raw);
  b[b.length - 5] = (b[b.length - 5] ?? 0) ^ 1;
  const r = await verifyRecord(live, { keys, body: b, bodySignature: header("x-predge-body-signature") });
  assert.equal(r.status, "invalid_signature");
  assert.ok(names(r).includes("body_signature"));
});

test("unknown key", async () => {
  const r = await verifyRecord(live, { keys: { keys: keys.keys.filter((k) => k.kid !== "3b6551a6439b9bda") } });
  assert.equal(r.status, "unknown_key");
});

test("key set entry with a different public key for the same kid is rejected", async () => {
  const k = clone(keys);
  k.keys.find((x) => x.kid === "3b6551a6439b9bda")!.public_key = "00".repeat(32);
  assert.equal((await verifyRecord(live, { keys: k })).status, "invalid_signature");
});

test("revoked key fails regardless of timestamp (generated keypair)", async () => {
  const { env, kid } = makeSigned({ kind: "test", signed_at: "2020-01-01T00:00:00Z", note: "backdated" });
  const pub = env.public_key as string;
  const active: KeySet = { keys: [{ kid, public_key: pub, algorithm: "ed25519", active: true, status: "active" }] };
  assert.equal((await verifyRecord(env, { keys: active })).status, "authentic");
  const revoked: KeySet = { keys: [{ kid, public_key: pub, algorithm: "ed25519", active: false, status: "revoked", revoked_at: "2026-10-21T00:00:00.000Z", reason: "test" }] };
  const r = await verifyRecord(env, { keys: revoked });
  assert.equal(r.status, "key_revoked");
  assert.equal(r.kid, kid);
});

test("retired key still verifies older records", async () => {
  const { env, kid } = makeSigned({ kind: "test" });
  const ks: KeySet = { keys: [{ kid, public_key: env.public_key as string, active: false, status: "retired" }] };
  assert.equal((await verifyRecord(env, { keys: ks })).status, "authentic");
});

test("published revoked key 13fa3d18a369e6c7 -> key_revoked", async () => {
  const entry = keys.keys.find((k) => k.kid === "13fa3d18a369e6c7")!;
  assert.equal(entry.status, "revoked");
  const t = clone(live);
  t.attestation.kid = entry.kid;
  t.attestation.public_key = entry.public_key;
  const r = await verifyRecord(t, { keys });
  assert.equal(r.status, "key_revoked");
  assert.equal(r.kid, "13fa3d18a369e6c7");
});

test("body signature under the revoked key is key_revoked", async () => {
  const sig = header("x-predge-body-signature").replace("3b6551a6439b9bda", "13fa3d18a369e6c7");
  const r = await verifyRecord(live, { keys, body: new Uint8Array(raw), bodySignature: sig });
  assert.equal(r.status, "key_revoked");
});

test("malformed input", async () => {
  for (const bad of ["not json", "{}", "[]", "null", 42, { attestation: {} }, { attestation: { payload: {}, canonical: "{}", signature: "zz", public_key: "00" } }]) {
    const r = await verifyRecord(bad, { keys });
    assert.equal(r.status, "malformed", JSON.stringify(bad));
    assert.ok(r.checks.length > 0);
  }
  const t = clone(live);
  t.attestation.version = "predge-attest-v9";
  assert.equal((await verifyRecord(t, { keys })).status, "malformed");
});

test("canonicalJson matches the server's canonical string for the live payload", () => {
  assert.equal(canonicalJson(live.attestation.payload), live.attestation.canonical);
  assert.equal(canonicalJson({ b: 1, a: [true, null, "é \n"] }), '{"a":[true,null,"é \\n"],"b":1}');
});
