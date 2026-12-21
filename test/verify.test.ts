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

// ---- predge-attest-v2 ----
const raw2 = readFileSync(join(FX, "live-record-v2.json"));
const live2 = JSON.parse(raw2.toString("utf8"));
const keys2: KeySet = JSON.parse(readFileSync(join(FX, "keys-v2.json"), "utf8"));
const headers2 = readFileSync(join(FX, "live-headers-v2.txt"), "utf8");
const header2 = (n: string) => headers2.split("\n").find((l) => l.toLowerCase().startsWith(n + ":"))!.slice(n.length + 1).trim();
const KMS_KID = "998912866a4361a5";
const sha = (s: string | Buffer) => createHash("sha256").update(s).digest("hex");

// Same record signed under either scheme with one generated key, to test the separation between them.
function makePair(payload: Record<string, unknown>) {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pub = (publicKey.export({ format: "der", type: "spki" }) as Buffer).subarray(-32).toString("hex");
  const canonical = canonicalJson(payload);
  const raw = (m: string) => sign(null, Buffer.from(m), privateKey).toString("hex");
  const v1 = (c: string) => raw(c);
  const v2 = (c: string) => raw(`predge-attest-v2\n${sha(c)}`);
  const build = (version: string | undefined, signer: (c: string) => string, envSigner = signer) => {
    const env: Record<string, unknown> = { version, public_key: pub, canonical, signature: signer(canonical), payload, kid: pub.slice(0, 16), content_hash: sha(canonical) };
    if (version === undefined) delete env.version;
    env.envelope_signature = envSigner(canonicalJson(env));
    return env;
  };
  const ks: KeySet = { keys: [{ kid: pub.slice(0, 16), public_key: pub, algorithm: "ed25519", active: true, status: "active" }] };
  return { build, v1, v2, raw, ks, pub };
}

for (const [name, vr] of [["node", verifyRecord], ["browser", verifyRecordBrowser]] as const) {
  test(`v2 ${name}: live record 2169995 is authentic, incl. envelope + body signature`, async () => {
    const r = await vr(live2, { keys: keys2, body: new Uint8Array(raw2), bodySignature: header2("x-predge-body-signature"), bodySha256: header2("x-predge-body-sha256") });
    assert.equal(r.status, "authentic", JSON.stringify(r.checks));
    assert.equal(r.kid, KMS_KID);
    assert.equal(live2.attestation.version, "predge-attest-v2");
    assert.equal(live2.market.market_id, "2169995");
    for (const n of ["version", "canonical_matches_payload", "content_hash", "signature", "envelope_signature", "body_sha256", "body_signature"])
      assert.ok(r.checks.find((c) => c.name === n)?.ok, n);
  });

  test(`v2 ${name}: tampered payload fails, also with canonical and content_hash re-synced`, async () => {
    const t = clone(live2);
    t.attestation.payload.dispute_count = "0";
    let r = await vr(t, { keys: keys2 });
    assert.equal(r.status, "invalid_signature");
    assert.ok(names(r).includes("canonical_matches_payload"));
    t.attestation.canonical = canonicalJson(t.attestation.payload);
    t.attestation.content_hash = sha(t.attestation.canonical);
    r = await vr(t, { keys: keys2 });
    assert.equal(r.status, "invalid_signature");
    assert.deepEqual(names(r), ["signature", "envelope_signature"]);
  });

  test(`v2 ${name}: relabelling the version of a live record fails both ways`, async () => {
    const down = clone(live2);
    down.attestation.version = "predge-attest-v1";
    let r = await vr(down, { keys: keys2 });
    assert.equal(r.status, "invalid_signature");
    assert.deepEqual(names(r), ["signature", "envelope_signature"]);
    delete down.attestation.version;
    r = await vr(down, { keys: keys2 });
    assert.equal(r.status, "invalid_signature");
    const up = clone(live);
    up.attestation.version = "predge-attest-v2";
    r = await vr(up, { keys });
    assert.equal(r.status, "invalid_signature");
    assert.deepEqual(names(r), ["signature", "envelope_signature"]);
  });

  test(`v2 ${name}: a signature of one scheme never passes as the other, even with a matching envelope`, async () => {
    const { build, v1, v2, ks } = makePair({ kind: "test", n: "1" });
    const status = async (e: unknown) => (await vr(e, { keys: ks })).status;
    assert.equal(await status(build("predge-attest-v1", v1)), "authentic");
    assert.equal(await status(build("predge-attest-v2", v2)), "authentic");
    assert.equal(await status(build(undefined, v1)), "authentic");
    assert.equal(await status(build("predge-attest-v2", v1)), "invalid_signature");
    assert.equal(await status(build("predge-attest-v1", v2)), "invalid_signature");
    assert.equal(await status(build(undefined, v2)), "invalid_signature");
    assert.deepEqual(names(await vr(build("predge-attest-v2", v1, v2), { keys: ks })), ["signature"]);
    assert.deepEqual(names(await vr(build("predge-attest-v2", v2, v1), { keys: ks })), ["envelope_signature"]);
  });

  test(`v2 ${name}: the v2 commitment text presented as a v1 canonical is rejected`, async () => {
    const a = clone(live2).attestation;
    const r = await vr({ version: "predge-attest-v1", payload: a.payload, canonical: `predge-attest-v2\n${sha(a.canonical)}`, signature: a.signature, public_key: a.public_key }, { keys: keys2 });
    assert.equal(r.status, "invalid_signature");
    assert.deepEqual(names(r), ["canonical_matches_payload"]);
  });

  test(`v2 ${name}: body signature version is enforced`, async () => {
    const h = header2("x-predge-body-signature");
    const body = new Uint8Array(raw2);
    const bad = body.slice();
    bad[bad.length - 5] = (bad[bad.length - 5] ?? 0) ^ 1;
    assert.deepEqual(names(await vr(live2, { keys: keys2, body: bad, bodySignature: h })), ["body_signature"]);
    assert.deepEqual(names(await vr(live2, { keys: keys2, body, bodySignature: h.replace(" v=2;", "") })), ["body_signature"]);
    assert.deepEqual(names(await vr(live, { keys, body: new Uint8Array(raw), bodySignature: header("x-predge-body-signature") + "; v=2" })), ["body_signature"]);
    assert.equal((await vr(live2, { keys: keys2, body, bodySignature: h.replace("v=2", "v=3") })).status, "malformed");
  });

  test(`v2 ${name}: revoked key, published and generated`, async () => {
    const t = clone(live2);
    t.attestation.kid = "13fa3d18a369e6c7";
    t.attestation.public_key = keys2.keys.find((k) => k.kid === "13fa3d18a369e6c7")!.public_key;
    assert.equal((await vr(t, { keys: keys2 })).status, "key_revoked");
    const ks = clone(keys2);
    Object.assign(ks.keys.find((k) => k.kid === KMS_KID)!, { active: false, status: "revoked", revoked_at: "2099-01-01T00:00:00.000Z" });
    const r = await vr(live2, { keys: ks });
    assert.equal(r.status, "key_revoked");
    assert.equal(r.kid, KMS_KID);
  });

  test(`v2 ${name}: unknown key and unknown versions`, async () => {
    assert.equal((await vr(live2, { keys: { keys: keys2.keys.filter((k) => k.kid !== KMS_KID) } })).status, "unknown_key");
    for (const v of ["predge-attest-v3", "predge-attest-v2 ", "PREDGE-ATTEST-V2", "", 2, null, ["predge-attest-v2"]]) {
      const t = clone(live2);
      t.attestation.version = v;
      const r = await vr(t, { keys: keys2 });
      assert.equal(r.status, "malformed", JSON.stringify(v));
      assert.deepEqual(names(r), ["version"]);
    }
  });

  test(`v1 ${name}: records signed by the retired key still verify against today's key set`, async () => {
    const r = await vr(live, { keys: keys2, body: new Uint8Array(raw), bodySignature: header("x-predge-body-signature") });
    assert.equal(r.status, "authentic", JSON.stringify(r.checks));
    assert.equal(r.checks.find((c) => c.name === "key_status")?.detail, "retired");
  });
}
