import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { writeFileSync, mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const FX = join(ROOT, "test", "fixtures");
const run = (...a: string[]) => spawnSync(process.execPath, [join(ROOT, "bin", "predge-verify.js"), ...a], { encoding: "utf8" });

test("CLI offline: authentic, exit 0", () => {
  const r = run(join(FX, "live-record.json"), "--keys", join(FX, "keys.json"));
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.match(r.stdout.split("\n")[0]!, /^AUTHENTIC {2}kid=3b6551a6439b9bda/);
});

test("CLI offline: body signature header from a saved file", () => {
  const h = readFileSync(join(FX, "live-headers.txt"), "utf8").match(/x-predge-body-signature: (.*)/i)![1]!.trim();
  const r = run(join(FX, "live-record.json"), "--keys", join(FX, "keys.json"), "--body-signature", h);
  assert.equal(r.status, 0, r.stdout);
  assert.match(r.stdout, /PASS {2}body_signature/);
});

test("CLI: tampered file exits 1", () => {
  const rec = JSON.parse(readFileSync(join(FX, "live-record.json"), "utf8"));
  rec.attestation.payload.dispute_count = "9";
  const f = join(mkdtempSync(join(tmpdir(), "pv-")), "t.json");
  writeFileSync(f, JSON.stringify(rec));
  const r = run(f, "--keys", join(FX, "keys.json"));
  assert.equal(r.status, 1);
  assert.match(r.stdout, /^INVALID_SIGNATURE/);
});

test("CLI: usage error exits 2", () => assert.equal(run().status, 2));

test("CLI offline: v2 live record, body signature header from a saved file", () => {
  const h = readFileSync(join(FX, "live-headers-v2.txt"), "utf8").match(/x-predge-body-signature: (.*)/i)![1]!.trim();
  const r = run(join(FX, "live-record-v2.json"), "--keys", join(FX, "keys-v2.json"), "--body-signature", h);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.match(r.stdout.split("\n")[0]!, /^AUTHENTIC {2}kid=998912866a4361a5/);
  assert.match(r.stdout, /PASS {2}version {2}\(predge-attest-v2\)/);
  assert.match(r.stdout, /PASS {2}body_signature {2}\(kid 998912866a4361a5, v2\)/);
});
