#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { verifyRecord } from "./node.js";

const USAGE = `usage: predge-verify <file.json|url> [--keys <file>] [--keys-url <url>] [--body-signature "<header>"] [--json]

  --keys <file>          saved key set (predge-keys.json): fully offline verification
  --keys-url <url>       fetch the key set from here (default: https://api.predge.io/.well-known/predge-keys.json)
  --body-signature <h>   x-predge-body-signature header value, for a file saved with curl
  --json                 print the full result as JSON

For a URL the body bytes and the x-predge-body-* headers are checked automatically.
Exit code: 0 authentic, 1 not authentic, 2 usage error.`;

async function main(): Promise<number> {
  const args = process.argv.slice(2);
  let input: string | undefined;
  let keysFile: string | undefined;
  let keysUrl: string | undefined;
  let bodySignature: string | undefined;
  let json = false;
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === "--keys") keysFile = args[++i];
    else if (a === "--keys-url") keysUrl = args[++i];
    else if (a === "--body-signature") bodySignature = args[++i];
    else if (a === "--json") json = true;
    else if (a === "-h" || a === "--help") return console.log(USAGE), 0;
    else if (!input && !a.startsWith("--")) input = a;
    else return console.error(USAGE), 2;
  }
  if (!input) return console.error(USAGE), 2;

  let body: Uint8Array;
  let bodySha256: string | undefined;
  try {
    if (/^https?:\/\//.test(input)) {
      const res = await fetch(input);
      body = new Uint8Array(await res.arrayBuffer());
      bodySignature ??= res.headers.get("x-predge-body-signature") ?? undefined;
      bodySha256 = res.headers.get("x-predge-body-sha256") ?? undefined;
    } else {
      body = new Uint8Array(readFileSync(input));
    }
  } catch (e) {
    console.error(`cannot read ${input}: ${(e as Error).message}`);
    return 2;
  }

  let keys;
  if (keysFile) {
    try {
      keys = JSON.parse(readFileSync(keysFile, "utf8"));
    } catch (e) {
      console.error(`cannot read keys ${keysFile}: ${(e as Error).message}`);
      return 2;
    }
  }

  const r = await verifyRecord(body, { keys, keysUrl, body, bodySignature, bodySha256 });
  if (json) console.log(JSON.stringify(r, null, 2));
  else {
    const failed = r.checks.filter((c) => !c.ok).map((c) => c.name);
    console.log(`${r.status.toUpperCase()}  kid=${r.kid ?? "-"}  ${r.checks.length - failed.length}/${r.checks.length} checks passed${failed.length ? `  failed: ${failed.join(", ")}` : ""}`);
    for (const c of r.checks) console.log(`  ${c.ok ? "PASS" : "FAIL"}  ${c.name}${c.detail ? `  (${c.detail})` : ""}`);
  }
  return r.status === "authentic" ? 0 : 1;
}

main().then((c) => process.exit(c), (e) => (console.error(e), process.exit(2)));
