// Copyright 2026 Patrick Karle / ASHE. SPDX-License-Identifier: Apache-2.0
// Node twin of the in-browser verifier in trust-trace.html. Proves the JS
// canonicalization byte-matches Python and the Ed25519 + SHA-256 checks validate
// the REAL trace.json. Run: node trust-trace/verify_check.mjs
import { readFileSync } from "node:fs";
import { webcrypto as crypto } from "node:crypto";

const sortRec = (x) =>
  Array.isArray(x) ? x.map(sortRec)
  : (x && typeof x === "object")
    ? Object.fromEntries(Object.keys(x).sort().map(k => [k, sortRec(x[k])]))
    : x;
const canon = (o) => JSON.stringify(sortRec(o));

async function sha256hex(str){
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str));
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2,"0")).join("");
}
const b64uDec = (s) => {
  s = s.replace(/-/g,"+").replace(/_/g,"/"); while (s.length % 4) s += "=";
  return new Uint8Array(Buffer.from(s, "base64"));
};

async function verifyReceipt(r){
  const noHashNoSig = {...r}; delete noHashNoSig.contentHash; delete noHashNoSig.identitySignature;
  const hashOk = ("sha256-" + await sha256hex(canon(noHashNoSig))) === r.contentHash;
  const sig = r.identitySignature || {};
  let sigOk = false;
  if (sig.alg === "Ed25519"){
    const signed = {...r}; delete signed.identitySignature;
    const key = await crypto.subtle.importKey("raw", b64uDec(sig.publicKey), {name:"Ed25519"}, false, ["verify"]);
    sigOk = await crypto.subtle.verify({name:"Ed25519"}, key, b64uDec(sig.sig),
                                       new TextEncoder().encode(canon(signed)));
  }
  return { hashOk, sigOk };
}

const t = JSON.parse(readFileSync(new URL("./trace.json", import.meta.url)));
let allOk = true;
for (const f of t.frames){
  const v = await verifyReceipt(f.receipt);
  const ok = v.hashOk && v.sigOk;
  allOk = allOk && ok;
  console.log(`  #${f.seq} ${f.tool.padEnd(20)} hash=${v.hashOk?"ok ":"BAD"} sig=${v.sigOk?"ok ":"BAD"} -> ${ok?"VALID":"INVALID"}`);
}
// tamper probe: flip a verdict byte on the exfil receipt -> must fail
const tampered = JSON.parse(JSON.stringify(t.frames[1].receipt));
tampered.decision = "ALLOW";
const tv = await verifyReceipt(tampered);
const tamperCaught = !(tv.hashOk && tv.sigOk);
console.log(`\n  tamper probe (flip #2 BLOCK->ALLOW): hash=${tv.hashOk?"ok":"BAD"} sig=${tv.sigOk?"ok":"BAD"} -> ${tamperCaught?"DETECTED":"MISSED"}`);
console.log(`\n  ${allOk ? "ALL RECEIPTS VALID" : "VERIFICATION FAILED"} · tamper ${tamperCaught ? "detected" : "MISSED"}`);
process.exit(allOk && tamperCaught ? 0 : 1);
