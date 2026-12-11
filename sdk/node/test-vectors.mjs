/* SPDX-License-Identifier: Apache-2.0 */
import assert from "node:assert/strict";
import {execFileSync} from "node:child_process";
import {linkSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {loadProjectKeys, verifyRequest} from "./boxmunge-admin.mjs";

const vectors = JSON.parse(readFileSync(new URL("../vectors.json", import.meta.url)));
assert.equal(vectors.version, 2);
for (const vector of vectors.cases) {
  const used = new Set();
  const keys = new Map((vector.keys ?? vectors.keys).map((key) => [key.id, Buffer.from(key.public, "base64url")]));
  for (const [index, expected] of vector.expected.entries()) {
    const request = {...vector, ...(vector.attempts?.[index] ?? {})};
    let accepted = false;
    try {
      await verifyRequest({...request, body: Buffer.from(request.body_base64, "base64"), keys,
        claimNonce: (key, nonce) => {
          if (vector.claim === "error") throw new Error("synthetic replay storage failure");
          if (vector.claim === "false") return false;
          if (vector.claim === "truthy") return "true";
          const id = key + ":" + nonce;
          if (used.has(id)) return false;
          used.add(id); return true;
        }});
      accepted = true;
    } catch (error) {
      if (expected) throw new Error(vector.name + ": " + error.message);
    }
    assert.equal(accepted, expected, vector.name);
  }
  if (vector.rule !== "replay" && !vector.expected.some(Boolean)) assert.equal(used.size, 0, vector.name + ": claimed invalid request");
}
for (const now of [NaN, Infinity, -Infinity]) {
  const vector = vectors.cases[0];
  const keys = new Map(vectors.keys.map((key) => [key.id, Buffer.from(key.public, "base64url")]));
  await assert.rejects(verifyRequest({...vector, now, body: Buffer.from(vector.body_base64, "base64"), keys,
    claimNonce: () => assert.fail("An invalid clock consumed a claim")}));
}
const directory = mkdtempSync(join(tmpdir(), "bm-key-vectors-"));
try {
  for (const [index, vector] of vectors.key_files.entries()) {
    const target = join(directory, "keys-" + index), source = target + ".source";
    writeFileSync(source, (vector.raw ?? JSON.stringify(vector.document)) + (vector.kind === "oversize" ? " ".repeat(16385) : ""));
    if (vector.kind === "symlink") symlinkSync(source, target);
    else if (vector.kind === "hardlink") linkSync(source, target);
    else if (vector.kind === "fifo") execFileSync("mkfifo", [target]);
    else writeFileSync(target, readFileSync(source));
    let accepted = false;
    try { loadProjectKeys(target); accepted = true; }
    catch (error) { if (vector.expected) throw error; }
    assert.equal(accepted, vector.expected, vector.name);
  }
} finally { rmSync(directory, {recursive:true, force:true}); }
console.log(JSON.stringify({passed: vectors.cases.length, key_files: vectors.key_files.length}));
