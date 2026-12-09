/* SPDX-License-Identifier: Apache-2.0 */
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {verifyRequest} from "./boxmunge-admin.mjs";

const vectors = JSON.parse(readFileSync(new URL("../vectors.json", import.meta.url)));
const keys = new Map([[vectors.key_id, Buffer.from(vectors.public_key, "base64url")]]);
for (const vector of vectors.cases) {
  const used = new Set();
  for (const expected of vector.expected) {
    let accepted = false;
    try {
      await verifyRequest({...vector, body: Buffer.from(vector.body_base64, "base64"), keys,
        claimNonce: (key, nonce) => { const id = key + nonce; if (used.has(id)) return false; used.add(id); return true; }});
      accepted = true;
    } catch (error) {
      if (expected) throw new Error(vector.name + ": " + error.message);
    }
    assert.equal(accepted, expected, vector.name);
  }
}
console.log(JSON.stringify({passed: vectors.cases.length}));
