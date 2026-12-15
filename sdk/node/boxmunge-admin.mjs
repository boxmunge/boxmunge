/* SPDX-License-Identifier: Apache-2.0 */
import {createHash, createPublicKey, verify} from "node:crypto";
import {chmodSync, closeSync, constants, fstatSync, lstatSync, openSync, readFileSync, unlinkSync} from "node:fs";
import {createConnection} from "node:net";

const names = new Set(["key-id", "project", "principal", "approval", "timestamp", "expires", "nonce", "signature"]);
const decimal = /^(0|[1-9][0-9]{0,15})$/;
const ulid = /^[0-7][0-9A-HJKMNP-TV-Z]{25}$/;
const pathPattern = /^\/(?:[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)?\/)*[A-Za-z0-9_.-]*$/;
const hash = (bytes) => createHash("sha256").update(bytes).digest("hex");

export class VerificationError extends Error {}
function deny(message) { throw new VerificationError(message); }
function decode(value, size) {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]+$/.test(value)) deny("Invalid base64url value.");
  const raw = Buffer.from(value, "base64url");
  if (raw.length !== size || raw.toString("base64url") !== value) deny("Invalid base64url length or encoding.");
  return raw;
}

function validTarget(target) {
  if (typeof target !== "string" || target.length > 8192 || /[^\x21-\x7e]/.test(target) || /[#\\]/.test(target)) return false;
  const mark = target.indexOf("?"), path = mark < 0 ? target : target.slice(0, mark);
  if (path.length > 256 || !pathPattern.test(path) || path.includes("//") ||
      path.split("/").some((part) => [".", ".."].includes(part))) return false;
  if (mark < 0) return true;
  const query = target.slice(mark + 1);
  return /^[A-Za-z0-9._~!$&'()*+,;=:@/?%\-]+$/.test(query) && !/%(?![0-9A-Fa-f]{2})/.test(query);
}

export async function verifyRequest({method, path, body, headers, audience, keys, claimNonce, now = Date.now() / 1000}) {
  // Pass req.rawHeaders: the normalized Node header map can hide duplicates.
  const pairs = Array.isArray(headers) && typeof headers[0] === "string" ?
    Array.from({length: headers.length / 2}, (_, n) => [headers[n * 2], headers[n * 2 + 1]]) : headers;
  const values = new Map();
  for (const [rawName, value] of pairs) {
    if (typeof rawName !== "string" || !/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(rawName) || /[^\x21-\x7e]/.test(rawName)) deny("Invalid header name.");
    const name = rawName.toLowerCase();
    if (!name.startsWith("boxmunge-")) continue;
    const key = name.slice(9);
    if (!names.has(key) || values.has(key) || typeof value !== "string" || !/^[!-~]{1,256}$/.test(value) || /\s/.test(value))
      deny("Unknown, duplicate or malformed signed header.");
    values.set(key, value);
  }
  if (values.size !== names.size) deny("Missing signed request headers.");
  const v = Object.fromEntries(values);
  if (!["GET", "POST"].includes(method) || !validTarget(path) || !Buffer.isBuffer(body) || body.length > 16384 ||
      (method === "GET" && body.length)) deny("Invalid admin method, path or body size.");
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(v.project) || v.project !== audience)
    deny("Request belongs to another project.");
  if (!/^(plugin|project):[a-z0-9][a-z0-9-]{0,62}$/.test(v.principal) || (method === "POST" && v.principal.startsWith("project:"))) deny("Invalid plugin principal.");
  if ((method === "GET" && v.approval !== "-") || (method === "POST" && !ulid.test(v.approval))) deny("Invalid action approval id.");
  if (!decimal.test(v.timestamp) || !decimal.test(v.expires)) deny("Invalid request time.");
  const timestamp = Number(v.timestamp), expires = Number(v.expires);
  if (!Number.isFinite(now) || !Number.isSafeInteger(timestamp) || !Number.isSafeInteger(expires) || expires - timestamp !== 60 || timestamp > now + 5 || now > expires)
    deny("Request expired or its clock is wrong.");
  decode(v.nonce, 32);
  const key = keys instanceof Map ? keys.get(v["key-id"]) : keys[v["key-id"]];
  if (!Buffer.isBuffer(key) || key.length !== 32 || hash(key) !== v["key-id"]) deny("Signing key is unknown. Reload the platform public key file.");
  const message = Buffer.from(["boxmunge-app-v1", v["key-id"], method, path, hash(body), v.project, v.principal,
    v.approval, v.timestamp, v.expires, v.nonce, ""].join("\n"));
  const spki = Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), key]);
  if (!verify(null, message, createPublicKey({key: spki, format: "der", type: "spki"}), decode(v.signature, 64)))
    deny("Request signature is invalid.");
  try {
    if (typeof claimNonce !== "function" || await claimNonce(v["key-id"], v.nonce, expires + 5) !== true)
      deny("Request was replayed or replay storage is full.");
    if (method === "POST" && await claimNonce("approval:" + audience, v.approval, timestamp + 86400) !== true)
      deny("This approval has already been recorded or replay storage is full.");
  } catch (error) {
    if (error instanceof VerificationError) throw error;
    throw new VerificationError("Replay storage did not commit. Inspect the app logs before retrying.", {cause:error});
  }
  return {project: v.project, principal: v.principal, approval: v.approval === "-" ? null : v.approval, expires};
}

// JSON.parse alone discards duplicate fields and the spelling of numeric tokens.
function keyDocument(raw) {
  const doc = JSON.parse(raw); // Validate the complete JSON grammar first.
  const tokens = raw.match(/"(?:\\.|[^"\\])*"|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?|true|false|null|[{}\[\]:,]/g);
  let index = 0;
  function value() {
    const token = tokens[index++];
    if (token === "{") {
      const seen = new Set();
      while (tokens[index] !== "}") {
        const key = JSON.parse(tokens[index++]);
        if (seen.has(key)) throw new Error("Duplicate public key document fields are refused.");
        seen.add(key);
        index++; // colon, already checked by JSON.parse
        value();
        if (tokens[index] !== ",") break;
        index++;
      }
      index++; // closing brace
    } else if (token === "[") {
      while (tokens[index] !== "]") {
        value();
        if (tokens[index] !== ",") break;
        index++;
      }
      index++;
    } else if (/^-?[0-9]/.test(token) && token !== "1") {
      throw new Error("Public key document version must be the integer 1.");
    }
  }
  value();
  return doc;
}

export function loadProjectKeys(path = process.env.BOXMUNGE_ADMIN_KEYS) {
  if (!path) throw new Error("Set BOXMUNGE_ADMIN_KEYS to the platform public key file.");
  let doc;
  for (let attempt = 0; attempt < 3; attempt++) {
    const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try {
      const st = fstatSync(fd);
      if (st.isFile() && st.nlink === 0 && attempt < 2) continue;
      if (!st.isFile() || st.size > 16384 || st.nlink !== 1) throw new Error("Public key file is not a small regular file.");
      doc = keyDocument(readFileSync(fd, "utf8"));
      break;
    } finally { closeSync(fd); }
  }
  if (!doc || Object.keys(doc).sort().join(",") !== "keys,project,version" || doc.version !== 1 || typeof doc.project !== "string" || doc.project.length !== 36 || !/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(doc.project) || !Array.isArray(doc.keys) || doc.keys.length < 1 || doc.keys.length > 8)
    throw new Error("Platform public key file is invalid.");
  const keys = new Map(doc.keys.map((k) => {
    if (!k || Object.keys(k).sort().join(",") !== "id,public") throw new Error("Platform public key entry is invalid.");
    const key = decode(k.public, 32);
    if (hash(key) !== k.id) throw new Error("Public key id does not match its bytes.");
    return [k.id, key];
  }));
  if (keys.size !== doc.keys.length) throw new Error("Duplicate public key ids are refused.");
  return {audience: doc.project, keys};
}

export async function listenAdmin(server, path = process.env.BOXMUNGE_ADMIN_SOCKET) {
  if (!path) throw new Error("Set BOXMUNGE_ADMIN_SOCKET to the private admin socket path.");
  let present = false;
  try {
    if (!lstatSync(path).isSocket()) throw new Error("Admin socket path is not a socket. Inspect it before restarting.");
    present = true;
  } catch (error) { if (error.code !== "ENOENT") throw error; }
  if (present) {
    await new Promise((resolve, reject) => {
      const probe = createConnection(path);
      probe.setTimeout(1000, () => { probe.destroy(); reject(new Error("Existing admin socket did not answer. Stop its server before restarting.")); });
      probe.once("connect", () => { probe.destroy(); reject(new Error("An admin server is already listening. Stop it first.")); });
      probe.once("error", (error) => { probe.destroy(); ["ECONNREFUSED", "EACCES", "EPERM"].includes(error.code) ? resolve() : reject(error); });
    });
    unlinkSync(path);
  }
  await new Promise((resolve, reject) => {
    const previous = process.umask(0o177);
    const failed = (error) => { process.umask(previous); reject(error); };
    server.once("error", failed);
    try {
      server.listen(path, () => {
        process.umask(previous); chmodSync(path, 0o600);
        server.removeListener("error", failed); resolve();
      });
    } catch (error) { process.umask(previous); server.removeListener("error", failed); reject(error); }
  });
  return server;
}

export async function sqliteReplay(path, {capacity = 8192, clock = () => Date.now() / 1000} = {}) {
  if (!path || path === ":memory:" || !Number.isSafeInteger(capacity) || capacity < 1)
    throw new Error("Replay storage needs a durable SQLite file and a positive capacity.");
  const {DatabaseSync} = await import("node:sqlite");
  const database = new DatabaseSync(path);
  database.exec("PRAGMA busy_timeout=2000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL");
  database.exec("CREATE TABLE IF NOT EXISTS nonces (key TEXT, nonce TEXT, expires INTEGER, PRIMARY KEY(key, nonce))");
  const claim = (scope, value, expires) => {
    database.exec("BEGIN IMMEDIATE");
    try {
      database.prepare("DELETE FROM nonces WHERE expires < ?").run(clock());
      let accepted = false;
      if (database.prepare("SELECT COUNT(*) AS total FROM nonces").get().total < capacity)
        accepted = database.prepare("INSERT OR IGNORE INTO nonces VALUES (?, ?, ?)").run(scope, value, expires).changes === 1;
      database.exec("COMMIT");
      return accepted;
    } catch (error) { database.exec("ROLLBACK"); throw error; }
  };
  claim.close = () => database.close();
  return claim;
}

// Return write()'s backpressure signal; await 'drain' when it is false.
// The relay also enforces manifest max_event_bytes (4096 by default).
// Names snapshot and dropped are reserved for relay control records.
export function writeEvent(response, name, value) {
  const match = typeof name === "string" && name.match(/^[a-z][a-z0-9_]{0,62}$/);
  if (!match || match[0] !== name || name === "dropped" || name === "snapshot") throw new TypeError("Invalid app event name.");
  const body = JSON.stringify(value, (_key, item) => {
    if (typeof item === "number" && !Number.isFinite(item)) throw new TypeError("Events need finite JSON numbers.");
    if (Buffer.from(_key, "utf8").toString("utf8") !== _key || typeof item === "string" && Buffer.from(item, "utf8").toString("utf8") !== item) throw new TypeError("Events need valid UTF-8 strings.");
    return item;
  });
  if (typeof body !== "string" || Buffer.byteLength(body, "utf8") > 16384) throw new TypeError("Event JSON exceeds 16 KiB or is unavailable.");
  if (!response.headersSent) {
    response.setHeader("Content-Type", "text/event-stream");
    response.setHeader("Cache-Control", "no-store");
    response.setHeader("X-Accel-Buffering", "no");
  }
  return response.write(`event: ${name}\ndata: ${body}\n\n`);
}
