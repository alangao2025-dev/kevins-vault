import { execFileSync } from "node:child_process";
import { createDecipheriv, createHash, generateKeyPairSync, privateDecrypt, randomBytes, constants, KeyObject } from "node:crypto";

// V2 stage-2 fixtures: create `requests` rows in the isolated --local D1 exactly like
// `vault request` does (per-request RSA key, only the token's SHA-256 stored), and
// read/decrypt what the page submitted. Never print tokens, keys or SQL.
const sql = (value: string | null) => value === null ? "NULL" : `'${value.replaceAll("'", "''")}'`;
function d1(statement: string): Record<string, unknown>[] {
  const out = execFileSync("npx", ["wrangler", "d1", "execute", "kevins-vault", "--local", "--json", "--command", statement],
    { stdio: ["ignore", "pipe", "pipe"] }).toString();
  const parsed = JSON.parse(out) as { results: Record<string, unknown>[] }[];
  return parsed[0]?.results ?? [];
}

export type Entry = { id: string; token: string; hash: string; privateKey: KeyObject; name: string };

export function createRequest(opts: { name: string; fields?: string[]; oldFields?: string[]; action?: "add" | "replace";
  purpose?: string; requester?: string; ttl?: number }): Entry {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 3072, publicExponent: 0x10001 });
  const id = "r_" + randomBytes(12).toString("base64url");
  const token = randomBytes(32).toString("base64url");
  const now = Math.floor(Date.now() / 1000);
  const fields = opts.fields?.length ? JSON.stringify(opts.fields) : null;
  const old = opts.oldFields?.length ? JSON.stringify(opts.oldFields) : null;
  d1(`INSERT INTO requests (id,name,type,fields,old_fields,action,purpose,requester,public_jwk,entry_digest,status,created_at,expires_at) VALUES (` +
    [sql(id), sql(opts.name), sql(fields ? "fields" : "single"), sql(fields), sql(old), sql(opts.action ?? "add"),
     sql(opts.purpose ?? "提醒开会"), sql(opts.requester ?? "测试机器人"), sql(JSON.stringify(publicKey.export({ format: "jwk" }))),
     sql(createHash("sha256").update(token).digest("hex")), "'pending'", String(now), String(now + (opts.ttl ?? 10) * 60)].join(",") + ")");
  return { id, token, hash: `#${id}.${token}`, privateKey, name: opts.name };
}

export function requestRow(id: string) {
  return d1(`SELECT status, ciphertext, wrapped_key, iv, confirm_replace, attempts FROM requests WHERE id = ${sql(id)}`)[0] as
    { status: string; ciphertext: string | null; wrapped_key: string | null; iv: string | null; confirm_replace: number | null; attempts: number };
}

export function decryptSubmitted(entry: Entry): Record<string, unknown> {
  const row = requestRow(entry.id);
  if (!row.ciphertext || !row.wrapped_key || !row.iv) throw new Error("no ciphertext");
  const key = privateDecrypt({ key: entry.privateKey, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256" },
    Buffer.from(row.wrapped_key, "base64"));
  const data = Buffer.from(row.ciphertext, "base64");
  const decipher = createDecipheriv("aes-256-gcm", key, Buffer.from(row.iv, "base64"));
  decipher.setAuthTag(data.subarray(data.length - 16));
  const plain = Buffer.concat([decipher.update(data.subarray(0, data.length - 16)), decipher.final()]);
  return JSON.parse(plain.toString("utf-8"));
}

export function uniqueName(prefix: string) {
  return `${prefix}/t${randomBytes(4).toString("hex")}`;
}
