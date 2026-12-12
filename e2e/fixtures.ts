import { execFileSync } from "node:child_process";
import { createHash, generateKeyPairSync, randomBytes } from "node:crypto";

// All state is in the isolated --local D1. Never print SQL, code, receipts or key material.
const sql = (value: string) => `'${value.replaceAll("'", "''")}'`;
function execute(statement: string) {
  execFileSync("npx", ["wrangler", "d1", "execute", "kevins-vault", "--local", "--command", statement], { stdio: ["ignore", "pipe", "pipe"] });
}
const { publicKey } = generateKeyPairSync("rsa", { modulusLength: 3072, publicExponent: 0x10001 });
const jwk = JSON.stringify(publicKey.export({ format: "jwk" }));

export function openVault() {
  const session = randomBytes(16).toString("hex");
  execute(`UPDATE vault_state SET public_jwk=${sql(jwk)}, session_id=${sql(session)}, active_until=unixepoch()+1800 WHERE id=1`);
  return session;
}
export function closeVault() {
  execute("UPDATE vault_state SET active_until=0 WHERE id=1");
}
export function issue(session: string, name = "daily-note", action = "add") {
  const code = randomBytes(32).toString("base64url");
  const digest = createHash("sha256").update(code).digest("hex");
  execute(`INSERT INTO authorizations (id,session_id,name,action,digest,expires_at) VALUES (${sql(randomBytes(16).toString("hex"))},${sql(session)},${sql(name)},${sql(action)},${sql(digest)},unixepoch()+300)`);
  return code;
}
export function envelope(session: string, code: string, name = "daily-note", action = "add") {
  return {
    receipt: randomBytes(32).toString("base64url"), sessionId: session, code, name, action,
    ciphertext: randomBytes(32).toString("base64"), wrappedKey: randomBytes(384).toString("base64"), iv: randomBytes(12).toString("base64"),
  };
}
