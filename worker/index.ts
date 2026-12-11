import { Hono } from "hono";

type Env = { Bindings: CloudflareBindings };
type Envelope = { receipt: string; sessionId: string; ciphertext: string; wrappedKey: string; iv: string };
type VaultState = { public_jwk: string | null; session_id: string | null; active_until: number };

const app = new Hono<Env>();
const MAX_BODY = 16_384;
const TTL_SECONDS = 15 * 60;
const headers: Record<string, string> = {
  "Cache-Control": "no-store, max-age=0",
  "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'",
  "Referrer-Policy": "no-referrer",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
};

app.use("*", async (c, next) => {
  for (const [key, value] of Object.entries(headers)) c.header(key, value);
  await next();
  for (const [key, value] of Object.entries(headers)) c.header(key, value);
});
app.onError((_, c) => {
  for (const [key, value] of Object.entries(headers)) c.header(key, value);
  return c.json({ error: "Service unavailable" }, 503);
});

const nowSeconds = () => Math.floor(Date.now() / 1000);

app.get("/api/key", async (c) => {
  try {
    const state = await c.env.DB.prepare("SELECT public_jwk, session_id, active_until FROM vault_state WHERE id = 1")
      .first<VaultState>();
    if (!state || state.active_until <= nowSeconds() || !state.public_jwk || !state.session_id)
      return c.json({ error: "Vault is not active" }, 403);
    // The JWK is stored as JSON in D1, not bundled with static assets.
    const key: unknown = JSON.parse(state.public_jwk);
    if (!key || typeof key !== "object" || Array.isArray(key)) throw new Error("Invalid key");
    return c.json({ key, sessionId: state.session_id });
  } catch { return c.json({ error: "Key unavailable" }, 503); }
});

function decodedLength(value: string, alphabet: RegExp, url = false): number | null {
  if (!alphabet.test(value)) return null;
  try {
    const decoded = atob(value.replace(/-/g, "+").replace(/_/g, "/"));
    // Reject non-canonical encodings and padding variants.
    const canonical = btoa(decoded);
    const expected = url ? canonical.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "") : canonical;
    if (expected !== value) return null;
    return decoded.length;
  } catch {
    return null;
  }
}

const base64 = /^[A-Za-z0-9+/]+={0,2}$/;
const base64url = /^[A-Za-z0-9_-]+$/;

app.post("/api/submit", async (c) => {
  if (!c.req.header("content-type")?.toLowerCase().startsWith("application/json")) return c.json({ error: "Invalid request" }, 415);
  const length = Number(c.req.header("content-length"));
  if (length > MAX_BODY) return c.json({ error: "Request too large" }, 413);
  const reader = c.req.raw.body?.getReader();
  if (!reader) return c.json({ error: "Invalid request" }, 400);
  let size = 0;
  const chunks: Uint8Array[] = [];
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MAX_BODY) { await reader.cancel(); return c.json({ error: "Request too large" }, 413); }
      chunks.push(value);
    }
  } catch { return c.json({ error: "Invalid request" }, 400); }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
  let data: unknown;
  try { data = JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(bytes)); }
  catch { return c.json({ error: "Invalid request" }, 400); }
  if (typeof data !== "object" || data === null || Array.isArray(data)) return c.json({ error: "Invalid request" }, 400);
  const fields = data as Record<string, unknown>;
  if (Object.keys(fields).sort().join(",") !== "ciphertext,iv,receipt,sessionId,wrappedKey" ||
      Object.values(fields).some((value) => typeof value !== "string")) return c.json({ error: "Invalid request" }, 400);
  const { receipt, sessionId, ciphertext, wrappedKey, iv } = fields as Envelope;
  // AES-GCM adds a 16-byte authentication tag; the plaintext is at most 8192 bytes.
  const cipherBytes = decodedLength(ciphertext, base64);
  if (!sessionId || sessionId.length > 256 || decodedLength(receipt, base64url, true) !== 32 || decodedLength(iv, base64) !== 12 ||
      cipherBytes === null || cipherBytes < 16 || cipherBytes > 8192 + 16 ||
      decodedLength(wrappedKey, base64) !== 384) return c.json({ error: "Invalid envelope" }, 400);
  const now = nowSeconds();
  try {
    // The active-session check and write are one SQL statement: rotation/expiry cannot
    // occur between a separate authorization read and the insert.
    const result = await c.env.DB.prepare(`
      INSERT INTO submissions (receipt, ciphertext, wrapped_key, iv, expires_at)
      SELECT ?, ?, ?, ?, ? FROM vault_state
      WHERE id = 1 AND session_id = ? AND public_jwk IS NOT NULL
        AND active_until > unixepoch()
      ON CONFLICT(receipt) DO NOTHING
    `).bind(receipt, ciphertext, wrappedKey, iv, now + TTL_SECONDS, sessionId).run();
    if (result.meta.changes !== 1) {
      const state = await c.env.DB.prepare("SELECT session_id, public_jwk, active_until FROM vault_state WHERE id = 1")
        .first<VaultState>();
      if (!state || state.active_until <= nowSeconds() || !state.public_jwk || state.session_id !== sessionId)
        return c.json({ error: "Vault is not active" }, 403);
      return c.json({ error: "Receipt already used" }, 409);
    }
  } catch { return c.json({ error: "Unable to save envelope" }, 503); }
  return c.json({ receipt, expiresAt: new Date((now + TTL_SECONDS) * 1000).toISOString() }, 201);
});

app.get("/api/claim/:receipt", async (c) => {
  const receipt = c.req.param("receipt");
  if (decodedLength(receipt, base64url, true) !== 32) return c.json({ error: "Invalid receipt" }, 400);
  try {
    const row = await c.env.DB.prepare(
      "DELETE FROM submissions WHERE receipt = ? AND expires_at > ? RETURNING ciphertext, wrapped_key, iv"
    ).bind(receipt, nowSeconds()).first<{ ciphertext: string; wrapped_key: string; iv: string }>();
    if (!row) return c.json({ error: "Not found or expired" }, 404);
    return c.json({ ciphertext: row.ciphertext, wrappedKey: row.wrapped_key, iv: row.iv });
  } catch { return c.json({ error: "Unable to claim" }, 503); }
});

app.all("/api/*", (c) => c.json({ error: "Not found" }, 404));
// Never serve a legacy static key, even if an old asset survives a rollout.
app.all("/key.json", (c) => c.json({ error: "Not found" }, 404));
app.all("*", async (c) => {
  const asset = await c.env.ASSETS.fetch(c.req.raw);
  return new Response(asset.body, asset);
});

export default {
  fetch: app.fetch,
  async scheduled(_event: ScheduledEvent, env: CloudflareBindings): Promise<void> {
    await env.DB.prepare("DELETE FROM submissions WHERE expires_at <= ?")
      .bind(nowSeconds()).run();
  },
};
