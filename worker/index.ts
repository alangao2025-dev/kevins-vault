import { Hono } from "hono";

type Env = { Bindings: CloudflareBindings };
type Envelope = { receipt: string; ciphertext: string; wrappedKey: string; iv: string };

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
  await next();
  for (const [key, value] of Object.entries(headers)) c.header(key, value);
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
  if (Object.keys(fields).sort().join(",") !== "ciphertext,iv,receipt,wrappedKey" ||
      Object.values(fields).some((value) => typeof value !== "string")) return c.json({ error: "Invalid request" }, 400);
  const { receipt, ciphertext, wrappedKey, iv } = fields as Envelope;
  // AES-GCM adds a 16-byte authentication tag; the plaintext is at most 8192 bytes.
  const cipherBytes = decodedLength(ciphertext, base64);
  if (decodedLength(receipt, base64url, true) !== 32 || decodedLength(iv, base64) !== 12 ||
      cipherBytes === null || cipherBytes < 16 || cipherBytes > 8192 + 16 ||
      decodedLength(wrappedKey, base64) !== 384) return c.json({ error: "Invalid envelope" }, 400);
  const now = Math.floor(Date.now() / 1000);
  try {
    const result = await c.env.DB.prepare("INSERT OR IGNORE INTO submissions (receipt, ciphertext, wrapped_key, iv, expires_at) VALUES (?, ?, ?, ?, ?)")
      .bind(receipt, ciphertext, wrappedKey, iv, now + TTL_SECONDS).run();
    if (result.meta.changes !== 1) return c.json({ error: "Receipt already used" }, 409);
  } catch { return c.json({ error: "Unable to save envelope" }, 503); }
  return c.json({ receipt, expiresAt: new Date((now + TTL_SECONDS) * 1000).toISOString() }, 201);
});

app.get("/api/claim/:receipt", async (c) => {
  const receipt = c.req.param("receipt");
  if (decodedLength(receipt, base64url, true) !== 32) return c.json({ error: "Invalid receipt" }, 400);
  try {
    const row = await c.env.DB.prepare(
      "DELETE FROM submissions WHERE receipt = ? AND expires_at > ? RETURNING ciphertext, wrapped_key, iv"
    ).bind(receipt, Math.floor(Date.now() / 1000)).first<{ ciphertext: string; wrapped_key: string; iv: string }>();
    if (!row) return c.json({ error: "Not found or expired" }, 404);
    return c.json({ ciphertext: row.ciphertext, wrappedKey: row.wrapped_key, iv: row.iv });
  } catch { return c.json({ error: "Unable to claim" }, 503); }
});

app.all("/api/*", (c) => c.json({ error: "Not found" }, 404));
app.all("*", async (c) => {
  const asset = await c.env.ASSETS.fetch(c.req.raw);
  return new Response(asset.body, asset);
});

export default {
  fetch: app.fetch,
  async scheduled(_event: ScheduledEvent, env: CloudflareBindings): Promise<void> {
    await env.DB.prepare("DELETE FROM submissions WHERE expires_at <= ?")
      .bind(Math.floor(Date.now() / 1000)).run();
  },
};
