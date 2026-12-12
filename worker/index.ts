import { Hono } from "hono";
import SQL from "./requests-sql.json";

type Env = { Bindings: CloudflareBindings };

const app = new Hono<Env>();
const digestCode = async (code: string) => Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(code))), b => b.toString(16).padStart(2, "0")).join("");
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

const plainJson = (body: unknown, status: number) => new Response(JSON.stringify(body), { status, headers: { ...headers, "Content-Type": "application/json" } });

// Reads a bounded JSON object body; returns a ready error Response on any problem.
async function readJsonObject(req: Request, max: number): Promise<Record<string, unknown> | Response> {
  if (!req.headers.get("content-type")?.toLowerCase().startsWith("application/json")) return plainJson({ error: "Invalid request" }, 415);
  const length = Number(req.headers.get("content-length"));
  if (length > max) return plainJson({ error: "Request too large" }, 413);
  const reader = req.body?.getReader();
  if (!reader) return plainJson({ error: "Invalid request" }, 400);
  let size = 0;
  const chunks: Uint8Array[] = [];
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > max) { await reader.cancel(); return plainJson({ error: "Request too large" }, 413); }
      chunks.push(value);
    }
  } catch { return plainJson({ error: "Invalid request" }, 400); }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
  let data: unknown;
  try { data = JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(bytes)); }
  catch { return plainJson({ error: "Invalid request" }, 400); }
  if (typeof data !== "object" || data === null || Array.isArray(data)) return plainJson({ error: "Invalid request" }, 400);
  return data as Record<string, unknown>;
}

async function rateLimited(env: CloudflareBindings, req: Request): Promise<boolean> {
  const client = await digestCode(req.headers.get("cf-connecting-ip") || "unknown");
  const limit = await env.DB.prepare(SQL.rate).bind(client, Math.floor(nowSeconds() / 60)).first<{ hits: number }>();
  return !limit || limit.hits > 20;
}

// ---------------------------------------------------------------------------
// V2 stage 2: on-demand entry (docs/保险箱工具方案-V2.md §4.4). Only "view the
// request" and "submit ciphertext" exist; there is deliberately no claim/read
// endpoint for the requests table — the local CLI reads it through the D1 API.
// ---------------------------------------------------------------------------
const REQUEST_BODY_MAX = 65_536;
// Plaintext JSON (values ≤ 32 KiB in total plus names/escaping) is capped at 45 000 bytes.
const REQUEST_PLAINTEXT_MAX = 45_000;
const requestIdPattern = /^r_[A-Za-z0-9_-]{16}$/;
const unavailable = (c: { json: (body: unknown, status: 404) => Response }) => c.json({ error: "unavailable" }, 404);
type RequestRow = { name: string; type: string; fields: string | null; old_fields: string | null; purpose: string;
  action: string; requester: string | null; expires_at: number; public_jwk: string };

function entryCredentials(data: Record<string, unknown>): { id: string; token: string } | null {
  const { request_id: id, entry_token: token } = data;
  if (typeof id !== "string" || !requestIdPattern.test(id)) return null;
  if (typeof token !== "string" || decodedLength(token, base64url, true) !== 32) return null;
  return { id, token };
}
const parseList = (value: string | null): string[] | null => {
  if (!value) return null;
  const list: unknown = JSON.parse(value);
  return Array.isArray(list) && list.every(item => typeof item === "string") ? list as string[] : null;
};

app.post("/api/r/view", async (c) => {
  const body = await readJsonObject(c.req.raw, 4096);
  if (body instanceof Response) return body;
  if (Object.keys(body).sort().join(",") !== "entry_token,request_id") return c.json({ error: "Invalid request" }, 400);
  try {
    if (await rateLimited(c.env, c.req.raw)) return c.json({ error: "Rate limited" }, 429);
    const creds = entryCredentials(body);
    if (!creds) return unavailable(c);
    const row = await c.env.DB.prepare(SQL.view).bind(creds.id, await digestCode(creds.token)).first<RequestRow>();
    if (!row) {
      // Wrong token, expired or already used: same answer, and the attempt counts.
      await c.env.DB.prepare(SQL.fail).bind(creds.id).run();
      return unavailable(c);
    }
    const key: unknown = JSON.parse(row.public_jwk);
    if (!key || typeof key !== "object" || Array.isArray(key)) throw new Error("Invalid key");
    return c.json({
      name: row.name, type: row.type, fields: parseList(row.fields), old_fields: parseList(row.old_fields),
      purpose: row.purpose, action: row.action, requester: row.requester,
      expires_at: new Date(row.expires_at * 1000).toISOString(), expires_in: Math.max(0, row.expires_at - nowSeconds()),
      public_jwk: key,
    });
  } catch { return c.json({ error: "Service unavailable" }, 503); }
});

app.post("/api/r/submit", async (c) => {
  const body = await readJsonObject(c.req.raw, REQUEST_BODY_MAX);
  if (body instanceof Response) return body;
  if (Object.keys(body).sort().join(",") !== "ciphertext,confirm_replace,entry_token,iv,request_id,wrappedKey" ||
      typeof body.confirm_replace !== "boolean" ||
      [body.ciphertext, body.wrappedKey, body.iv].some(value => typeof value !== "string")) return c.json({ error: "Invalid request" }, 400);
  const { ciphertext, wrappedKey, iv } = body as Record<string, string>;
  const cipherBytes = decodedLength(ciphertext, base64);
  if (decodedLength(iv, base64) !== 12 || decodedLength(wrappedKey, base64) !== 384 ||
      cipherBytes === null || cipherBytes < 17) return c.json({ error: "Invalid envelope" }, 400);
  if (cipherBytes > REQUEST_PLAINTEXT_MAX + 16) return c.json({ error: "Request too large" }, 413);
  try {
    if (await rateLimited(c.env, c.req.raw)) return c.json({ error: "Rate limited" }, 429);
    const creds = entryCredentials(body);
    if (!creds) return unavailable(c);
    const digest = await digestCode(creds.token);
    const confirm = body.confirm_replace ? 1 : 0;
    // One statement checks token hash, pending, expiry, attempts and replace confirmation,
    // and consumes the link by moving it to "submitted".
    const saved = await c.env.DB.prepare(SQL.submit).bind(creds.id, digest, ciphertext, wrappedKey, iv, confirm).first<{ id: string }>();
    if (saved) return c.json({ status: "submitted" }, 201);
    const info = await c.env.DB.prepare(SQL.classify).bind(creds.id, digest)
      .first<{ status: string; action: string; token_ok: number; live: number; attempts: number }>();
    if (info && info.token_ok) {
      if (info.status === "submitted") return c.json({ error: "already submitted" }, 409);
      if (info.status === "pending" && info.live && info.attempts < 5 && info.action === "replace" && !confirm)
        return c.json({ error: "replace not confirmed" }, 403);
    }
    await c.env.DB.prepare(SQL.fail).bind(creds.id).run();
    return unavailable(c);
  } catch { return c.json({ error: "Service unavailable" }, 503); }
});

// Stage 3 (docs/保险箱工具方案-V2.md §10): the legacy open/issue/claim flow is retired.
// Old endpoints answer 410 for every method and never touch D1; the old tables stay untouched.
const LEGACY_GONE = { error: "gone", message: "This entry flow was retired. Use the one-time link sent by the assistant." };
for (const path of ["/api/key", "/api/submit", "/api/claim", "/api/claim/*"]) app.all(path, (c) => c.json(LEGACY_GONE, 410));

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
    await env.DB.prepare("DELETE FROM submissions WHERE expires_at <= ?").bind(nowSeconds()).run();
    await env.DB.prepare("DELETE FROM submission_limits WHERE minute < ?").bind(Math.floor(nowSeconds() / 60) - 2).run();
    await env.DB.prepare("DELETE FROM authorizations WHERE expires_at <= ? AND NOT EXISTS (SELECT 1 FROM submissions WHERE authorization_id = authorizations.id)")
      .bind(nowSeconds()).run();
    // V2 requests: expire pending links, drop ciphertext 15 minutes after submit, delete terminal rows after 7 days.
    for (const statement of SQL.cron) {
      const prepared = env.DB.prepare(statement);
      await (statement.includes("?1") ? prepared.bind(nowSeconds()) : prepared).run();
    }
  },
};
