import React, { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import "./style.css";
import { RequestPage } from "./request";

const LIMIT = 8192;
const ID_PATTERN = /^[a-z][a-z0-9_-]*(\/[a-z][a-z0-9_-]*){0,3}$/;
type KeyResponse = { key: JsonWebKey; sessionId: string };
type Status = "loading" | "active" | "disabled" | "unavailable";

function base64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}
function base64url(bytes: Uint8Array): string {
  return base64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function App() {
  const [id, setId] = useState("");
  const [code, setCode] = useState("");
  const [action, setAction] = useState<"add" | "modify">("add");
  const [value, setValue] = useState("");
  const [status, setStatus] = useState<Status>("loading");
  const [busy, setBusy] = useState(false);
  const [receipt, setReceipt] = useState("");
  const [expires, setExpires] = useState("");
  const [message, setMessage] = useState("");
  const [copied, setCopied] = useState(false);
  const normalizedId = id.toLowerCase();
  const validId = id.length <= 100 && ID_PATTERN.test(normalizedId);
  const size = new TextEncoder().encode(JSON.stringify({ id: normalizedId, value, action, sessionId: "" })).byteLength;
  const validCode = /^[A-Za-z0-9_-]{43}$/.test(code);

  async function getKey(): Promise<KeyResponse | null> {
    try {
      const response = await fetch("/api/key", { cache: "no-store" });
      if (response.status === 403) { setStatus("disabled"); return null; }
      if (!response.ok) { setStatus("unavailable"); return null; }
      const data = await response.json() as KeyResponse;
      if (!data.key || typeof data.sessionId !== "string" || !data.sessionId) throw new Error();
      setStatus("active");
      return data;
    } catch { setStatus("unavailable"); return null; }
  }

  useEffect(() => { void getKey(); }, []);

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    if (busy || status !== "active" || !validId || !validCode || !value || size > LIMIT) return;
    setBusy(true);
    setMessage("");
    try {
      // Recheck activation immediately before encrypting; the server checks it atomically again.
      const keyInfo = await getKey();
      if (!keyInfo) return;
      const publicKey = await crypto.subtle.importKey("jwk", keyInfo.key, { name: "RSA-OAEP", hash: "SHA-256" }, false, ["encrypt"]);
      const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const token = base64url(crypto.getRandomValues(new Uint8Array(32)));
      const plaintext = new TextEncoder().encode(JSON.stringify({ id: normalizedId, value, action, sessionId: keyInfo.sessionId }));
      if (plaintext.byteLength > LIMIT) { setMessage("Credential exceeds 8 KiB."); return; }
      const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plaintext);
      const rawKey = await crypto.subtle.exportKey("raw", key);
      const wrappedKey = await crypto.subtle.encrypt({ name: "RSA-OAEP" }, publicKey, rawKey);
      // Never send the ID or value unencrypted. Clear the value before the network request.
      setValue("");
      setCode("");
      const stored = await fetch("/api/submit", {
        method: "POST", headers: { "Content-Type": "application/json" }, cache: "no-store",
        body: JSON.stringify({ receipt: token, sessionId: keyInfo.sessionId, name: normalizedId, action, code, ciphertext: base64(new Uint8Array(ciphertext)), wrappedKey: base64(new Uint8Array(wrappedKey)), iv: base64(iv) }),
      });
      if (stored.status === 403) { setStatus("disabled"); return; }
      if (!stored.ok) { setMessage("Could not store the encrypted credential. Please try again."); return; }
      const result = await stored.json() as { receipt: string; expiresAt: string };
      setReceipt(result.receipt);
      setExpires(result.expiresAt);
    } catch {
      setMessage("Encryption or storage failed. Please try again.");
    } finally { setBusy(false); }
  }

  async function copy() {
    try { await navigator.clipboard.writeText(receipt); setCopied(true); }
    catch { setMessage("Copy failed. Select and copy the receipt manually."); }
  }

  return <main className="shell">
    <div className="brand"><span className="brand-icon">✳</span> KEVIN'S VAULT <span className="brand-tag">TEMPORARY DROP</span></div>
    <section className="card">
      <div className="eyebrow"><span className="dot" /> PRIVATE · ONE-TIME · 15 MINUTES</div>
      <h1>Share a credential.<br /><em>Keep it yours.</em></h1>
      <p className="intro">Name and value are encrypted in your browser. Only encrypted value and authorization binding reach the server. One successful submission per code.</p>
      {receipt ? <div className="success" role="status">
        <div className="success-mark">✓</div>
        <h2>Sealed and ready.</h2>
        <p>Copy this receipt and tell the assistant. The local operator verifies the name and action before saving. Never paste the value into the conversation.</p>
        <label htmlFor="receipt">YOUR ONE-TIME RECEIPT</label>
        <div className="receipt-row"><input id="receipt" readOnly value={receipt} onFocus={(e) => e.target.select()} /><button type="button" onClick={copy}>{copied ? "Copied" : "Copy"}</button></div>
        <p className="expiry">Expires {new Date(expires).toLocaleString()} · Share only the receipt.</p>
        <button className="again" type="button" onClick={() => { setReceipt(""); setCopied(false); setMessage(""); void getKey(); }}>Add another credential ↗</button>
      </div> : <>
        {status !== "active" && <p className="notice" role="status">{status === "loading" ? "Checking vault availability…" : status === "disabled" ? "The vault is currently closed. Please wait for an active session and try again." : "Vault availability could not be checked. Please try again later."}</p>}
        <form onSubmit={submit}>
          <label htmlFor="authorization">ONE-TIME AUTHORIZATION CODE</label>
          <input id="authorization" value={code} onChange={e => setCode(e.target.value.trim())} maxLength={43} autoComplete="off" spellCheck={false} required aria-describedby="authorization-hint" />
          <p id="authorization-hint" className="hint">Request one code for exactly one normalized name and action. Expires in 5 minutes.</p>
          <label htmlFor="action">ACTION</label>
          <select id="action" value={action} onChange={e => setAction(e.target.value as "add" | "modify")}><option value="add">Add new (never overwrite)</option><option value="modify">Modify existing (requires explicit approval)</option></select>
          <label htmlFor="credential-id">CREDENTIAL ID</label>
          <input id="credential-id" className="credential-id" value={id} onChange={(e) => setId(e.target.value)} placeholder="daily-note" maxLength={100} spellCheck={false} autoComplete="off" required aria-describedby="id-hint" />
          <p id="id-hint" className="hint">Use a name such as daily-note or home/notes. Letters, numbers, _ and - are allowed; uppercase is saved as lowercase. Do not enter a file path.</p>
          {id && !validId && <p className="error" role="alert">Invalid ID: start each segment with a letter, use only letters, numbers, _ or -, and use at most 3 slashes.</p>}
          {id && validId && <p className="hint">Exact normalized name to authorize: <strong>{normalizedId}</strong>. Action: <strong>{action}</strong>.</p>}
          <label htmlFor="secret">CREDENTIAL VALUE</label>
          <textarea id="secret" value={value} onChange={(e) => setValue(e.target.value)} placeholder="Paste the credential value here…" rows={8} spellCheck={false} autoComplete="off" required aria-describedby="counter" />
          <div className="form-footer"><span id="counter" className={size > LIMIT ? "over" : ""}>{size.toLocaleString()} / {LIMIT.toLocaleString()} encrypted-input bytes</span><span>Encrypted locally with AES-256-GCM</span></div>
          <button className="primary" disabled={busy || status !== "active" || !validId || !validCode || !value || size > LIMIT} type="submit">{busy ? "Sealing credential…" : "Encrypt & create receipt"}<span aria-hidden="true">↗</span></button>
        </form>
      </>}
      {message && <p className="error" role="alert">{message}</p>}
    </section>
    <div className="footnote"><span>01 / ENCRYPT IN BROWSER</span><span>02 / COPY RECEIPT</span><span>03 / TELL THE ASSISTANT</span></div>
    <footer>No account. No plaintext upload. No second chances.</footer>
  </main>;
}

// "/r" is the V2 one-time entry page; "/" keeps the legacy flow until stage 3.
const isRequestPage = window.location.pathname.replace(/\/+$/, "") === "/r";
createRoot(document.getElementById("root")!).render(isRequestPage ? <RequestPage /> : <App />);
